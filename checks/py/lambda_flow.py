"""What each name of a function still holds at every call, for the handler function and its helpers
alike (checks/py/lambda_helpers.py).

A name is handed the event (or a whole part of it) and may then be rebound, copied or stripped
before it is logged or handed on. One walk in statement order gives a level per name:

- SURE: it holds what it was handed, untouched, on at least one path to the call;
- MAYBE: on every path something may have taken it away: rebound to something not understood, or
  stripped in place (the rest may still be there). Also where the only paths that keep it are those
  that skipped or broke off a mask, a removal or a rebinding because of what the data is: a test of
  the event or a part (`Flow.about`), or the failure of the very removal;
- CLEAN: rebound, on every path, to something that is not the event: a picked field, a masked
  value, a copy with the headers taken out.

A copy (`dict(event)`, `{**event}`, `copy.deepcopy`, parsed JSON) is still the event. Taking the
headers out of a copy clears it, as does taking a secret field out of a copy of a part; a secret
field taken out of a copy of the whole event leaves REVIEW, as does anything taken out in place.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Optional

from checks.py.callgraph import _dotted
from checks.py.rules_logging import sensitive_name

PARTS = frozenset({"headers", "multiValueHeaders", "body", "requestContext", "Records"})
_HEADERS = frozenset({"headers", "multiValueHeaders"})
CLEAN, EMPTY, MAYBE, SURE = 0, -1, 1, 2  # EMPTY: an empty default, which masks nothing
_SAME_TEXT = frozenset({"json.loads", "json.dumps", "str", "repr", "format", "base64.b64decode", "b64decode"})
_SAME_METHOD = frozenset({"copy", "encode", "decode"})
_KEEPS_RECORDS = frozenset({"enumerate", "list", "tuple", "reversed", "sorted"})
_FILLS = frozenset({"append", "extend", "insert", "add", "setdefault"})
_MASKS = frozenset({"mask", "masked", "redact", "redacted", "sanitize", "sanitized", "sanitise", "sanitised",
                    "scrub", "scrubbed", "obfuscate", "obfuscated", "censor", "censored", "anonymize",
                    "anonymized", "anonymise", "anonymised"})
_COPIES = frozenset({"dict", "copy.copy", "copy.deepcopy"})
_SCALARS = frozenset({"len", "type", "bool", "int", "float", "isinstance", "id", "hash"})
_DICTS = frozenset({"dict", "OrderedDict", "collections.OrderedDict", "defaultdict", "collections.defaultdict"})
_CONTAINERS = _DICTS | {"list", "set", "deque", "collections.deque"}
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)


def const(node) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def is_records(expr, names, lists) -> bool:
    """`expr` is the list of records of the event, so one item of it is a whole record."""
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name):
            if n.id in lists:
                return True
        elif isinstance(n, ast.Subscript):
            if const(n.slice) == "Records":
                if holds(n.value, names, ()):
                    return True
            elif isinstance(n.slice, ast.Slice):
                stack.append(n.value)
        elif isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args and const(n.args[0]) == "Records":
                if holds(n.func.value, names, ()):
                    return True
            elif _dotted(n.func) in _KEEPS_RECORDS and n.args:
                stack.append(n.args[0])
        elif isinstance(n, ast.BoolOp):
            stack += n.values
    return False


def _without_headers(pairs, names, packed) -> bool:
    """One of the (key, value) pairs puts something else where the headers or a secret were."""
    return any(k is not None and (k in _HEADERS or sensitive_name(k)) and not holds(v, names, packed)
               for k, v in pairs)


def holds(expr, names, packed, lists=frozenset()) -> bool:
    """`expr` is the event, a whole part of it, a copy or a structure that carries one of them."""
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name):
            if n.id in names:
                return True
        elif isinstance(n, ast.Subscript):
            if isinstance(n.value, ast.Name) and n.value.id in packed \
                    and isinstance(n.slice, ast.Constant) and n.slice.value == 0:
                return True
            if const(n.slice) in PARTS or isinstance(n.slice, ast.Slice):
                stack.append(n.value)
            elif isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, int) \
                    and is_records(n.value, names, lists):
                return True
        elif isinstance(n, ast.Call):
            method = n.func.attr if isinstance(n.func, ast.Attribute) else ""
            name = _dotted(n.func)
            if method in ("get", "pop") and n.args:
                if const(n.args[0]) in PARTS:
                    stack.append(n.func.value)
                stack += n.args[1:]
            elif name in _COPIES:
                if not _without_headers([(k.arg, k.value) for k in n.keywords], names, packed):
                    stack += n.args
                stack += [k.value for k in n.keywords]
            elif name in _SAME_TEXT:
                stack += n.args[:1]
            elif method == "format":
                stack += list(n.args) + [k.value for k in n.keywords]
            elif method == "join":
                stack += n.args
            elif method in _SAME_METHOD:
                stack.append(n.func.value)
        elif isinstance(n, ast.Dict):
            pairs = [(const(k), v) for k, v in zip(n.keys, n.values) if k is not None]
            stripped = _without_headers(pairs, names, packed)
            stack += [v for k, v in zip(n.keys, n.values) if k is not None or not stripped]
        elif isinstance(n, ast.DictComp):
            if _copies_items(n, names, packed):
                return True
        elif isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            stack += n.elts
        elif isinstance(n, ast.JoinedStr):
            stack.extend(v.value for v in n.values if isinstance(v, ast.FormattedValue))
        elif isinstance(n, ast.BinOp):
            stack += [n.left, n.right]
        elif isinstance(n, ast.BoolOp):
            stack += n.values
        elif isinstance(n, ast.IfExp):
            stack += [n.body, n.orelse]
        elif isinstance(n, (ast.Await, ast.NamedExpr, ast.Starred)):
            stack.append(n.value)
    return False


def _copies_items(n: ast.DictComp, names, packed) -> bool:
    """`{k: v for k, v in event.items()}`, with no test of the key that could leave the headers out."""
    gen = n.generators[0]
    it, target = gen.iter, gen.target
    if len(n.generators) != 1 or not (isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute)
                                      and it.func.attr == "items" and holds(it.func.value, names, packed)):
        return False
    if not (isinstance(target, ast.Tuple) and len(target.elts) == 2 and all(isinstance(t, ast.Name) for t in target.elts)):
        return False
    key, value = (t.id for t in target.elts)
    return isinstance(n.value, ast.Name) and n.value.id == value \
        and not any(isinstance(x, ast.Name) and x.id == key for test in gen.ifs for x in ast.walk(test))


def is_whole(expr, wholes) -> bool:
    """`expr` is the whole event (its headers with it) or a copy of it."""
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name):
            if n.id in wholes:
                return True
        elif isinstance(n, ast.BoolOp):
            stack += n.values
        elif isinstance(n, ast.IfExp):
            stack += [n.body, n.orelse]
        elif isinstance(n, (ast.Await, ast.NamedExpr)):
            stack.append(n.value)
        elif isinstance(n, ast.Call):
            name = _dotted(n.func)
            if name in _COPIES or name in _SAME_TEXT:
                if not any(k.arg in _HEADERS for k in n.keywords):
                    stack += n.args[:1]
            elif isinstance(n.func, ast.Attribute) and n.func.attr == "copy":
                stack.append(n.func.value)
        elif isinstance(n, ast.Dict):
            if not any(const(k) in _HEADERS for k in n.keys if k is not None):
                stack += [v for k, v in zip(n.keys, n.values) if k is None]
        elif isinstance(n, ast.DictComp) and _copies_items(n, wholes, ()):
            return True
    return False


def is_copy(value, copies) -> bool:
    """A new object: what is taken out of it is not taken out of the event."""
    while isinstance(value, (ast.BoolOp, ast.IfExp, ast.Await)):
        value = value.values[0] if isinstance(value, ast.BoolOp) else \
            value.body if isinstance(value, ast.IfExp) else value.value
    if isinstance(value, ast.Name):
        return value.id in copies
    if isinstance(value, ast.Call):
        name = _dotted(value.func)
        return name in _COPIES or name == "json.loads" \
            or (isinstance(value.func, ast.Attribute) and value.func.attr == "copy")
    return isinstance(value, (ast.DictComp,)) or (isinstance(value, ast.Dict) and None in value.keys)


def _parsed(value) -> bool:
    return any(isinstance(n, ast.Call) and _dotted(n.func) == "json.loads" for n in ast.walk(value))


def root(node) -> str:
    """The name a chain of subscripts, attributes and method calls starts from."""
    while True:
        if isinstance(node, (ast.Subscript, ast.Attribute, ast.Starred)):
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            node = node.func.value
        else:
            return node.id if isinstance(node, ast.Name) else ""


def _masking(call: ast.Call) -> bool:
    f = call.func
    leaf = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", leaf)
    return any(w.lower() in _MASKS for w in words)


def join(a: Optional[int], b: Optional[int]) -> Optional[int]:
    """The level after two paths meet: the higher one, so what one path leaves untouched stays SURE."""
    return b if a is None else a if b is None else max(a, b)


def either(a: Optional[int], b: Optional[int]) -> Optional[int]:
    """The level where it is not known which of two states is seen: a nested function's."""
    if a is None or a == b:
        return b
    if b is None:
        return a
    if a == EMPTY:
        return b
    if b == EMPTY:
        return a
    return MAYBE


class View:
    """The names at `low` or above, as the set `holds` and the rules ask."""

    def __init__(self, env: dict, low: int, among=None):
        self.env, self.low, self.among = env, low, among

    def __contains__(self, name) -> bool:
        return self.env.get(name, CLEAN) >= self.low and (self.among is None or name in self.among)


def _free(fn, names) -> set:
    """Those of `names` that `fn` reads and never binds."""
    if not names:
        return set()
    bound = {p.arg for p in ast.walk(fn.args) if isinstance(p, ast.arg)}
    bound |= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    return set(names) - bound


class Flow:
    def __init__(self, fn, sure: set, maybe: set, packed: set, visit: Callable, bags=frozenset(),
                 bag_keys=frozenset(), eventish=frozenset(), copies=frozenset(), lists=frozenset(), wholes=frozenset()):
        """`eventish`: in a handler file, the names its handlers give the event."""
        self.fn, self.visit, self.bags, self.bag_keys = fn, visit, bags, bag_keys
        self.packed, self.eventish = packed, eventish
        self.copies, self.lists = set(copies), set(lists)
        self.wholes = set(wholes) | set(eventish)  # names of the whole event, headers and all
        self.boxes: set = set()  # names bound to a local container
        self.loop_keys: set = set()  # loop names that run over a collection that is not written out
        self.consts: dict = {}  # loop name -> the constants it runs over
        self.stored: dict = {}  # name -> the keys something holding the event was put under (None: not known)
        self.struck: set = set()  # names a field was taken out of, or that were masked in place
        a = fn.args
        self.env: dict = {p.arg: CLEAN for p in a.posonlyargs + a.args + a.kwonlyargs}
        for p in (a.vararg, a.kwarg):
            if p is not None:
                self.env[p.arg] = CLEAN
        self.env.update(dict.fromkeys(maybe, MAYBE))
        self.env.update(dict.fromkeys(sure, SURE))
        self.tracked = set(self.env) | set(eventish)
        self.env.update(dict.fromkeys(_free(fn, eventish), SURE))
        self.links: dict = {}  # name -> the names bound to the same object
        self.journal: list = []
        self.nested: list = []
        self.in_nested = False

    def run(self) -> None:
        entry = dict(self.env)
        self.block(self.fn.body)
        # a nested function runs at a time that is not known: what changes after it is made is MAYBE
        for name, before in entry.items():
            self.put(name, either(before, self.env.get(name)))
        k = 0
        while k < len(self.nested):
            node = self.nested[k]
            k += 1
            self.in_nested = True
            self.branch(lambda: self.block(node.body))

    join = staticmethod(join)

    def returned_at(self, st: ast.Return, nested: bool) -> None:
        pass

    def caught(self, handler: ast.ExceptHandler) -> None:
        pass

    def released(self, handler: ast.ExceptHandler) -> None:
        pass

    # -- the environment ------------------------------------------------

    def put(self, name: str, level: Optional[int]) -> None:
        old = self.env.get(name)
        if old == level:
            return
        if self.journal:
            self.journal[-1].setdefault(name, old)
        if level is None:
            del self.env[name]
        else:
            self.env[name] = level

    def branch(self, walk: Callable) -> tuple:
        """(falls through, the names it changed) of `walk`, with the environment put back."""
        self.journal.append({})
        falls = walk()
        undo = self.journal.pop()
        changes = {name: self.env.get(name) for name in undo}
        for name, old in undo.items():
            if old is None:
                self.env.pop(name, None)
            else:
                self.env[name] = old
        return falls is not False, changes

    def about(self, node) -> bool:
        """`node` reads the event or a part of it: what it decides depends on what the data is. A
        switch joined to it by `and` decides on its own, so every side must read it."""
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return all(self.about(v) for v in node.values)
        return any(isinstance(n, ast.Name) and self.env.get(n.id, CLEAN) >= MAYBE for n in ast.walk(node))

    def merge(self, branches: list, doubt=()) -> bool:
        """`doubt`: the names (True: every name) for which a path that kept the event, where another
        took it away, likely has nothing to hide: REVIEW, not certain."""
        live = [changes for falls, changes in branches if falls]
        if not live:
            return False
        count: dict = {}
        value: dict = {}
        for changes in live:
            for name, level in changes.items():
                count[name] = count.get(name, 0) + 1
                value[name] = level if count[name] == 1 else self.join(value[name], level)
        for name, level in value.items():
            if count[name] < len(live):
                level = self.join(level, self.env.get(name))
            if level == SURE and (doubt is True or name in (doubt or ())) \
                    and any(changes.get(name) in (CLEAN, MAYBE) for changes in live):
                level = MAYBE
            self.put(name, level)
        return True

    def unlink(self, name: str) -> None:
        for other in self.links.pop(name, ()):
            self.links.get(other, set()).discard(name)

    def linked(self, name: str) -> set:
        """`name` and every name of the same object."""
        out, todo = {name}, [name]
        while todo:
            more = self.links.get(todo.pop(), set()) - out
            out |= more
            todo += more
        return out

    def removed(self, name: str, key) -> None:
        """The field `key` of `name` is deleted, popped or overwritten by something else. A local
        container that held the event under that key alone may no longer hold it."""
        if key is not None and name in self.boxes and self.stored.get(name) == {key} and self.env.get(name) == SURE:
            self.put(name, MAYBE)
            self.struck.add(name)

    def bind(self, name: str, level: int, source: str = "") -> None:
        self.unlink(name)
        if source and source != name:
            self.links.setdefault(name, set()).add(source)
            self.links.setdefault(source, set()).add(name)
        self.put(name, level)

    def strip(self, name: str, key: Optional[str] = None) -> None:
        """The field `key` of `name` (None: not known which) is removed or overwritten, here and in
        every name of that object."""
        self.struck |= self.linked(name)
        if name in self.copies:  # its own object: what is taken out is gone from what it holds
            if key is not None and (key in _HEADERS or sensitive_name(key)):
                if key in _HEADERS or name not in self.wholes:
                    self.wholes.discard(name)
                    self.put(name, CLEAN)
                elif self.env.get(name, CLEAN) > MAYBE:  # one secret out, the headers stay
                    self.put(name, MAYBE)
            elif key is None and self.env.get(name) == SURE:
                self.put(name, MAYBE)
            return
        todo = [name]
        while todo:
            n = todo.pop()
            if self.env.get(n) == SURE:
                self.put(n, MAYBE)
                todo += self.links.get(n, ())

    # -- values ----------------------------------------------------------

    def level(self, expr) -> int:
        """SURE or MAYBE when `expr` is what a name of that level holds, else CLEAN."""
        if holds(expr, View(self.env, SURE), View(self.env, SURE, self.packed), self.lists):
            return SURE
        if holds(expr, View(self.env, MAYBE), View(self.env, MAYBE, self.packed), self.lists):
            return MAYBE
        return CLEAN

    def mentions(self, node) -> bool:
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Name):
                if self.env.get(n.id, CLEAN) >= MAYBE:
                    return True
            elif not (isinstance(n, ast.Call) and (_masking(n) or _dotted(n.func) in _SCALARS)):
                stack.extend(ast.iter_child_nodes(n))
        return False

    def rebound(self, value) -> int:
        """The level of a name bound to `value`."""
        out: Optional[int] = None
        stack = [value]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.IfExp):
                if self.about(n.test):  # each arm is read once: ternaries nest
                    arms = [self.rebound(n.body), self.rebound(n.orelse)]
                    most = max(arms)
                    if any(a in (CLEAN, MAYBE) for a in arms):  # one arm takes the event away
                        most = min(most, MAYBE)
                    out = self.join(out, most)
                else:
                    stack += [n.body, n.orelse]
                continue
            if isinstance(n, ast.BoolOp):
                if isinstance(n.op, ast.And) and all(self.about(v) for v in n.values[:-1]):
                    *before, last = [self.rebound(v) for v in n.values]
                    most = max(before)
                    if last in (CLEAN, MAYBE):  # `event and mask(event)`: else there is nothing
                        most = min(most, MAYBE)
                    out = self.join(out, max(last, most))
                    continue
                if any(isinstance(v, ast.Call) and _masking(v) for v in n.values[:-1]):
                    most = self.rebound(n.values[-1])  # reached only once the mask was called
                    out = self.join(out, min(most, MAYBE))
                    stack += n.values[:-1]
                else:
                    stack += n.values
                continue
            if isinstance(n, (ast.Await, ast.NamedExpr)):
                stack.append(n.value)
                continue
            out = self.join(out, self.leaf(n))
        return CLEAN if out is None else out

    def leaf(self, n) -> int:
        level = self.level(n)
        if level:
            return level
        if isinstance(n, ast.Constant) or (isinstance(n, ast.Dict) and not n.keys) \
                or (isinstance(n, (ast.List, ast.Tuple)) and not n.elts):
            return EMPTY
        if isinstance(n, ast.Subscript):
            if isinstance(n.value, ast.Name) and n.value.id in self.bags and const(n.slice) in self.bag_keys:
                return SURE
            return CLEAN
        if isinstance(n, ast.Call):
            f = n.func
            method = f.attr if isinstance(f, ast.Attribute) else ""
            key = const(n.args[0]) if n.args else None
            if method == "get" and isinstance(f.value, ast.Name) and f.value.id in self.bags and key in self.bag_keys:
                return SURE
            if _masking(n) or method == "get" or _dotted(f) in _COPIES or _dotted(f) in _SCALARS:
                return CLEAN
            if method == "pop":
                return self.level(f.value) if key in PARTS else CLEAN
            return MAYBE if self.mentions(n) else CLEAN
        if isinstance(n, (ast.List, ast.Tuple, ast.Set, ast.Starred)):
            return MAYBE if self.mentions(n) else CLEAN
        return CLEAN

    def source(self, value) -> str:
        """The name whose object `value` is, or is a part of."""
        while isinstance(value, ast.BoolOp):
            value = value.values[0]
        if isinstance(value, ast.Name):
            return value.id
        if isinstance(value, ast.Subscript) and const(value.slice) in PARTS:
            return root(value)
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "get" \
                and value.args and const(value.args[0]) in PARTS:
            return root(value.func.value)
        return ""

    def picked(self, value) -> bool:
        """`value` is shown not to be the event: a constant, a structure, a field, a masked value."""
        if isinstance(value, (ast.IfExp, ast.BoolOp)):
            return all(self.picked(v) for v in
                       (value.values if isinstance(value, ast.BoolOp) else (value.body, value.orelse)))
        if isinstance(value, ast.Call):
            return _masking(value) or _dotted(value.func) in _SCALARS \
                or (isinstance(value.func, ast.Attribute) and value.func.attr in ("get", "pop"))
        if isinstance(value, ast.Name):
            return value.id in self.env
        return not isinstance(value, (ast.Attribute, ast.Await))

    def named(self, name: str, value) -> int:
        """The level of `name` once `value` is bound to it."""
        level = self.rebound(value)
        old = self.env.get(name, CLEAN)
        if level == MAYBE and name not in self.tracked and old == CLEAN and not self.level(value):
            return CLEAN  # a local made by a call that was handed the event is not the event
        if level == CLEAN and name in self.eventish and not self.picked(value):
            return MAYBE
        if level == CLEAN and name in self.bag_keys and old >= MAYBE and root(value) == name \
                and not (isinstance(value, ast.Call) and _masking(value)):
            return MAYBE  # the event under its own name, unwrapped: a part that may be all it carries
        return level

    def assign(self, target, value) -> None:
        if isinstance(target, ast.Name):
            old = self.env.get(target.id, CLEAN)
            level = self.named(target.id, value)
            # its own name parsed again is not proven a copy: what is taken out after leaves REVIEW
            copy = level >= MAYBE and is_copy(value, self.copies) and not (old >= MAYBE and _parsed(value))
            records = is_records(value, View(self.env, MAYBE), self.lists)
            whole = level >= MAYBE and is_whole(value, self.wholes)
            (self.boxes.add if isinstance(value, (ast.Dict, ast.List, ast.Set, ast.ListComp, ast.SetComp, ast.DictComp))
             or (isinstance(value, ast.Call) and (_dotted(value.func) in _CONTAINERS | _COPIES
                                                  or getattr(value.func, "attr", "") == "copy"))
             else self.boxes.discard)(target.id)
            if level >= MAYBE:
                self.stored.setdefault(target.id, set()).update(self.under(value))
            (self.wholes.add if whole else self.wholes.discard)(target.id)
            self.bind(target.id, level, "" if copy else self.source(value))
            (self.copies.add if copy else self.copies.discard)(target.id)
            (self.lists.add if records else self.lists.discard)(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            paired = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            if paired:
                levels = [self.rebound(v) for v in value.elts]
            elif isinstance(value, ast.Name) and value.id in self.packed:
                levels = [self.env.get(value.id, CLEAN)] + [CLEAN] * (len(target.elts) - 1)
            else:
                levels = [self.rebound(value)] * len(target.elts)
            for i, (t, level) in enumerate(zip(target.elts, levels)):
                if isinstance(t, ast.Starred):
                    t = t.value
                if isinstance(t, ast.Name):
                    self.bind(t.id, level)
                    if level >= MAYBE:
                        self.stored.setdefault(t.id, set()).add(None)
                else:  # a write into an object, not a new binding of its name
                    self.store(t, value.elts[i] if paired else value)
        else:
            self.store(target, value)

    def under(self, value) -> set:
        """The keys of the new value `value` that hold the event; {None} when that is not known."""
        if isinstance(value, ast.Dict):
            keys = {const(k) for k, v in zip(value.keys, value.values) if self.level(v)}
            if keys:
                return keys
        return {None}

    def store(self, target, value) -> None:
        """`value` is written into the object `target` belongs to."""
        name = root(target)
        if not name:
            return
        held = self.level(value)
        key = None
        if isinstance(target, ast.Subscript):
            plain = isinstance(target.value, ast.Name)
            for k in self.keys_of(target.slice):
                if not held:
                    if k is None or k in PARTS or sensitive_name(k):
                        self.strip(name, k)
                    if plain:
                        self.removed(name, k)
            key = const(target.slice) if plain else None
        self.fill(name, held, key)

    def fill(self, name: str, held: int, key: Optional[str] = None) -> None:
        """Something holding the event is put into `name` (under `key`): a local container holds it
        until it is bound anew, under every name it has, as does a name that held nothing."""
        if not held:
            return
        names = self.linked(name)
        for n in names:
            self.stored.setdefault(n, set()).add(key)
        if self.env.get(name) in (None, EMPTY) or (names & self.boxes and held > self.env.get(name)):
            for n in names:
                if held > self.env.get(n, CLEAN):
                    self.put(n, held)

    def mutate(self, call: ast.Call) -> None:
        f = call.func
        if not isinstance(f, ast.Attribute):
            return
        name = root(f.value)
        if not name:
            return
        if f.attr in ("pop", "popitem"):
            for key in self.keys_of(call.args[0] if call.args else None):
                if key is None or key in PARTS or sensitive_name(key):
                    self.strip(name, key)
        elif f.attr == "clear":
            self.bind(name, CLEAN)
        elif f.attr == "update":
            pairs = [(k.arg, k.value) for k in call.keywords]
            for a in call.args:
                if isinstance(a, ast.Dict):
                    pairs += [(const(k), v) for k, v in zip(a.keys, a.values)]
                else:
                    self.fill(name, self.level(a))
            for key, v in pairs:
                held = self.level(v)
                if not held and key is not None:
                    if key in PARTS or sensitive_name(key):
                        self.strip(name, key)
                    self.removed(name, key)
                self.fill(name, held, key)
        elif f.attr in _FILLS:
            for a in list(call.args) + [k.value for k in call.keywords]:
                self.fill(name, self.level(a))

    def keys_of(self, node) -> list:
        """The constant keys `node` may be; [None] when they are not known."""
        if isinstance(node, ast.Name) and node.id in self.consts:
            return self.consts[node.id]
        if isinstance(node, ast.Name) and node.id in self.loop_keys:
            return []  # read after the loop (`unlisted`)
        return [const(node)]

    def scan(self, expr) -> None:
        """Every call of `expr`, in source order, with the environment as it is there."""
        stack = [expr]
        while stack:
            n = stack.pop()
            if n is None:
                continue
            if isinstance(n, ast.Call):
                self.visit(n, self.env)
                self.mutate(n)
            elif isinstance(n, ast.NamedExpr):
                self.scan(n.value)
                self.assign(n.target, n.value)
                continue
            stack.extend(reversed(list(ast.iter_child_nodes(n))))

    # -- statements ------------------------------------------------------

    def block(self, body: list) -> bool:
        """False when the block always leaves the function."""
        for st in body:
            if not self.statement(st):
                return False
        return True

    def statement(self, st) -> bool:
        if isinstance(st, ast.Assign):
            self.scan(st.value)
            for t in st.targets:
                self.assign(t, st.value)
        elif isinstance(st, ast.AnnAssign):
            if st.value is not None:
                self.scan(st.value)
                self.assign(st.target, st.value)
        elif isinstance(st, ast.AugAssign):
            self.scan(st.value)
            name = root(st.target)
            if isinstance(st.value, ast.Dict):
                for k, v in zip(st.value.keys, st.value.values):
                    key = const(k)
                    if not self.level(v) and key is not None and (key in PARTS or sensitive_name(key)):
                        self.strip(name, key)
            held = self.level(st.value)
            if name and held > self.env.get(name, CLEAN):
                self.put(name, held)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                if isinstance(t, ast.Subscript):
                    for key in self.keys_of(t.slice):
                        if key is None or key in PARTS or sensitive_name(key):
                            self.strip(root(t), key)
                        if isinstance(t.value, ast.Name):
                            self.removed(t.value.id, key)
                elif isinstance(t, ast.Name):
                    self.bind(t.id, CLEAN)
        elif isinstance(st, ast.Expr):
            self.scan(st.value)
            call = st.value.value if isinstance(st.value, ast.Await) else st.value
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "pop" \
                    and isinstance(call.func.value, ast.Name) and call.args:
                for key in self.keys_of(call.args[0]):  # popped for nothing but to be gone
                    self.removed(call.func.value.id, key)
            if isinstance(call, ast.Call) and _masking(call):  # masks what it is handed, in place
                own = [call.func.value] if isinstance(call.func, ast.Attribute) else []
                for a in own + list(call.args) + [k.value for k in call.keywords]:
                    self.strip(root(a), "headers" if root(a) in self.copies else None)
        elif isinstance(st, (ast.Return, ast.Raise)):
            for child in ast.iter_child_nodes(st):
                self.scan(child)
            if isinstance(st, ast.Return) and st.value is not None:
                self.returned_at(st, self.in_nested)
            return False
        elif isinstance(st, ast.If):
            return self.choose(st)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self.scan(st.iter)
            targets = [n.id for n in ast.walk(st.target) if isinstance(n, ast.Name)]
            if is_records(st.iter, View(self.env, MAYBE), self.lists):
                if isinstance(st.iter, ast.Call) and _dotted(st.iter.func) == "enumerate":
                    targets = targets[-1:]
                held = SURE if is_records(st.iter, View(self.env, SURE), self.lists) else MAYBE
            else:
                held = self.iterated(st.iter)
            if isinstance(st.target, ast.Name) and isinstance(st.iter, (ast.Tuple, ast.List, ast.Set)) \
                    and st.iter.elts and all(const(e) is not None for e in st.iter.elts) and not st.orelse:
                self.consts[st.target.id] = [const(e) for e in st.iter.elts]
                self.bind(st.target.id, CLEAN)
                return self.block(st.body)  # names written out: it runs, for each of them
            outer = set(self.loop_keys)
            stripped = self.unlisted(st)
            self.loop(st, targets, held)
            self.loop_keys = outer
            for name in stripped:
                if name in self.copies:
                    self.wholes.discard(name)
                    self.put(name, CLEAN)
                elif not self.eventish:  # a helper: REVIEW; a handler file that logs its event stays certain
                    self.strip(name)
        elif isinstance(st, ast.While):
            self.scan(st.test)
            self.loop(st, [], CLEAN)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                self.scan(item.context_expr)
                if item.optional_vars is not None:
                    held = self.level(item.context_expr)
                    for n in ast.walk(item.optional_vars):
                        if isinstance(n, ast.Name):
                            self.bind(n.id, self.taken(n.id, held, item.context_expr))
            if any(isinstance(i.context_expr, ast.Call) and _dotted(i.context_expr.func).endswith("suppress")
                   for i in st.items):  # the body may stop anywhere and the function goes on
                branch, struck = self.broken_off(st.body)
                self.merge([(True, {}), branch], struck)
                return True
            return self.block(st.body)
        elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            return self.attempt(st)
        elif type(st).__name__ == "Match":
            self.scan(st.subject)
            last = st.cases[-1]
            every = last.guard is None and type(last.pattern).__name__ == "MatchAs" and last.pattern.pattern is None
            branches = [] if every else [(True, {})]
            doubt = self.about(st.subject)
            for case in st.cases:
                self.scan(case.guard)
                doubt = doubt and (case.guard is None or self.about(case.guard))
                branches.append(self.branch(lambda body=case.body: self.block(body)))
            return self.merge(branches, doubt)
        elif isinstance(st, _DEFS):
            for d in st.decorator_list + st.args.defaults + st.args.kw_defaults:
                self.scan(d)
            for n in ast.walk(st):  # it rebinds the outer name, at a time that is not known
                if isinstance(n, ast.Nonlocal):
                    for name in n.names:
                        self.strip(name)
            self.nested.append(st)
        elif isinstance(st, ast.ClassDef):
            return self.block(st.body)
        else:
            for child in ast.iter_child_nodes(st):
                self.scan(child)
        return True

    def taken(self, name: str, held: int, source) -> int:
        """The level of a name a loop or `with` takes from `source`."""
        if held == CLEAN and name in self.eventish and isinstance(source, ast.Call):
            return MAYBE
        return held

    def iterated(self, expr) -> int:
        """The level of each item of `expr`: what a list written in place holds."""
        if isinstance(expr, (ast.Tuple, ast.List)) and expr.elts:
            return self.level(ast.BoolOp(op=ast.Or(), values=expr.elts))
        return CLEAN

    def choose(self, st: ast.If) -> bool:
        branches: list = []
        doubt = True  # every test of the chain reads the event
        while True:  # an `elif` chain is read in one level
            self.scan(st.test)
            doubt = doubt and self.about(st.test)
            branches.append(self.branch(lambda body=st.body: self.block(body)))
            if len(st.orelse) == 1 and isinstance(st.orelse[0], ast.If):
                st = st.orelse[0]
                continue
            if not st.orelse and len(branches) == 1 and branches[0][0]:
                changed = branches[0][1]
                branches.append(self.branch(lambda st=st, changed=changed: self.absent(st, changed)))
            else:
                branches.append(self.branch(lambda body=st.orelse: self.block(body)))
            return self.merge(branches, doubt)

    def absent(self, st: ast.If, changed: dict) -> None:
        """The path past an `if` with no `else`: where the test found nothing to take out, there is
        nothing to take out there either. `if data:` masking `data`; `if 'headers' in data:` (or
        `data.get('headers')`) removing or overwriting that field of `data`."""
        test = st.test
        if isinstance(test, ast.Name):
            if test.id in changed:
                self.put(test.id, CLEAN)
            return
        name = key = None
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In):
            name, key = test.comparators[0], const(test.left)
        elif isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr == "get" \
                and len(test.args) == 1:
            name, key = test.func.value, const(test.args[0])
        elif isinstance(test, ast.Subscript):
            name, key = test.value, const(test.slice)
        if not isinstance(name, ast.Name) or key is None or name.id not in changed \
                or not (key in _HEADERS or sensitive_name(key)):
            return
        if any(isinstance(n, ast.Name) and n.id == name.id and isinstance(n.ctx, ast.Store)
               for body in st.body for n in ast.walk(body)):
            return
        if any((name.id, key) == (n, const(k)) for n, k, _gone in _strips(st.body)):
            self.strip(name.id, key)

    def unlisted(self, st) -> set:
        """The names a loop over a collection that is not written out takes fields out of, by its own
        loop name: which fields go is not known, so it is judged once, after the loop."""
        targets = {n.id for n in ast.walk(st.target) if isinstance(n, ast.Name)}
        found = [(n, k.id) for n, k, gone in _strips(st.body) if gone and isinstance(k, ast.Name) and k.id in targets]
        self.loop_keys |= {k for _n, k in found}
        return {n for n, _k in found}

    def loop(self, st, targets: list, held: int) -> None:
        def once() -> None:
            self.enter(st, targets, held)
            self.block(st.body)  # leaving it early still reaches what follows the loop

        doubt = isinstance(st, ast.While) and self.about(st.test)
        self.merge([(True, {}), (True, self.branch(once)[1])], doubt)
        if st.orelse:
            self.merge([(True, {}), self.branch(lambda: self.block(st.orelse))])

    def enter(self, st, targets: list, held: int) -> None:
        """Bind the names a loop takes, at the start of one round of it."""
        for name in targets:
            self.bind(name, self.taken(name, held, getattr(st, "iter", None)))

    def broken_off(self, body: list) -> tuple:
        """(the branch of `body`, the names a failure of which leaves in doubt): where every
        statement reads the event, what made it stop is what the data is."""
        outer, self.struck = self.struck, set()
        branch = self.branch(lambda: self.block(body))
        struck = self.struck
        self.struck = outer | struck
        return branch, struck if struck and all(self.about(st) for st in body) else set()

    def attempt(self, st) -> bool:
        (body_falls, body), struck = self.broken_off(st.body)

        def success() -> bool:
            for name, level in body.items():
                self.put(name, level)
            return self.block(st.orelse)

        def handled(h) -> bool:
            for name, level in body.items():  # the body stopped anywhere
                self.put(name, self.join(level, self.env.get(name)))
            self.caught(h)
            falls = self.block(h.body)
            self.released(h)
            return falls

        falls, changes = self.branch(success)
        branches = [(body_falls and falls, changes)]
        branches += [self.branch(lambda h=h: handled(h)) for h in st.handlers]
        before = {name: self.env.get(name) for name in body}
        falls = self.merge(branches, struck if st.handlers else ())
        raised: dict = {}
        if st.finalbody:  # it runs even when the body stopped before its end
            for name, level in before.items():
                now = self.env.get(name)
                if self.join(level, now) != now:
                    raised[name] = now, self.join(level, now)
                    self.put(name, raised[name][1])
        ends = self.block(st.finalbody)
        for name, (now, level) in raised.items():  # what follows is reached only the ordinary way
            if self.env.get(name) == level:
                self.put(name, now)
        return ends and falls


def _strips(body: list):
    """(name, key expression, gone) of every field a statement list removes from or overwrites in a
    name; `gone`: popped, deleted, or overwritten by a constant or a masked value."""
    for st in body:
        blank: set = set()  # targets given a value that is not what was there
        for n in ast.walk(st):
            if isinstance(n, ast.Assign) and (isinstance(n.value, ast.Constant)
                                              or (isinstance(n.value, ast.Call) and _masking(n.value))):
                blank |= {id(t) for t in n.targets}
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "pop" \
                    and isinstance(n.func.value, ast.Name) and n.args:
                yield n.func.value.id, n.args[0], True
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)) \
                    and isinstance(n.value, ast.Name):
                yield n.value.id, n.slice, isinstance(n.ctx, ast.Del) or id(n) in blank


# -- the text of an exception -----------------------------------------------------------------

EXC = 3  # the name is the caught exception itself: its text is made from it
_MAX_PATHS = 200  # keys and attributes of one name followed one by one; reading them is linear in this
_TRACEBACK = frozenset({"traceback.format_exc", "traceback.format_exception", "traceback.format_tb"})
_AS_TEXT = frozenset({"str", "repr", "format", "ascii"})
_CARRIES = frozenset({"dict", "list", "tuple", "set", "sorted", "reversed", "copy.copy", "copy.deepcopy",
                      "base64.b64encode", "b64encode"})
_TEXT_METHODS = frozenset({"replace", "strip", "lstrip", "rstrip", "split", "splitlines", "upper", "lower", "title",
                           "encode", "decode", "copy", "get", "pop", "values", "items", "getvalue"})
_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical"})


def _reading(node) -> tuple:
    """`_path`, with `.get('key')` read as `['key']`."""
    keys: list = []
    while True:
        if isinstance(node, ast.Attribute):
            keys.append(node.attr)
        elif isinstance(node, ast.Subscript) and const(node.slice) is not None:
            keys.append(const(node.slice))
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            keys.append(node.slice.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                and node.args and const(node.args[0]) is not None:
            keys.append(const(node.args[0]))
            node = node.func
        else:
            break
        node = node.value
    return (node.id, *reversed(keys)) if isinstance(node, ast.Name) else ()


def _error_text(keys: tuple) -> bool:
    """These keys of an exception give its text: `args`, `message`, or a client error's `response`
    (all of it, its `Error` or that `Message`)."""
    return keys[0] in ("args", "message") \
        or (keys[0] == "response" and keys[1:] in ((), ("Error",), ("Error", "Message")))


def _path(node) -> tuple:
    """(name, key, ...) of `name['key'].attr`; () for anything else."""
    keys: list = []
    while True:
        if isinstance(node, ast.Attribute):
            keys.append(node.attr)
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
                and isinstance(node.slice.value, (str, int)):
            keys.append(node.slice.value)
        else:
            break
        node = node.value
    return (node.id, *reversed(keys)) if isinstance(node, ast.Name) else ()


class TextFlow(Flow):
    """The same walk for the text of a caught exception: which names, keys and attributes hold it
    when the function returns. `found(ret, level)` hears of each return that carries it."""

    def __init__(self, fn, errors: set, handling: bool, found: Callable):
        super().__init__(fn, set(), set(), set(), lambda call, env: None)
        self.env.update(dict.fromkeys(errors, EXC))
        self.handling, self.found = int(handling), found
        self.subs: dict = {}  # name -> the keys and attributes of it that were written
        self.dicts: set = set()  # names bound to a dictionary
        self.records: set = set()  # names bound to one item of a container
        # name -> [what is in no known field, {field: level}, level of its keys, keys were written]
        self.shapes: dict = {}

    def caught(self, handler) -> None:
        self.handling += 1
        if handler.name:
            self.forget(handler.name)
            self.put(handler.name, EXC)

    def released(self, handler) -> None:
        self.handling -= 1
        if handler.name:
            self.put(handler.name, CLEAN)

    def strip(self, name: str, key: Optional[str] = None) -> None:
        pass

    def about(self, node) -> bool:
        return False  # the text is there or not whatever a test reads

    def removed(self, name: str, key) -> None:
        """A field deleted or popped from a record is gone from it."""
        if key is None:
            return
        for path in self.subs.get(name, ()):
            if path[:2] == (name, key) and path in self.env:
                self.put(path, CLEAN)

    def alias(self, name: str, other: str) -> None:
        """`name = other`, a record or a container: the same fields under a second name."""
        self.forget(name)
        self.put(name, self.env.get(other, CLEAN))
        for path in sorted((p for p in self.subs.get(other, ()) if p in self.env), key=len):
            self.write((name, *path[1:]), self.env[path])
        for names in (self.dicts, self.records):
            (names.add if other in names else names.discard)(name)
        if other in self.shapes:
            self.shapes[name] = self.shapes[other]
        else:
            self.shapes.pop(name, None)

    def bind(self, name: str, level: int, source: str = "") -> None:
        self.shapes.pop(name, None)
        self.forget(name)
        self.put(name, level)

    def taken(self, name: str, held: int, source) -> int:
        return held

    def returned_at(self, st, nested: bool) -> None:
        level = self.level(st.value, True)
        if level:
            self.found(st, MAYBE if nested else level)

    # -- reading -----------------------------------------------------------

    def whole(self, name: str) -> int:
        """The name and everything written into it."""
        level = self.env.get(name, CLEAN)
        for path in self.subs.get(name, ()):
            level = max(level, self.env.get(path, CLEAN))
        return level

    def part(self, path: tuple) -> int:
        """One key or attribute: what was last written there, else what the object holds."""
        below = [self.env[p] for p in self.subs.get(path[0], ()) if p[:len(path)] == path and p in self.env]
        if below:
            return max(below)
        for end in range(len(path) - 1, 1, -1):
            if path[:end] in self.env:
                return self.env[path[:end]]
        shape = self.shapes.get(path[0])
        if shape and len(path) > 2 and isinstance(path[1], int) and not shape[3]:  # one field of one item
            return max(shape[1].get(path[2], CLEAN), min(shape[0], MAYBE))
        return self.env.get(path[0], CLEAN)

    def level(self, expr, returned: bool = False) -> int:
        """SURE when `expr` carries the text, MAYBE when an unread call was handed it. A call
        written in the return itself counts in full."""
        out = CLEAN
        stack = [(expr, False, SURE)]  # (node, its text is what is used, the most it can count)
        while stack:
            n, text, cap = stack.pop()

            def note(level: int) -> None:
                nonlocal out
                if level == EXC:
                    level = SURE if text else CLEAN
                out = max(out, min(level, cap))

            def then(nodes, as_text=text, most=cap) -> None:
                stack.extend((x, as_text, most) for x in nodes if x is not None)

            if isinstance(n, (ast.Attribute, ast.Subscript, ast.Call)):
                read = _reading(n)
                if len(read) > 1 and self.env.get(read[0]) == EXC and read[1] in ("args", "message", "response"):
                    if _error_text(read[1:]):
                        out = max(out, min(SURE, cap))
                    continue

            if isinstance(n, ast.Name):
                note(self.whole(n.id))
            elif isinstance(n, (ast.Attribute, ast.Subscript)):
                path = _path(n)
                if path and self.env.get(path[0]) == EXC:
                    continue
                if isinstance(n, ast.Subscript) and not path and isinstance(n.value, ast.Name) \
                        and n.value.id in self.records:  # which field is read is not known
                    then([n.value], most=min(cap, MAYBE))
                elif path:
                    note(self.part(path))
                else:
                    then([n.value])
            elif isinstance(n, ast.JoinedStr):
                then([v.value for v in n.values if isinstance(v, ast.FormattedValue)], True)
            elif isinstance(n, ast.BinOp):
                if isinstance(n.op, (ast.Add, ast.Mod, ast.BitOr)):
                    then([n.left, n.right], True)
            elif isinstance(n, ast.Dict):
                then(list(n.keys) + list(n.values))
            elif isinstance(n, (ast.List, ast.Tuple, ast.Set)):
                then(n.elts)
            elif isinstance(n, ast.IfExp):
                then([n.body, n.orelse])
            elif isinstance(n, ast.BoolOp):
                then(n.values)
            elif isinstance(n, (ast.Await, ast.NamedExpr, ast.Starred)):
                then([n.value])
            elif isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                opaque, fields = self.comprehension(n)
                level = max([opaque, *fields.values()])
                note(min(level, MAYBE) if self.filtered(n) else level)
            elif isinstance(n, ast.Call):
                name = _dotted(n.func)
                method = n.func.attr if isinstance(n.func, ast.Attribute) else ""
                args = list(n.args) + [k.value for k in n.keywords]
                if name in _TRACEBACK:
                    if self.handling or any(isinstance(a, ast.Name) and self.env.get(a.id) == EXC for a in args):
                        out = max(out, min(SURE, cap))
                elif _masking(n) or name in _SCALARS or name == "print" or method in _LOG_METHODS:
                    continue
                elif name in _AS_TEXT:
                    then(args, True)
                elif name == "json.dumps":
                    default = next((k.value for k in n.keywords if k.arg == "default"), None)
                    then(n.args[:1], default is not None and _dotted(default) in _AS_TEXT)
                elif name in _CARRIES and len(args) == 1 and self.mapping(args[0]):
                    note(self.items(args[0])[0])  # the keys of a dictionary
                elif method == "keys" and self.mapping(n.func.value):
                    note(self.items(n.func.value)[0])
                elif name in _CARRIES:
                    then(args)
                elif method in ("format", "join"):
                    then(args + [n.func.value], True)
                elif method == "get" and n.args and const(n.args[0]) is not None and _path(n.func.value):
                    note(self.part(_path(n.func.value) + (const(n.args[0]),)))
                elif method == "get" and isinstance(n.func.value, ast.Name) and n.func.value.id in self.records:
                    then([n.func.value], most=min(cap, MAYBE))
                elif method in _TEXT_METHODS:
                    then([n.func.value])
                else:  # not read: it may answer with what it was handed
                    most = cap if returned else MAYBE
                    for a in args + ([n.func.value] if method else []):
                        # of records with the text in one field, it may take only the others
                        then([a], text, min(most, MAYBE) if self.beside(a) else most)
        return out

    # -- writing -----------------------------------------------------------

    def forget(self, name: str) -> None:
        for path in self.subs.get(name, ()):
            self.put(path, None)

    def write(self, path: tuple, level: int) -> None:
        known = self.subs.setdefault(path[0], set())
        if len(known) >= _MAX_PATHS and path not in known:  # not followed: the object may hold it
            self.fill(path[0], min(level, MAYBE))
            return
        for other in known:
            if other[:len(path)] == path:
                self.put(other, None)
        known.add(path)
        self.put(path, level)

    def value_of(self, value) -> int:
        if isinstance(value, ast.Name) and self.env.get(value.id) == EXC:
            return EXC
        return self.level(value)

    def assign(self, target, value) -> None:
        if isinstance(target, ast.Name):
            name = target.id
            if isinstance(value, ast.Name) and value.id != name and self.env.get(value.id) != EXC \
                    and (value.id in self.subs or value.id in self.shapes):
                self.alias(name, value.id)
                return
            if isinstance(value, ast.DictComp):
                self.keyed(name, value)
                return
            container = self.items(value) if self.is_container(value) else None
            exc = _reading(value)
            (self.dicts.add if isinstance(value, (ast.Dict, ast.DictComp))
             or (isinstance(value, ast.Call) and _dotted(value.func) in _DICTS) else self.dicts.discard)(name)
            taken = self.item_of(value)
            if taken is not None:
                self.hold(target, *taken)
                return
            self.records.discard(name)
            self.shapes.pop(name, None)
            if isinstance(value, ast.Dict) and value.keys and all(const(k) is not None for k in value.keys):
                levels = [self.value_of(v) for v in value.values]
                self.forget(name)
                self.put(name, CLEAN)
                for k, level in zip(value.keys, levels):
                    self.write((name, const(k)), level)
                return
            level = self.value_of(value)
            self.forget(name)
            response = len(exc) > 1 and self.env.get(exc[0]) == EXC \
                and exc[1:] in (("response",), ("response", "Error"))
            self.put(name, CLEAN if response else level)  # of a kept response only the message is text
            if container and name not in self.dicts and (container[0] or any(container[1].values())):
                self.shapes[name] = [container[0], dict(container[1]), CLEAN, False]
            if response:
                inner = (name, "Error") if exc[1:] == ("response",) else (name,)
                self.write(inner + ("Code",), CLEAN)
                self.write(inner + ("Message",), SURE)
        elif isinstance(target, (ast.Tuple, ast.List)):
            pairs = zip(target.elts, value.elts) \
                if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) \
                else ((t, value) for t in target.elts)
            for t, v in list(pairs):
                self.assign(t, v)
        else:
            path = _path(target)
            if len(path) > 1:
                self.write(path, self.value_of(value))
            else:
                if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) \
                        and target.value.id in self.dicts:  # a dictionary filled key by key
                    self.hold_in(target.value.id, self.record_of(value), self.level(target.slice))
                self.fill(root(target), self.level(value))

    def keyed(self, name: str, value: ast.DictComp) -> None:
        """`name = {key: value for ...}`: its keys and its values are known apart."""
        level = self.level(value)
        if self.filtered(value):
            level = min(level, MAYBE)
        key, record = self.comprehension(value, apart=True)
        self.forget(name)
        self.records.discard(name)
        self.shapes.pop(name, None)
        self.dicts.add(name)
        self.put(name, level)
        if level:
            self.shapes[name] = [record[0], dict(record[1]), key, True]

    # -- containers --------------------------------------------------------

    def mutate(self, call: ast.Call) -> None:
        f = call.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and call.args:
            name = f.value.id
            if f.attr in ("append", "add", "insert", "appendleft") and name not in self.dicts:
                self.hold_in(name, self.record_of(call.args[-1]))
                return
            if f.attr == "extend" and name not in self.dicts:
                self.hold_in(name, self.items(call.args[0]))
                return
            if f.attr == "setdefault" and name in self.dicts and len(call.args) == 2:
                self.hold_in(name, self.record_of(call.args[1]), self.level(call.args[0]))
                return
        if isinstance(f, ast.Attribute) and f.attr in ("append", "add") and call.args \
                and isinstance(f.value, ast.Subscript) and const(f.value.slice) is None \
                and isinstance(f.value.value, ast.Name) and f.value.value.id in self.dicts:
            # a dictionary of lists, filled under a key
            self.hold_in(f.value.value.id, (self.level(call.args[0]), {}), self.level(f.value.slice))
            return
        super().mutate(call)
        shape = self.shapes.get(root(f.value)) if isinstance(f, ast.Attribute) else None
        if shape and (f.attr == "update" or f.attr in _FILLS):
            shape[0] = max(shape[0], min(self.env.get(root(f.value), CLEAN), SURE))

    def hold_in(self, name: str, record: tuple, key: Optional[int] = None) -> None:
        """One more item of the container `name`; `key`: it is stored under a key of that level."""
        opaque, fields = record
        shape = self.shapes.get(name)
        if shape is None:
            shape = self.shapes[name] = [max(self.env.get(name, CLEAN), CLEAN), {}, CLEAN, False]
        shape[0] = max(shape[0], opaque)
        for k, level in fields.items():
            if k in shape[1] or len(shape[1]) < _MAX_PATHS:
                shape[1][k] = max(shape[1].get(k, CLEAN), level)
            else:  # not followed: a field that is not known
                shape[0] = max(shape[0], level)
        if key is not None:
            shape[2], shape[3] = max(shape[2], key), True
        self.fill(name, max([opaque, key or CLEAN, *fields.values()]))

    def item_of(self, value) -> Optional[tuple]:
        """`record_of` the item when `value` takes one out of a container by place (`rows[0]`,
        `rows[i]`, `rows.pop()`); None for anything else."""
        if isinstance(value, ast.Subscript) and const(value.slice) is None and not isinstance(value.slice, ast.Slice):
            box = value.value
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "pop":
            box = value.func.value
        else:
            return None
        if not isinstance(box, ast.Name) or box.id not in self.shapes:
            return None
        return self.pairs(box.id)[1] if self.mapping(box) else self.items(box)

    def mapping(self, expr) -> bool:
        """`expr` is a dictionary whose values were written one by one, so its keys are known apart."""
        if not isinstance(expr, ast.Name):
            return False
        shape = self.shapes.get(expr.id)
        return bool(shape and shape[3]) or (expr.id in self.dicts and bool(self.subs.get(expr.id)))

    @staticmethod
    def is_container(value) -> bool:
        return isinstance(value, (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp)) \
            or (isinstance(value, ast.Call) and _dotted(value.func) in _CARRIES)

    def record_of(self, value) -> tuple:
        """(the level of what is in no known field, {field: level}) of one value put in a container."""
        if isinstance(value, ast.Dict):
            opaque, fields = CLEAN, {}
            for k, v in zip(value.keys, value.values):
                if const(k) is not None:
                    fields[const(k)] = self.level(v)
                else:
                    opaque = max(opaque, self.level(v), self.level(k) if k is not None else CLEAN)
            return opaque, fields
        if isinstance(value, (ast.Tuple, ast.List)) and not any(isinstance(e, ast.Starred) for e in value.elts):
            return CLEAN, {i: self.level(e) for i, e in enumerate(value.elts)}
        if isinstance(value, ast.Name) and value.id in self.subs:
            fields = {p[1]: self.env[p] for p in self.subs[value.id] if len(p) == 2 and p in self.env}
            if fields:
                level = self.env.get(value.id, CLEAN)
                return (CLEAN if level == EXC else level), fields
        return self.level(value), {}

    def pairs(self, name: str) -> tuple:
        """(a key, a value) of the dictionary `name`, as `record_of` gives them."""
        shape = self.shapes.get(name)
        if shape and shape[3]:
            return (shape[2], {}), (shape[0], shape[1])
        return (CLEAN, {}), (self.whole(name), {})

    def items(self, expr) -> tuple:
        """(the level of what is in no known field, {field: level}) of one item of `expr`."""
        if isinstance(expr, ast.Name):
            if self.mapping(expr):
                return self.pairs(expr.id)[0]
            shape = self.shapes.get(expr.id)
            if shape:
                own = self.env.get(expr.id, CLEAN)  # raised by a write that left no shape
                return max(shape[0], own if own > max([shape[0], *shape[1].values()]) else CLEAN), shape[1]
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            opaque, fields = CLEAN, {}
            for e in expr.elts:
                more, named = self.record_of(e)
                opaque = max(opaque, more)
                for k, level in named.items():
                    fields[k] = max(fields.get(k, CLEAN), level)
            return opaque, fields
        elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self.comprehension(expr)
        elif isinstance(expr, ast.Call):
            method = expr.func.attr if isinstance(expr.func, ast.Attribute) else ""
            if method in ("values", "keys") and isinstance(expr.func.value, ast.Name) \
                    and self.mapping(expr.func.value):
                return self.pairs(expr.func.value.id)[method == "values"]
            if _dotted(expr.func) in ("list", "tuple", "set", "sorted", "reversed", "filter") and expr.args:
                return self.items(expr.args[-1])
        return self.level(expr), {}

    def beside(self, expr) -> bool:
        """`expr` names a collection of records whose text is in one field, beside others."""
        if not isinstance(expr, ast.Name):
            return False
        shape = self.shapes.get(expr.id)
        return bool(shape and shape[0] < SURE and CLEAN in shape[1].values())

    def filtered(self, n) -> bool:
        """A copy of a record with fields that tests the key: which fields stay is not proven."""
        if not isinstance(n, ast.DictComp):
            return False
        for g in n.generators:
            it, target = g.iter, g.target
            if g.ifs and isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr == "items" \
                    and isinstance(it.func.value, ast.Name) and self.subs.get(it.func.value.id) \
                    and isinstance(target, ast.Tuple) and isinstance(target.elts[0], ast.Name):
                key = target.elts[0].id
                if any(isinstance(x, ast.Name) and x.id == key for test in g.ifs for x in ast.walk(test)):
                    return True
        return False

    def comprehension(self, n, apart: bool = False) -> tuple:
        """`record_of` what the comprehension builds, its names bound as a loop would bind them.
        `apart`: of a dictionary, (the level of its keys, `record_of` its values)."""
        out: list = []

        def walk() -> None:
            for g in n.generators:
                self.each(g.target, g.iter)
            if apart:
                out.append((self.level(n.key), self.record_of(n.value)))
            elif isinstance(n, ast.DictComp):
                out.append((max(self.level(n.key), self.level(n.value)), {}))
            else:
                out.append(self.record_of(n.elt))

        shapes = dict(self.shapes)
        self.branch(walk)
        self.shapes = shapes
        return out[0]

    def each(self, target, source) -> None:
        """Bind `target` to one item of `source`."""
        while isinstance(source, ast.Call) and _dotted(source.func) in ("list", "tuple", "sorted", "reversed") \
                and source.args:
            source = source.args[0]
        two = isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == 2
        if two and isinstance(source, ast.Call):
            method = source.func.attr if isinstance(source.func, ast.Attribute) else ""
            if _dotted(source.func) == "enumerate" and source.args:
                self.hold(target.elts[0], CLEAN, {})
                self.each(target.elts[1], source.args[0])
                return
            if method == "items" and isinstance(source.func.value, ast.Name) \
                    and (source.func.value.id in self.dicts or self.mapping(source.func.value)):
                for t, record in zip(target.elts, self.pairs(source.func.value.id)):
                    self.hold(t, *record)
                return
        self.hold(target, *self.items(source))

    def hold(self, target, opaque: int, fields: dict) -> None:
        """Bind `target` to an item: a field that is not known to hold the text is at most MAYBE."""
        unsure = min(opaque, MAYBE)
        if isinstance(target, ast.Name):
            self.shapes.pop(target.id, None)
            self.dicts.discard(target.id)
            self.records.add(target.id)
            self.forget(target.id)
            self.put(target.id, unsure)
            known = self.subs.setdefault(target.id, set())  # all forgotten, so set without a search
            for k, level in [("*", opaque)] * bool(opaque) + [(k, max(v, unsure)) for k, v in fields.items()]:
                known.add((target.id, k))
                self.put((target.id, k), level)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, t in enumerate(target.elts):
                self.hold(t, max(fields.get(i, CLEAN), unsure), {})
        elif isinstance(target, ast.Starred):
            self.hold(target.value, max([opaque, *fields.values()]), {})
        else:
            self.fill(root(target), max([opaque, *fields.values()]))

    def enter(self, st, targets: list, held: int) -> None:
        if isinstance(st, ast.While):
            return
        self.each(st.target, st.iter)

    def fill(self, name: str, held: int, key: Optional[str] = None) -> None:
        if name and held > self.env.get(name, CLEAN):
            self.put(name, held)

    def iterated(self, expr) -> int:
        return self.level(expr)
