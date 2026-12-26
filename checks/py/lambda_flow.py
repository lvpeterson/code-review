"""What each name of a function still holds at every call, for checks/py/lambda_helpers.py.

A name is handed the event (or a whole part of it) and may then be rebound, copied or stripped
before it is logged or handed on. One walk in statement order gives a level per name:

- SURE: it holds what it was handed, on every path to the call;
- MAYBE: masked or rebound on one path only, rebound to something not understood, or stripped in
  place (the rest may still be there);
- CLEAN: rebound, on every path, to something the handler file would not report either: a picked
  field, a copy, a masked value.
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Optional

from checks.py.callgraph import _dotted
from checks.py.rules_logging import sensitive_name

PARTS = frozenset({"headers", "multiValueHeaders", "body", "requestContext"})
CLEAN, EMPTY, MAYBE, SURE = 0, -1, 1, 2  # EMPTY: an empty default, which masks nothing
_SAME_TEXT = frozenset({"json.loads", "json.dumps", "str", "repr"})
_FILLS = frozenset({"append", "extend", "insert", "add", "setdefault"})
_MASKS = frozenset({"mask", "masked", "redact", "redacted", "sanitize", "sanitized", "sanitise", "sanitised",
                    "scrub", "scrubbed", "obfuscate", "obfuscated", "censor", "censored", "anonymize",
                    "anonymized", "anonymise", "anonymised"})
_COPIES = frozenset({"dict", "copy.copy", "copy.deepcopy"})
_SCALARS = frozenset({"len", "type", "bool", "int", "float", "isinstance", "id", "hash"})
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)


def const(node) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def holds(expr, names, packed) -> bool:
    """`expr` is the event, or a whole part of it. A copy (`dict(event)`, `{**event}`) is not: it
    is how a redacted one is made."""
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
            if const(n.slice) in PARTS:
                stack.append(n.value)
        elif isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args and const(n.args[0]) in PARTS:
                stack.append(n.func.value)
            elif _dotted(n.func) in _SAME_TEXT and n.args:
                stack.append(n.args[0])
        elif isinstance(n, ast.JoinedStr):
            stack.extend(v.value for v in n.values if isinstance(v, ast.FormattedValue))
        elif isinstance(n, ast.BinOp):
            stack += [n.left, n.right]
        elif isinstance(n, ast.BoolOp):
            stack += n.values
        elif isinstance(n, ast.IfExp):
            stack += [n.body, n.orelse]
        elif isinstance(n, (ast.Await, ast.NamedExpr)):
            stack.append(n.value)
    return False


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


class Flow:
    def __init__(self, fn, sure: set, maybe: set, packed: set, visit: Callable, bags=frozenset(),
                 bag_keys=frozenset()):
        self.fn, self.visit, self.bags, self.bag_keys = fn, visit, bags, bag_keys
        self.packed = packed
        a = fn.args
        self.env: dict = {p.arg: CLEAN for p in a.posonlyargs + a.args + a.kwonlyargs}
        for p in (a.vararg, a.kwarg):
            if p is not None:
                self.env[p.arg] = CLEAN
        self.env.update(dict.fromkeys(maybe, MAYBE))
        self.env.update(dict.fromkeys(sure, SURE))
        self.links: dict = {}  # name -> the names bound to the same object
        self.journal: list = []
        self.nested: list = []

    def run(self) -> None:
        entry = dict(self.env)
        self.block(self.fn.body)
        # a nested function runs at a time that is not known: what changes after it is made is MAYBE
        for name, before in entry.items():
            self.put(name, join(before, self.env.get(name)))
        k = 0
        while k < len(self.nested):
            node = self.nested[k]
            k += 1
            self.branch(lambda: self.block(node.body))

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

    def merge(self, branches: list) -> bool:
        live = [changes for falls, changes in branches if falls]
        if not live:
            return False
        count: dict = {}
        value: dict = {}
        for changes in live:
            for name, level in changes.items():
                count[name] = count.get(name, 0) + 1
                value[name] = level if count[name] == 1 else join(value[name], level)
        for name, level in value.items():
            if count[name] < len(live):
                level = join(level, self.env.get(name))
            self.put(name, level)
        return True

    def unlink(self, name: str) -> None:
        for other in self.links.pop(name, ()):
            self.links.get(other, set()).discard(name)

    def bind(self, name: str, level: int, source: str = "") -> None:
        self.unlink(name)
        if source and source != name:
            self.links.setdefault(name, set()).add(source)
            self.links.setdefault(source, set()).add(name)
        self.put(name, level)

    def strip(self, name: str) -> None:
        """A field of `name` is removed or overwritten, here and in every name of that object."""
        todo = [name]
        while todo:
            n = todo.pop()
            if self.env.get(n) == SURE:
                self.put(n, MAYBE)
                todo += self.links.get(n, ())

    # -- values ----------------------------------------------------------

    def level(self, expr) -> int:
        """SURE or MAYBE when `expr` is what a name of that level holds, else CLEAN."""
        if holds(expr, View(self.env, SURE), View(self.env, SURE, self.packed)):
            return SURE
        if holds(expr, View(self.env, MAYBE), View(self.env, MAYBE, self.packed)):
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
                stack += [n.body, n.orelse]
                continue
            if isinstance(n, ast.BoolOp):
                stack += n.values
                continue
            if isinstance(n, (ast.Await, ast.NamedExpr)):
                stack.append(n.value)
                continue
            out = join(out, self.leaf(n))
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
            if _masking(n) or method in ("get", "copy") or _dotted(f) in _COPIES or _dotted(f) in _SCALARS:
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

    def assign(self, target, value) -> None:
        if isinstance(target, ast.Name):
            self.bind(target.id, self.rebound(value), self.source(value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            names = [root(t) for t in target.elts]
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(names):
                levels = [self.rebound(v) for v in value.elts]
            elif isinstance(value, ast.Name) and value.id in self.packed:
                levels = [self.env.get(value.id, CLEAN)] + [CLEAN] * (len(names) - 1)
            else:
                levels = [self.rebound(value)] * len(names)
            for name, level in zip(names, levels):
                if name:
                    self.bind(name, level)
        else:
            name = root(target)
            if not name:
                return
            held = self.level(value)
            if isinstance(target, ast.Subscript):
                key = const(target.slice)
                if not held and (key is None or key in PARTS or sensitive_name(key)):
                    self.strip(name)
            self.fill(name, held)

    def fill(self, name: str, held: int) -> None:
        """Something holding the event is put into `name`: a `name` that is not a copy now holds it."""
        if held and self.env.get(name) is None:
            self.put(name, held)

    def mutate(self, call: ast.Call) -> None:
        f = call.func
        if not isinstance(f, ast.Attribute):
            return
        name = root(f.value)
        if not name:
            return
        if f.attr in ("pop", "popitem"):
            key = const(call.args[0]) if call.args else None
            if key is None or key in PARTS or sensitive_name(key):
                self.strip(name)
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
                if not held and key is not None and (key in PARTS or sensitive_name(key)):
                    self.strip(name)
                self.fill(name, held)
        elif f.attr in _FILLS:
            for a in list(call.args) + [k.value for k in call.keywords]:
                self.fill(name, self.level(a))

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
            if isinstance(st.value, ast.Dict) and any(
                    not self.level(v) and const(k) is not None and (const(k) in PARTS or sensitive_name(const(k)))
                    for k, v in zip(st.value.keys, st.value.values)):
                self.strip(name)
            held = self.level(st.value)
            if name and held > self.env.get(name, CLEAN):
                self.put(name, held)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                if isinstance(t, ast.Subscript):
                    key = const(t.slice)
                    if key is None or key in PARTS or sensitive_name(key):
                        self.strip(root(t))
                elif isinstance(t, ast.Name):
                    self.bind(t.id, CLEAN)
        elif isinstance(st, ast.Expr):
            self.scan(st.value)
            call = st.value.value if isinstance(st.value, ast.Await) else st.value
            if isinstance(call, ast.Call) and _masking(call):  # masks what it is handed, in place
                own = [call.func.value] if isinstance(call.func, ast.Attribute) else []
                for a in own + list(call.args) + [k.value for k in call.keywords]:
                    self.strip(root(a))
        elif isinstance(st, (ast.Return, ast.Raise)):
            for child in ast.iter_child_nodes(st):
                self.scan(child)
            return False
        elif isinstance(st, ast.If):
            return self.choose(st)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self.scan(st.iter)
            held = self.level(ast.BoolOp(op=ast.Or(), values=st.iter.elts)) \
                if isinstance(st.iter, (ast.Tuple, ast.List)) and st.iter.elts else CLEAN
            self.loop(st, [n.id for n in ast.walk(st.target) if isinstance(n, ast.Name)], held)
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
                            self.bind(n.id, held)
            if any(isinstance(i.context_expr, ast.Call) and _dotted(i.context_expr.func).endswith("suppress")
                   for i in st.items):  # the body may stop anywhere and the function goes on
                self.merge([(True, {}), self.branch(lambda: self.block(st.body))])
                return True
            return self.block(st.body)
        elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            return self.attempt(st)
        elif type(st).__name__ == "Match":
            self.scan(st.subject)
            branches = [(True, {})]
            for case in st.cases:
                self.scan(case.guard)
                branches.append(self.branch(lambda body=case.body: self.block(body)))
            return self.merge(branches)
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

    def choose(self, st: ast.If) -> bool:
        branches: list = []
        while True:  # an `elif` chain is read in one level
            self.scan(st.test)
            branches.append(self.branch(lambda body=st.body: self.block(body)))
            if len(st.orelse) == 1 and isinstance(st.orelse[0], ast.If):
                st = st.orelse[0]
                continue
            branches.append(self.branch(lambda body=st.orelse: self.block(body)))
            return self.merge(branches)

    def loop(self, st, targets: list, held: int) -> None:
        def once() -> None:
            for name in targets:
                self.bind(name, held)
            self.block(st.body)  # leaving it early still reaches what follows the loop

        self.merge([(True, {}), (True, self.branch(once)[1])])
        if st.orelse:
            self.merge([(True, {}), self.branch(lambda: self.block(st.orelse))])

    def attempt(self, st) -> bool:
        body_falls, body = self.branch(lambda: self.block(st.body))

        def success() -> bool:
            for name, level in body.items():
                self.put(name, level)
            return self.block(st.orelse)

        def handled(h) -> bool:
            for name, level in body.items():  # the body stopped anywhere
                self.put(name, join(level, self.env.get(name)))
            return self.block(h.body)

        falls, changes = self.branch(success)
        branches = [(body_falls and falls, changes)]
        branches += [self.branch(lambda h=h: handled(h)) for h in st.handlers]
        before = {name: self.env.get(name) for name in body}
        falls = self.merge(branches)
        if st.finalbody:  # it runs even when the body stopped before its end
            for name, level in before.items():
                self.put(name, join(level, self.env.get(name)))
        return self.block(st.finalbody) and falls
