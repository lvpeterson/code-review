"""A DynamoDB item or key that comes from an object: a method's result, an attribute, a dump or a
chain of builder calls.

Such a dict is unread as soon as a call or an attribute store on the object, or in its chain, has
client data. A store under a readable name is a write of that name, and of the keys the class gives
that attribute to; the caller leaves out the names that are no key.
"""
from __future__ import annotations

import ast
from typing import NamedTuple, Optional

from checks.py import dynamo_keys, dynamo_schema
from checks.py.callgraph import enclosing_class, find_method
from checks.py.dynamo_escape import BOTO_CALLS, UNREAD, Write

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_DUMPS = frozenset({"asdict", "dataclasses.asdict", "vars"})
_APPENDS = frozenset({"append", "extend", "add", "insert"})
_MAX = 8


class Thing(NamedTuple):
    frame: object           # where the names hold it
    cls: object             # its class; None when the project's code for it is not found
    names: frozenset        # the names it is held under there
    calls: tuple            # its constructor and the methods of the chain
    until: object = None    # the call that handed it to the helper that was read


class Objects:
    def __init__(self, writes):
        self.writes, self.run, self.project = writes, writes.run, writes.project

    def of(self, frame, node, until) -> tuple:
        """(`node` comes from an object, what was written through it with client data)."""
        found: list = []
        self._scan(frame, node, until, set(), found, 0)
        out: list = []
        for thing, limit in found:
            out += self._fed(thing, thing.until or limit)
        return bool(found), out

    def _scan(self, frame, node, until, seen: set, found: list, depth: int) -> None:
        """The objects that `node`, a dict or a list of them, is taken from. The values a display
        holds are not its own entries and are not looked at."""
        if depth > _MAX or (id(frame), id(node)) in seen or not isinstance(frame.fn.node, _FUNC):
            return
        seen.add((id(frame), id(node)))
        thing = self._thing(frame, node, 0)
        if thing is not None:
            found.append((thing, until))
            return
        parts: list = []
        if isinstance(node, ast.Name):
            shape = self.writes.shape_of(frame.fn.node)
            parts = [v for _s, v in shape.bindings.get(node.id, ()) if v is not None]
            if not parts and frame.call is not None and frame.caller is not None:
                for value in _passed(frame, node.id):
                    self._scan(frame.caller, value, frame.call, seen, found, depth + 1)
        elif isinstance(node, ast.Dict):
            parts = [v for k, v in zip(node.keys, node.values) if k is None]
        elif isinstance(node, (ast.Subscript, ast.Starred, ast.Await, ast.NamedExpr)):
            parts = [node.value]
        elif isinstance(node, ast.BoolOp):
            parts = node.values
        elif isinstance(node, ast.IfExp):
            parts = [node.body, node.orelse]
        elif isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, ast.DictComp):
            parts = [g.iter for g in node.generators]
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in BOTO_CALLS:
                return
            kids = self.writes._kids(frame, node)
            for child in kids:
                shape = self.writes.shape_of(child.fn.node)
                for n in ast.walk(child.fn.node):
                    if isinstance(n, ast.Return) and n.value is not None and shape.own(n):
                        self._scan(child, n.value, None, seen, found, depth + 1)
            if not kids:
                parts = [*node.args, *(k.value for k in node.keywords)]
                if isinstance(node.func, ast.Attribute):
                    parts.append(node.func.value)
        for p in parts:
            self._scan(frame, p, until, seen, found, depth + 1)

    # -- which object ------------------------------------------------------------------

    def _thing(self, frame, node, depth: int) -> Optional[Thing]:
        """The object `node` is read from: an attribute, a method's result, a chain or a dump."""
        if isinstance(node, ast.Call) and node.args and self.writes._called(frame, node.func) in _DUMPS:
            return self._holder(frame, node.args[0], depth)
        if isinstance(node, ast.Attribute) or isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return self._holder(frame, node, depth)
        return None

    def _holder(self, frame, node, depth: int) -> Optional[Thing]:
        calls: list = []
        while depth <= _MAX:
            if isinstance(node, ast.Call):
                found, cls = self._made(frame, node)
                if found:
                    return Thing(frame, cls, frozenset(), (node, *reversed(calls)))
                func = node.func
                if isinstance(func, ast.Attribute):
                    if func.attr in BOTO_CALLS:
                        return None
                    calls.append(node)
                    node = func.value
                elif isinstance(func, ast.Name) and func.id == "getattr" and node.args:
                    node = node.args[0]
                else:
                    return None
            elif isinstance(node, (ast.Attribute, ast.Subscript, ast.Await)):
                node = node.value
            elif isinstance(node, ast.Name):
                return self._named(frame, node.id, tuple(reversed(calls)), depth)
            else:
                return None
        return None

    def _named(self, frame, name: str, calls: tuple, depth: int) -> Optional[Thing]:
        fn = frame.fn.node
        if name == "self" and frame.fn.kind == "method":
            return Thing(frame, enclosing_class(self.project, frame.fn), frozenset(), calls)
        binds = [v for _s, v in self.writes.shape_of(fn).bindings.get(name, ()) if v is not None]
        for value in binds:
            while isinstance(value, ast.Await):
                value = value.value
            if isinstance(value, ast.Call):
                got = self._holder(frame, value, depth + 1)
            elif isinstance(value, ast.Name) and value.id != name:
                got = self._named(frame, value.id, (), depth + 1)
            else:
                got = None
            if got is not None:
                return got._replace(names=got.names | {name}, calls=got.calls + calls) \
                    if got.frame is frame else got
        if not binds and frame.call is not None and frame.caller is not None:
            for value in _passed(frame, name):
                got = self._holder(frame.caller, value, depth + 1)
                if got is not None:  # handed to this helper: what the caller did to it counts
                    return got if got.until is not None else got._replace(until=frame.call)
        return None

    def _made(self, frame, call: ast.Call) -> tuple:
        """(the call makes an object of the project's, its class or None when it is not found)."""
        func = call.func
        dotted = self.writes._dotted(func) if isinstance(func, (ast.Name, ast.Attribute)) else ""
        if not dotted:
            return False, None
        symbol = self.project.resolve(frame.fn.module, dotted)
        if symbol is not None:
            return (True, symbol) if symbol.kind == "class" else (False, None)
        return (True, None) if dotted.rpartition(".")[2][:1].isupper() and self.writes._in_project(frame, func) \
            else (False, None)

    # -- what it was given --------------------------------------------------------------

    def _given(self, frame, call: ast.Call) -> bool:
        return any(self.writes.client(frame, a) for a in [*call.args, *(k.value for k in call.keywords)])

    def _fed(self, thing: Thing, until) -> list:
        frame, cls = thing.frame, thing.cls
        out: list = []
        for call in thing.calls:
            if not self._given(frame, call):
                continue
            made, _cls = self._made(frame, call)
            out += self._built(frame, cls, call) if made else self._method(cls, call)
        shape = self.writes.shape_of(frame.fn.node)
        uses = dynamo_keys.index(shape)[0]
        for name in thing.names:
            for n in uses.get(name, ()):
                if until is not None and not dynamo_keys.runs_before(shape, until, n, None):
                    continue
                out += self._used(thing, shape, n)
        if frame.fn.kind == "method" and not thing.names and frame.call is not None and frame.caller is not None \
                and isinstance(frame.call.func, ast.Attribute):  # `self`: what the caller did to the object
            outer = self._holder(frame.caller, frame.call.func.value, 0)
            if outer is not None:
                out += self._fed(outer, frame.call)
        return out

    def _used(self, thing: Thing, shape, n) -> list:
        """What the use `n` of the object writes into it."""
        frame = thing.frame
        node, calls = n, []
        while True:
            up = shape.parent.get(id(node))
            if isinstance(up, (ast.Attribute, ast.Subscript)) and up.value is node:
                node = up
            elif isinstance(up, ast.Call) and up.func is node:
                calls.append(up)
                node = up
            elif isinstance(up, ast.Call) and isinstance(up.func, ast.Name) and up.func.id == "getattr" \
                    and up.args and up.args[0] is node:
                node = up
            else:
                break
        if isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)):
            statement = shape.statement(node)
            value = getattr(statement, "value", None) or getattr(statement, "iter", None)
            if value is None or not self.writes.client(frame, value):
                return []
            if calls:
                return [UNREAD]
            if isinstance(node, ast.Attribute):
                return self._attribute(thing.cls, node.attr)
            key = dynamo_schema.literal(self.project, frame.fn, node.slice)
            return [UNREAD if key is None else Write(key, True, True, False)]
        if calls:
            if not any(self._given(frame, c) for c in calls):
                return []
            direct = len(calls) == 1 and getattr(calls[0].func, "value", None) is n
            return self._method(thing.cls, calls[0]) if direct else [UNREAD]
        up = shape.parent.get(id(node))
        if isinstance(up, ast.keyword):
            up = shape.parent.get(id(up))
        if isinstance(up, ast.Call) and up.func is not node \
                and not (isinstance(up.func, ast.Attribute) and up.func.attr in BOTO_CALLS) \
                and any(a is not node and self.writes.client(frame, a) and not _reads(a, n)
                        for a in [*up.args, *(k.value for k in up.keywords)]):
            return [UNREAD]
        return []

    def _attribute(self, cls, attr: str) -> list:
        """`o.attr = <client>`: a write of `attr`, and of the keys the class puts it under."""
        names = {attr}
        for method in self._methods(cls):
            for n in ast.walk(method):
                if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Dict, ast.DictComp)) \
                        and any(_is_attribute(t, attr) for t in n.targets):
                    return [UNREAD]  # the attribute holds a dict: putting another in its place
                if isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if k is None and _mentions(v, attr):
                            return [UNREAD]
                        if isinstance(k, ast.Constant) and isinstance(k.value, str) and _mentions(v, attr):
                            names.add(k.value)
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update" \
                        and any(_is_attribute(a, attr) for a in n.args) \
                        or isinstance(n, (ast.For, ast.comprehension)) and _mentions(n.iter, attr):
                    return [UNREAD]
        return [Write(name, True, True, False) for name in names]

    def _methods(self, cls) -> list:
        if cls is None:
            return []
        return [s.node for q, s in self.project.symbols(cls.module).items()
                if q.startswith(cls.qualname + ".") and s.kind == "method"]

    def _built(self, frame, cls, call: ast.Call) -> list:
        """The constructor was given client data."""
        if cls is None:
            return [UNREAD]
        init = find_method(self.project, cls, "__init__")
        if init is not None:
            return self._stores(cls, init.node, call)
        bases = [self.project.qualify(cls.module, self.writes._dotted(b) or "?") for b in cls.node.bases]
        data = not bases and any("dataclass" in ast.dump(d) for d in cls.node.decorator_list)
        if not (data or bases == ["pydantic.BaseModel"]) or any(
                isinstance(s, _FUNC) and (s.name == "__post_init__" or s.decorator_list) for s in cls.node.body):
            return [UNREAD]
        fields = [s.target.id for s in cls.node.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
        names: list = []
        for i, a in enumerate(call.args):
            if not data or isinstance(a, ast.Starred) or i >= len(fields):
                return [UNREAD]
            names.append((fields[i], a))
        names += [(k.arg, k.value) for k in call.keywords]
        if any(name is None for name, _v in names):
            return [UNREAD]
        # A field given client data when the object is made is a write of that name.
        return [w for name, value in names if self.writes.client(frame, value) for w in self._attribute(cls, name)]

    def _method(self, cls, call: ast.Call) -> list:
        """A method of the object was given client data."""
        method = None if cls is None or not isinstance(call.func, ast.Attribute) \
            else find_method(self.project, cls, call.func.attr)
        return [UNREAD] if method is None else self._stores(cls, method.node, call)

    def _stores(self, cls, fn, call: ast.Call) -> list:
        """What the method `fn` keeps of its arguments on the object; unread when it does anything
        else with them."""
        args = fn.args
        positional = [a.arg for a in args.posonlyargs + args.args][1:]
        if args.vararg is not None or args.kwarg is not None or any(isinstance(a, ast.Starred) for a in call.args) \
                or any(k.arg is None for k in call.keywords):
            return [UNREAD]
        tainted = set(positional[:len(call.args)]) | {k.arg for k in call.keywords}
        out: list = []
        for st in ast.walk(fn):
            if not isinstance(st, ast.stmt) or st is fn:
                continue
            tests = isinstance(st, (ast.If, ast.While))
            if tests or isinstance(st, (ast.Try, ast.With)) or not any(
                    isinstance(x, ast.Name) and x.id in tainted for x in ast.walk(st)):
                continue
            if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for t in st.targets if isinstance(st, ast.Assign) else [st.target]:
                    if isinstance(t, ast.Name):
                        tainted.add(t.id)
                    elif _is_self(t):
                        out += self._attribute(cls, t.attr)
                    elif isinstance(t, ast.Subscript) and _is_self(t.value) and isinstance(t.slice, ast.Constant) \
                            and isinstance(t.slice.value, str):
                        out.append(Write(t.slice.value, True, True, False))
                    else:
                        return [UNREAD]
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                func = st.value.func
                if isinstance(func, ast.Attribute) and func.attr in _APPENDS and _is_self(func.value):
                    out.append(Write(func.value.attr, True, True, False))  # the entries are read where sent
                elif not dynamo_keys.pure(func):
                    return [UNREAD]
            elif isinstance(st, (ast.Raise, ast.Assert)) or isinstance(st, ast.Return) and (
                    st.value is None or not any(isinstance(x, ast.Name) and x.id in tainted
                                                for x in ast.walk(st.value))):
                continue
            else:
                return [UNREAD]
        return out


def _is_self(node) -> bool:
    return isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self"


def _is_attribute(node, attr: str) -> bool:
    return _is_self(node) and node.attr == attr


def _mentions(node, attr: str) -> bool:
    return any(_is_attribute(n, attr) for n in ast.walk(node))


def _reads(node, n) -> bool:
    """`node` is read from the object `n` itself."""
    return isinstance(n, ast.Name) and any(isinstance(x, ast.Name) and x.id == n.id for x in ast.walk(node))


def _passed(frame, name: str) -> list:
    args = getattr(frame.fn.node, "args", None)
    if args is None or name not in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
        return []
    from checks.py.dynamo_escape import _passed as passed
    return passed(frame, name)
