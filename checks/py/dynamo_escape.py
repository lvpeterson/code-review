"""What other code can put into a dict: a DynamoDB key, item or values, or the verified claims.

A dict that leaves the function's sight is no longer proof. Every write through any name of the
dict is collected: in the function, under its other names, in the project functions it is handed to
(read), in the callers that passed it in and the helpers that returned it. Code that cannot be read
may write anything the client chose.
"""
from __future__ import annotations

import ast
from typing import NamedTuple, Optional

from checks.py import dynamo_keys, dynamo_schema

BOTO_CALLS = dynamo_keys.BOTO_CALLS
_DROPS = frozenset({"pop", "popitem", "clear"})
_ADDS = frozenset({"append", "insert", "extend", "add"})
_NAMESPACE = frozenset({"locals", "vars", "eval", "exec"})
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
# What a container may be asked without giving out what is in it.
_ASKS = frozenset({"append", "insert", "extend", "add", "clear", "remove", "discard", "sort", "reverse", "index",
                   "count", "keys", "update", "__contains__", "__len__"})
_TAKES = frozenset({"get", "values", "items", "pop", "popitem", "copy", "setdefault", "__getitem__"})
# The result holds what the argument holds.
_REHOLDS = frozenset({"list", "tuple", "sorted", "set", "frozenset", "iter", "enumerate", "reversed", "dict", "zip",
                      "filter", "copy.copy", "itertools.chain", "itertools.batched", "itertools.zip_longest"})
_PAIRS = frozenset({"enumerate", "zip", "items", "zip_longest"})  # iterating gives the holder of the element
_ANSWERS = frozenset({"len", "str", "repr", "print", "isinstance", "bool", "type", "any", "all", "json.dumps",
                      "json.dump", "copy.deepcopy"})  # gives out nothing that is held
_DEEP = 5
_OWN = object()  # the name's own binding says which loops make it afresh
_TESTS = (ast.Compare, ast.FormattedValue, ast.UnaryOp, ast.If, ast.While, ast.Assert, ast.Expr, ast.BinOp,
          ast.AugAssign, ast.Return, ast.Yield, ast.JoinedStr, ast.Slice)


class Write(NamedTuple):
    name: Optional[str]  # None: a name that cannot be read
    client: bool         # the client chooses the name or the value
    hidden: bool         # not a plain `d[k] = v` on the dict's own name in this function
    unread: bool         # code that is not read was given the dict


UNREAD = Write(None, True, True, True)


class Writes:
    """The writes of one value flow. `client(frame, expr)` says the client chooses `expr`."""

    def __init__(self, run, shape_of, client):
        self.run, self.project, self.shape_of, self.client = run, run.project, shape_of, client

    def _index(self, frame) -> tuple:
        shape = self.shape_of(frame.fn.node)
        return shape, dynamo_keys.index(shape)

    def _kids(self, frame, call) -> list:
        return [k for k in self.run.children.get((id(frame), id(call)), ()) if isinstance(k.fn.node, _FUNC)]

    def of_use(self, frame, use, until) -> list:
        """The writes that handing the dict over at `use` can lead to."""
        return self._use(frame, use, until, set(), False)

    def of(self, frame, node, until) -> list:
        """Every write into the dict `node` is, up to the call `until`."""
        return self._expr(frame, node, until, set(), True)

    def nested(self, frame, name: str, until) -> list:
        """What code may write into the dicts that `name` holds (`**params`)."""
        return self._name(frame, name, until, set(), False, depth=1)

    def through(self, frame, name: str) -> list:
        return self._name(frame, name, None, set(), False)

    # -- the dict's names --------------------------------------------------------------
    # `depth` says how many containers are around the dict: 0, the value is the dict itself.

    def _expr(self, frame, node, until, seen: set, root: bool, depth: int = 0) -> list:
        """The writes into the dicts found `depth` containers inside `node`."""
        if isinstance(node, ast.Name):
            return self._name(frame, node.id, until, seen, root, depth=depth)
        out: list = []
        parts: list = []  # (node, depth)
        if isinstance(node, ast.Attribute):
            return self._attribute(frame, node, until, seen)
        if isinstance(node, ast.Dict):
            parts = [(v, depth if k is None else depth - 1) for k, v in zip(node.keys, node.values)
                     if k is None or depth]
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)) and depth:
            parts = [(e.value, depth) if isinstance(e, ast.Starred) else (e, depth - 1) for e in node.elts]
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and depth:
            parts = [(node.elt, depth - 1)]
        elif isinstance(node, ast.DictComp) and depth:
            parts = [(node.value, depth - 1)]
        elif isinstance(node, ast.IfExp):
            parts = [(node.body, depth), (node.orelse, depth)]
        elif isinstance(node, ast.BoolOp):
            parts = [(v, depth) for v in node.values]
        elif isinstance(node, ast.BinOp):
            parts = [(node.left, depth), (node.right, depth)]
        elif isinstance(node, (ast.NamedExpr, ast.Await)):
            parts = [(node.value, depth)]
        elif isinstance(node, ast.Call):
            kids = self._kids(frame, node)
            for child in kids:
                if (id(child), None, depth) in seen:
                    continue
                seen.add((id(child), None, depth))
                shape = self.shape_of(child.fn.node)
                for n in ast.walk(child.fn.node):
                    if isinstance(n, ast.Return) and n.value is not None and shape.own(n):
                        out += self._expr(child, n.value, None, seen, False, depth)
            if not kids and self._copies(frame, node):
                func = node.func
                parts = [(p, depth) for p in ([func.value] if isinstance(func, ast.Attribute) and func.attr == "copy"
                                              and not node.args else node.args)]
        for p, d in parts:
            out += self._expr(frame, p, until, seen, False, d)
        return [w._replace(hidden=True) for w in out]

    def _copies(self, frame, call: ast.Call) -> bool:
        func = call.func
        name = self._called(frame, func)
        return name in ("dict", "copy.copy", "copy.deepcopy") \
            or isinstance(func, ast.Attribute) and func.attr == "copy"

    def _name(self, frame, name: str, until, seen: set, root: bool, callers: bool = True, depth: int = 0,
              made=_OWN) -> list:
        if (id(frame), name, depth) in seen:
            return []
        seen.add((id(frame), name, depth))
        shape, (uses, nested, _rebound) = self._index(frame)
        out: list = []
        if any(self._reaches_locals(shape, n) for spelled in _NAMESPACE & uses.keys() for n in uses[spelled]):
            out.append(UNREAD)
        binds = shape.bindings.get(name, ())
        if made is _OWN:
            made = binds[0][0] if len(binds) == 1 else None
        for n in uses.get(name, ()):
            inner = id(n) in nested
            if not inner and until is not None and not dynamo_keys.runs_before(shape, until, n, made):
                continue
            got = self._at(frame, n, until, seen, root and not inner, depth, made)
            out += [UNREAD] * bool(got) if inner else got  # a nested function's values are not followed
        for statement, value in binds:
            if until is not None and statement.lineno > until.end_lineno \
                    and not dynamo_keys.runs_before(shape, until, statement, None):
                continue
            if isinstance(statement, ast.AugAssign):
                out += self._expr(frame, statement.value, until, seen, False, depth) if depth \
                    else self._entries(frame, [statement.value], [], until, seen)
            elif value is not None:
                out += self._expr(frame, value, until, seen, False, depth)
        args = getattr(frame.fn.node, "args", None)
        if callers and args is not None and frame.call is not None and frame.caller is not None \
                and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            for value in _passed(frame, name):
                out += [w._replace(hidden=True)
                        for w in self._expr(frame.caller, value, frame.call, seen, False, depth)]
        return out

    def _attribute(self, frame, node: ast.Attribute, until, seen: set) -> list:
        """A dict kept on `self`: written where it is kept, here or in a method called from here."""
        if not (isinstance(node.value, ast.Name) and node.value.id == "self") or (id(frame), node.attr, ".") in seen:
            return []
        seen.add((id(frame), node.attr, "."))
        shape = self.shape_of(frame.fn.node)
        out: list = []
        for n in ast.walk(frame.fn.node):
            if not isinstance(n, (ast.Attribute, ast.Call)) \
                    or until is not None and not dynamo_keys.runs_before(shape, until, n, None):
                continue
            if isinstance(n, ast.Call):
                func = n.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "self":
                    for child in self._kids(frame, n):
                        out += self._attribute(child, node, None, seen)
            elif n.attr == node.attr and isinstance(n.value, ast.Name) and n.value.id == "self":
                up = shape.parent.get(id(n))
                if isinstance(n.ctx, ast.Load):
                    out += self._use(frame, n, until, seen, False)
                elif isinstance(up, ast.Assign):
                    out += self._expr(frame, up.value, until, seen, False)
        return [w._replace(hidden=True) for w in out]

    def _reaches_locals(self, shape, n: ast.Name) -> bool:
        """`locals()`, `eval` or `exec` can change any local; `vars(x)` only reads `x`."""
        up = shape.parent.get(id(n))
        return n.id != "vars" or not (isinstance(up, ast.Call) and up.func is n and up.args)

    # -- one use -----------------------------------------------------------------------

    def _at(self, frame, n, until, seen: set, root: bool, depth: int, made=None) -> list:
        """What can be written through the use `n` of a value that is `depth` containers around the dict."""
        if depth > _DEEP:
            return [UNREAD]
        if depth:
            return self._inside(frame, n, until, seen, depth, made)
        return self._use(frame, n, until, seen, root, made)

    def _use(self, frame, n, until, seen: set, root: bool, made=None) -> list:
        """`n` is the dict itself."""
        shape = self.shape_of(frame.fn.node)
        parent = shape.parent
        up = parent.get(id(n))
        while isinstance(up, (ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Await)) \
                and not (isinstance(up, ast.IfExp) and up.test is n):
            out: list = []
            if isinstance(up, ast.NamedExpr):
                out = self._name(frame, up.target.id, until, seen, False, made=made)
                if out:
                    return out
            n, up = up, parent.get(id(up))
        if isinstance(up, ast.Subscript) and up.value is n:
            if not isinstance(up.ctx, ast.Store):
                return []
            statement = shape.statement(up)
            value = getattr(statement, "value", None) or getattr(statement, "iter", None)
            # A tuple, annotated, augmented or loop-target write is one the key check does not see.
            plain = isinstance(statement, ast.Assign) and up in statement.targets
            return [self._item(frame, up.slice, value, not (root and plain))]
        if isinstance(up, ast.Attribute) and up.value is n:
            call = parent.get(id(up))
            if up.attr in dynamo_keys.DICT_READS or up.attr in _DROPS:
                return []
            if not (isinstance(call, ast.Call) and call.func is up):
                return [UNREAD]
            if up.attr in ("update", "__ior__"):
                return self._entries(frame, call.args, call.keywords, until, seen)
            if up.attr in ("setdefault", "__setitem__") and call.args:
                return [self._item(frame, call.args[0], call.args[1] if len(call.args) > 1 else None, True)]
            return [UNREAD]
        if isinstance(up, ast.keyword):
            call = parent.get(id(up))
            if up.arg is None:
                return []  # `**d` is a copy
            if self._called(frame, call.func) == "dict":  # `dict(Key=d)` holds it
                return self._inside(frame, call, until, seen, 1, made)
            return self._handed(frame, call, n, up.arg, until, seen, 0)
        if isinstance(up, ast.Call):
            return [] if up.func is n else self._handed(frame, up, n, None, until, seen, 0)
        if isinstance(up, ast.Dict):
            if any(k is None and v is n for k, v in zip(up.keys, up.values)) or any(k is n for k in up.keys):
                return []
            return self._inside(frame, up, until, seen, 1, made)
        if isinstance(up, (ast.List, ast.Tuple, ast.Set)):
            return self._inside(frame, up, until, seen, 1, made)
        if isinstance(up, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and up.elt is n \
                or isinstance(up, ast.DictComp) and up.value is n:
            return self._inside(frame, up, until, seen, 1, made)
        if isinstance(up, (ast.Assign, ast.AnnAssign)) and up.value is n:
            return self._stored(frame, up, until, seen, 0, made)
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is n:
            return []
        if isinstance(up, (ast.comprehension, ast.Subscript, ast.Starred)) or isinstance(up, _TESTS):
            return []
        return [UNREAD]

    def _stored(self, frame, statement, until, seen: set, depth: int, made) -> list:
        """The value, `depth` containers around the dict, is assigned."""
        out: list = []
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        for t in targets:
            if isinstance(t, ast.Name):
                out += self._name(frame, t.id, until, seen, False, depth=depth, made=made)
            elif isinstance(t, (ast.Tuple, ast.List)) and depth:
                for e in t.elts:
                    e = e.value if isinstance(e, ast.Starred) else e
                    if not isinstance(e, ast.Name):
                        return [UNREAD]
                    for d in (depth - 1, depth):
                        out += self._name(frame, e.id, until, seen, False, depth=d, made=made)
            elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                out += self._name(frame, t.value.id, until, seen, False, depth=depth + 1, made=made)
            else:
                return [UNREAD]
        return [w._replace(hidden=True) for w in out]

    def _inside(self, frame, n, until, seen: set, depth: int, made=None) -> list:
        """`n` holds the dict, `depth` containers around it. Whatever takes an element out is
        followed as that element; what is not known to be a pure read is unread."""
        shape = self.shape_of(frame.fn.node)
        parent = shape.parent
        up = parent.get(id(n))
        if isinstance(up, ast.Attribute) and up.value is n:
            call = parent.get(id(up))
            if not (isinstance(call, ast.Call) and call.func is up):
                return [UNREAD]
            if up.attr in _ASKS:
                return []
            if up.attr in _TAKES:
                held = depth if up.attr in ("values", "items", "copy") else depth - 1
                out = self._at(frame, call, until, seen, False, held, made)
                # `items()` gives pairs: the element is one container further in.
                if up.attr == "items":
                    out += self._pairs(frame, call, until, seen, depth, made)
                return [w._replace(hidden=True) for w in out]
            return [UNREAD]
        if isinstance(up, ast.Subscript) and up.value is n:
            if not isinstance(up.ctx, ast.Load):
                return []  # it puts something else in
            held = depth if isinstance(up.slice, ast.Slice) else depth - 1
            return [w._replace(hidden=True) for w in self._at(frame, up, until, seen, False, held, made)]
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is n:
            return self._looped(frame, up.target, n, until, seen, depth, made)
        if isinstance(up, ast.keyword):
            call = parent.get(id(up))
            if up.arg is None and self._boto(call.func):
                return []
            return self._given(frame, call, n, up.arg, until, seen, depth, made)
        if isinstance(up, ast.Call):
            return [] if up.func is n else self._given(frame, up, n, None, until, seen, depth, made)
        if isinstance(up, ast.Starred):
            return self._at(frame, up, until, seen, False, depth, made)
        if isinstance(up, ast.Dict):
            spread = any(k is None and v is n for k, v in zip(up.keys, up.values))
            if any(k is n for k in up.keys):
                return []
            return self._at(frame, up, until, seen, False, depth if spread else depth + 1, made)
        if isinstance(up, (ast.List, ast.Tuple, ast.Set)):
            return self._at(frame, up, until, seen, False, depth if isinstance(n, ast.Starred) else depth + 1, made)
        if isinstance(up, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and up.elt is n \
                or isinstance(up, ast.DictComp) and up.value is n:
            return self._at(frame, up, until, seen, False, depth + 1, made)
        if isinstance(up, (ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Await, ast.BinOp)) \
                and not (isinstance(up, ast.IfExp) and up.test is n):
            out = self._name(frame, up.target.id, until, seen, False, depth=depth, made=made) \
                if isinstance(up, ast.NamedExpr) else []
            return out + self._at(frame, up, until, seen, False, depth, made)
        if isinstance(up, (ast.Assign, ast.AnnAssign)) and up.value is n:
            return self._stored(frame, up, until, seen, depth, made)
        if isinstance(up, ast.AugAssign) and up.value is n and isinstance(up.target, ast.Name):
            return self._name(frame, up.target.id, until, seen, False, depth=depth, made=made)
        if isinstance(up, (ast.Compare, ast.FormattedValue, ast.UnaryOp, ast.If, ast.IfExp, ast.While, ast.Assert,
                           ast.Expr, ast.Return, ast.Yield, ast.comprehension)):
            return []
        return [UNREAD]

    def _looped(self, frame, target, iterated, until, seen: set, depth: int, made) -> list:
        """The names a loop over a holder binds."""
        pairs = isinstance(iterated, ast.Call) and _tail(iterated.func) in _PAIRS
        if isinstance(target, ast.Name):
            held = [depth - 1] + [depth] * pairs
            names = [target.id]
        elif isinstance(target, (ast.Tuple, ast.List)):
            held = [depth - 1, depth - 2] if pairs else [depth - 1, max(depth - 2, 0)]
            names = [x.id for x in ast.walk(target) if isinstance(x, ast.Name)]
            if any(isinstance(x, (ast.Attribute, ast.Subscript)) for x in ast.walk(target)):
                return [UNREAD]
        else:
            return [UNREAD]
        out: list = []
        for name in names:
            for d in dict.fromkeys(x for x in held if x >= 0):
                out += self._name(frame, name, until, seen, False, depth=d, made=made)
        return [w._replace(hidden=True) for w in out]

    def _pairs(self, frame, call, until, seen: set, depth: int, made) -> list:
        parent = self.shape_of(frame.fn.node).parent
        up = parent.get(id(call))
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is call:
            return []  # `_looped` reads pairs
        return self._at(frame, call, until, seen, False, depth + 1, made)

    def _given(self, frame, call, n, keyword: Optional[str], until, seen: set, depth: int, made) -> list:
        """A holder is an argument of `call`."""
        func = call.func
        if self._boto(func):
            return []
        name = self._called(frame, func)
        if name == "next":
            return self._at(frame, call, until, seen, False, max(depth - 2, 0), made)
        if name in _REHOLDS:
            more = 1 if name in ("enumerate", "zip", "itertools.zip_longest") else 0
            parent = self.shape_of(frame.fn.node).parent
            if more and isinstance(parent.get(id(call)), (ast.For, ast.AsyncFor, ast.comprehension)):
                more = 0  # `_looped` reads pairs
            return self._at(frame, call, until, seen, False, depth + more, made)
        if not self._kids(frame, call):
            if name in _ANSWERS or isinstance(func, ast.Attribute) and func.attr in dynamo_keys._LOGS:
                return []
            if isinstance(func, ast.Attribute) and func.attr in _ADDS and isinstance(func.value, ast.Name):
                held = depth if func.attr == "extend" else depth + 1
                return self._name(frame, func.value.id, until, seen, False, depth=held, made=made)
        return self._handed(frame, call, n, keyword, until, seen, depth)

    def _boto(self, func) -> bool:
        return isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS

    def _item(self, frame, key, value, hidden: bool) -> Write:
        name = dynamo_schema.literal(self.project, frame.fn, key)
        client = value is not None and self.client(frame, value) or name is None and self.client(frame, key)
        return Write(name, bool(client), hidden, False)

    def _entries(self, frame, given: list, keywords: list, until, seen: set) -> list:
        """What `update(*given, **keywords)` puts in."""
        out: list = []
        for x in given:
            if isinstance(x, ast.Dict):
                for k, v in zip(x.keys, x.values):
                    out += self._entries(frame, [v], [], until, seen) if k is None \
                        else [self._item(frame, k, v, True)]
                continue
            out.append(Write(None, bool(self.client(frame, x)), True, False))
            out += self._expr(frame, x, until, seen, False)
        for k in keywords:
            if k.arg is None:
                out += self._entries(frame, [k.value], [], until, seen)
            else:
                out.append(Write(k.arg, bool(self.client(frame, k.value)), True, False))
        return out

    def _called(self, frame, func) -> str:
        parts: list = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return ""
        return self.project.qualify(frame.fn.module, ".".join([func.id, *reversed(parts)]))

    def _handed(self, frame, call, n, keyword: Optional[str], until, seen: set, depth: int = 0) -> list:
        """The dict, or a holder of it, is an argument of `call`."""
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS:
            return []
        kids = self._kids(frame, call)
        if not kids:
            if dynamo_keys.pure(func):
                return []
            if not depth and self._called(frame, func) == "dict.update" and call.args and call.args[0] is n:
                return self._entries(frame, call.args[1:], call.keywords, until, seen)
            if not depth and isinstance(func, ast.Attribute) and func.attr in _ADDS \
                    and isinstance(func.value, ast.Name):
                return self._name(frame, func.value.id, until, seen, False, depth=1)
            return [UNREAD]
        out: list = []
        for child in kids:
            args = child.fn.node.args
            positional = [a.arg for a in args.posonlyargs + args.args]
            if child.fn.kind == "method" and not any(
                    getattr(d, "id", "") == "staticmethod" for d in child.fn.node.decorator_list):
                positional = positional[1:]
            if keyword is not None:
                name = keyword if keyword in positional or keyword in {a.arg for a in args.kwonlyargs} else None
            else:
                i = next((i for i, a in enumerate(call.args) if a is n), len(positional))
                starred = any(isinstance(a, ast.Starred) for a in call.args)
                name = positional[i] if i < len(positional) and not starred else None
            if name is None:
                out.append(UNREAD)
                continue
            out += [w._replace(hidden=True)
                    for w in self._name(child, name, None, seen, False, callers=False, depth=depth)]
            shape = self.shape_of(child.fn.node)
            if any(isinstance(r, ast.Return) and r.value is not None and shape.own(r)
                   and self._is(r.value, name) for r in ast.walk(child.fn.node)):
                out += self._at(frame, call, until, seen, False, depth)  # the result is the same
        return out

    def _is(self, node, name: str) -> bool:
        """The value `node` is, or holds, the dict `name` itself."""
        if isinstance(node, ast.Name):
            return node.id == name
        if isinstance(node, (ast.Tuple, ast.List)):
            return any(self._is(e, name) for e in node.elts)
        if isinstance(node, ast.IfExp):
            return self._is(node.body, name) or self._is(node.orelse, name)
        if isinstance(node, ast.BoolOp):
            return any(self._is(v, name) for v in node.values)
        return False


def _tail(func) -> str:
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _passed(frame, name: str) -> list:
    """What the caller of a helper passed for one of its parameters."""
    a = frame.fn.node.args
    pos = [p.arg for p in a.posonlyargs + a.args]
    if frame.fn.kind == "method":
        pos = pos[1:]
    passed = [k.value for k in frame.call.keywords if k.arg == name]
    if name in pos and pos.index(name) < len(frame.call.args):
        passed.append(frame.call.args[pos.index(name)])
    return passed
