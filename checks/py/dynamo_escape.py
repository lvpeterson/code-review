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
        return self._holder(frame, name, until, set())

    def through(self, frame, name: str) -> list:
        return self._name(frame, name, None, set(), False)

    # -- the dict's names --------------------------------------------------------------

    def _expr(self, frame, node, until, seen: set, root: bool) -> list:
        if isinstance(node, ast.Name):
            return self._name(frame, node.id, until, seen, root)
        out: list = []
        parts: list = []
        if isinstance(node, ast.Attribute):
            return self._attribute(frame, node, until, seen)
        if isinstance(node, ast.Dict):
            parts = [v for k, v in zip(node.keys, node.values) if k is None]
        elif isinstance(node, ast.IfExp):
            parts = [node.body, node.orelse]
        elif isinstance(node, ast.BoolOp):
            parts = node.values
        elif isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, (ast.NamedExpr, ast.Await)):
            parts = [node.value]
        elif isinstance(node, ast.Call):
            kids = self._kids(frame, node)
            for child in kids:
                if (id(child), None) in seen:
                    continue
                seen.add((id(child), None))
                shape = self.shape_of(child.fn.node)
                for n in ast.walk(child.fn.node):
                    if isinstance(n, ast.Return) and n.value is not None and shape.own(n):
                        out += self._expr(child, n.value, None, seen, False)
            if not kids and self._copies(frame, node):
                func = node.func
                parts = [func.value] if isinstance(func, ast.Attribute) and func.attr == "copy" \
                    and not node.args else node.args
        for p in parts:
            out += self._expr(frame, p, until, seen, False)
        return [w._replace(hidden=True) for w in out]

    def _copies(self, frame, call: ast.Call) -> bool:
        func = call.func
        name = self._called(frame, func)
        return name in ("dict", "copy.copy", "copy.deepcopy") \
            or isinstance(func, ast.Attribute) and func.attr == "copy"

    def _name(self, frame, name: str, until, seen: set, root: bool, callers: bool = True) -> list:
        if (id(frame), name) in seen:
            return []
        seen.add((id(frame), name))
        shape, (uses, nested, _rebound) = self._index(frame)
        out: list = []
        if any(self._reaches_locals(shape, n) for spelled in _NAMESPACE & uses.keys() for n in uses[spelled]):
            out.append(UNREAD)
        binds = shape.bindings.get(name, ())
        made = binds[0][0] if len(binds) == 1 else None
        for n in uses.get(name, ()):
            inner = id(n) in nested
            if not inner and until is not None and not dynamo_keys.runs_before(shape, until, n, made):
                continue
            got = self._use(frame, n, until, seen, root and not inner)
            out += [UNREAD] * bool(got) if inner else got  # a nested function's values are not followed
        for statement, value in binds:
            if until is not None and statement.lineno > until.end_lineno \
                    and not dynamo_keys.runs_before(shape, until, statement, None):
                continue
            if isinstance(statement, ast.AugAssign):
                out += self._entries(frame, [statement.value], [], until, seen)
            elif value is not None:
                out += self._expr(frame, value, until, seen, False)
        args = getattr(frame.fn.node, "args", None)
        if callers and args is not None and frame.call is not None and frame.caller is not None \
                and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            for value in _passed(frame, name):
                out += [w._replace(hidden=True)
                        for w in self._expr(frame.caller, value, frame.call, seen, False)]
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

    def _use(self, frame, n, until, seen: set, root: bool) -> list:
        shape = self.shape_of(frame.fn.node)
        parent = shape.parent
        up = parent.get(id(n))
        while isinstance(up, (ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Await)) \
                and not (isinstance(up, ast.IfExp) and up.test is n):
            out: list = []
            if isinstance(up, ast.NamedExpr):
                out = self._name(frame, up.target.id, until, seen, False)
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
            if up.arg is None:
                return []  # `**d` is a copy
            return self._handed(frame, parent.get(id(up)), n, up.arg, until, seen)
        if isinstance(up, ast.Call):
            return [] if up.func is n else self._handed(frame, up, n, None, until, seen)
        if isinstance(up, ast.Dict):
            if any(k is None and v is n for k, v in zip(up.keys, up.values)) or any(k is n for k in up.keys):
                return []
            return self._held(frame, up, until, seen)
        if isinstance(up, (ast.List, ast.Tuple, ast.Set)) or isinstance(up, (ast.ListComp, ast.GeneratorExp)):
            return self._held(frame, up, until, seen)
        if isinstance(up, (ast.Assign, ast.AnnAssign)) and up.value is n:
            targets = up.targets if isinstance(up, ast.Assign) else [up.target]
            if not all(isinstance(t, ast.Name) for t in targets):
                return [UNREAD]
            return [w._replace(hidden=True)
                    for t in targets for w in self._name(frame, t.id, until, seen, False)]
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is n:
            return []
        if isinstance(up, (ast.comprehension, ast.Subscript, ast.Starred)) or isinstance(up, _TESTS):
            return []
        return [UNREAD]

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

    def _handed(self, frame, call, n, keyword: Optional[str], until, seen: set) -> list:
        """The dict is an argument of `call`."""
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS:
            return []
        kids = self._kids(frame, call)
        if not kids:
            if dynamo_keys.pure(func):
                return []
            if self._called(frame, func) == "dict.update" and call.args and call.args[0] is n:
                return self._entries(frame, call.args[1:], call.keywords, until, seen)
            if isinstance(func, ast.Attribute) and func.attr in _ADDS:
                return self._held(frame, n, until, seen)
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
                    for w in self._name(child, name, None, seen, False, callers=False)]
            shape = self.shape_of(child.fn.node)
            if any(isinstance(r, ast.Return) and r.value is not None and shape.own(r)
                   and self._is(r.value, name) for r in ast.walk(child.fn.node)):
                out += self._use(frame, call, until, seen, False)  # the result is the same dict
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

    def _held(self, frame, node, until, seen: set) -> list:
        """The dict is put inside `node`, a display or an argument of `append`: whoever gets that
        gets the dict."""
        shape = self.shape_of(frame.fn.node)
        up = shape.parent.get(id(node))
        if isinstance(up, ast.keyword):
            up = shape.parent.get(id(up))
        if isinstance(up, (ast.Dict, ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.GeneratorExp, ast.Starred)):
            return self._held(frame, up, until, seen)
        if isinstance(up, ast.Call):
            func = up.func
            if isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS or dynamo_keys.pure(func):
                return []
            if isinstance(func, ast.Attribute) and func.attr in _ADDS and isinstance(func.value, ast.Name):
                return self._holder(frame, func.value.id, until, seen)
            return [UNREAD]
        if isinstance(up, (ast.Assign, ast.AnnAssign)):
            targets = up.targets if isinstance(up, ast.Assign) else [up.target]
            if not all(isinstance(t, ast.Name) for t in targets):
                return [UNREAD]
            return [w for t in targets for w in self._holder(frame, t.id, until, seen)]
        if isinstance(up, ast.AugAssign) and isinstance(up.target, ast.Name):
            return self._holder(frame, up.target.id, until, seen)
        return [] if isinstance(up, _TESTS) else [UNREAD]

    def _holder(self, frame, name: str, until, seen: set) -> list:
        """A list or dict that has the dict in it: it may only be read or sent to DynamoDB."""
        if (id(frame), name, "holder") in seen:
            return []
        seen.add((id(frame), name, "holder"))
        shape, (uses, _nested, _rebound) = self._index(frame)
        out: list = []
        for n in uses.get(name, ()):
            if until is not None and not dynamo_keys.runs_before(shape, until, n, None):
                continue
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Attribute) and up.value is n:
                if up.attr not in _ADDS | dynamo_keys.DICT_READS | _DROPS:
                    out.append(UNREAD)
            elif isinstance(up, ast.Subscript) and up.value is n:
                if isinstance(up.ctx, ast.Load) and not self._only_read(shape, up):
                    out.append(UNREAD)
            elif isinstance(up, ast.keyword) and up.arg is None:
                continue
            elif isinstance(up, (ast.keyword, ast.Call, ast.Assign, ast.AnnAssign, ast.Dict, ast.List, ast.Tuple)):
                out += self._held(frame, n, until, seen)
            elif not isinstance(up, _TESTS + (ast.For, ast.AsyncFor, ast.comprehension, ast.Subscript)):
                out.append(UNREAD)
        return out

    def _only_read(self, shape, node) -> bool:
        """`holder[k]`, one of the dicts inside, is read and not changed or handed on."""
        up = shape.parent.get(id(node))
        if isinstance(up, ast.Attribute):
            return up.attr in dynamo_keys.DICT_READS
        if isinstance(up, ast.Subscript) and up.value is node:
            return isinstance(up.ctx, ast.Load) and self._only_read(shape, up)
        if isinstance(up, ast.keyword):
            call = shape.parent.get(id(up))
            func = getattr(call, "func", None)
            return up.arg is None or dynamo_keys.pure(func) \
                or isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS
        if isinstance(up, ast.Call):
            return dynamo_keys.pure(up.func)
        return not isinstance(up, (ast.Assign, ast.AnnAssign, ast.NamedExpr))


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
