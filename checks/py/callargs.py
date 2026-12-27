"""A callee read with the arguments one call gives it: what it denies only under a switch the caller turns
off, or one that cannot be read, is not evidence.

A parameter is a switch when the value the call gives it (positional, keyword or the default) is a literal or
cannot be read. One that receives request, user or session data is read as written."""
from __future__ import annotations

import ast
import copy
import operator
from typing import Optional

from checks.py.project import PyProject, Symbol

UNREAD = type("Unread", (), {"__repr__": lambda self: "?"})()  # a switch whose value is not known
_RUNTIME_ROOTS = frozenset({"request", "g", "session", "current_user", "self", "cls"})
_RUNTIME_PKGS = ("flask.request", "flask.g", "flask.session", "flask_login.", "flask_jwt_extended.")
_PURE = {"bool": bool, "str": str, "int": int, "len": len, "isinstance": None}
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
        ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
        ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
_NO = object()  # not a literal


class _Kwargs(dict):
    """What a call puts into a `**name` parameter, when all of it is written."""


def _literal(node: ast.AST):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        out = tuple(_literal(e) for e in node.elts)
        return _NO if _NO in out else out
    return _NO


def _dotted(node: ast.AST) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def _params(fn: ast.AST) -> list:
    a = fn.args
    return [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if x is not None]


def _runtime_value(project: PyProject, caller: Optional[Symbol], module: str, expr: ast.AST, depth: int = 3) -> bool:
    """`expr` is data the request carries, not a setting the author chose."""
    fn = caller.node if caller is not None and isinstance(caller.node, _FUNC) else None
    env = getattr(fn, "_env", {})
    for n in ast.walk(expr):
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = _dotted(n)
            if d and project.qualify(module, d).startswith(_RUNTIME_PKGS):
                return True
        if not isinstance(n, ast.Name):
            continue
        if n.id in _RUNTIME_ROOTS:
            return True
        if fn is None or n.id in env:
            continue
        if n.id in _params(fn):
            return True
        if depth > 0 and any(isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == n.id
                                                                for t in st.targets)
                             and _runtime_value(project, caller, module, st.value, depth - 1)
                             for st in ast.walk(fn)):
            return True
    if depth > 0:
        for n in ast.walk(expr):
            d = _dotted(n.func) if isinstance(n, ast.Call) else ""
            got = project.resolve(module, d) if d else None
            if got is not None and got.kind == "function" and any(
                    isinstance(x, ast.Name) and x.id in _RUNTIME_ROOTS for x in ast.walk(got.node)):
                return True
    return False


def bind(project: PyProject, caller: Optional[Symbol], module: str, call: ast.Call, target: Symbol) -> dict:
    """{parameter: its value at `call`} for the switches of `target`."""
    fn = target.node
    if not isinstance(fn, _FUNC):
        return {}
    outer = getattr(caller.node, "_env", {}) if caller is not None else {}
    args = fn.args
    positional = [a.arg for a in (*args.posonlyargs, *args.args)]
    defaults = dict(zip(reversed(positional), reversed(args.defaults)))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    if target.kind == "method" and isinstance(call.func, ast.Attribute) and positional \
            and not any(_dotted(d) == "staticmethod" for d in fn.decorator_list):
        positional = positional[1:]
    names = positional + [a.arg for a in args.kwonlyargs]

    def value(expr: ast.AST):
        got = _literal(expr)
        if got is not _NO:
            return got
        if isinstance(expr, ast.Name) and expr.id in outer:
            return outer[expr.id]
        return _NO if _runtime_value(project, caller, module, expr) else UNREAD

    env: dict = {}
    given: set = set()
    extra = _Kwargs()
    splat_at = None  # the first parameter a `*args` may fill
    for i, a in enumerate(call.args):
        if isinstance(a, ast.Starred):
            splat_at = i
            break
        if i < len(positional):
            given.add(positional[i])
            env[positional[i]] = value(a)
    open_kwargs = False
    for kw in call.keywords:
        if kw.arg is None:
            inner = outer.get(kw.value.id) if isinstance(kw.value, ast.Name) else None
            if isinstance(inner, _Kwargs):
                for k, v in inner.items():
                    if k in names:
                        given.add(k)
                        env[k] = v
                    else:
                        extra[k] = v
            elif not _runtime_value(project, caller, module, kw.value):
                open_kwargs = True
        elif kw.arg in names:
            given.add(kw.arg)
            env[kw.arg] = value(kw.value)
        else:
            extra[kw.arg] = value(kw.value)
    for i, name in enumerate(names):
        if name in given:
            continue
        if open_kwargs or splat_at is not None and splat_at <= i < len(positional):
            env[name] = UNREAD
        elif name in defaults:
            got = _literal(defaults[name])
            env[name] = UNREAD if got is _NO else got
    if args.kwarg is not None:
        env[args.kwarg.arg] = UNREAD if open_kwargs else extra
    return {k: v for k, v in env.items() if v is not _NO}


class _Pruner:
    """A copy of a function body holding only what runs for sure with the switches in `env`."""

    def __init__(self, env: dict, runtime: set):
        self.env = env
        self.runtime = runtime  # other parameters and locals

    # A test reads as ("const", value) or ("run", expr, body_ok, else_ok): the branch is kept only when it
    # is proven reachable whatever the unknown switches are. expr None: nothing is left to test.
    def test(self, e: ast.AST):
        got = _literal(e)
        if got is not _NO:
            return ("const", got)
        if isinstance(e, ast.Name) and e.id in self.env:
            v = self.env[e.id]
            return ("run", None, False, False) if v is UNREAD else ("const", v)
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            r = self.test(e.operand)
            if r[0] == "const":
                return ("const", not r[1])
            if r[1] is None:
                return r
            return ("run", e if r[1] is e.operand else ast.copy_location(ast.UnaryOp(ast.Not(), r[1]), e), r[3], r[2])
        if isinstance(e, ast.BoolOp):
            stops = isinstance(e.op, ast.Or)  # an operand with this truth decides the whole test
            left: list = []
            for v in e.values:
                r = self.test(v)
                if r[0] == "const":
                    if bool(r[1]) is stops:
                        return ("const", stops)
                    continue
                left.append(r)
            if not left:
                return ("const", not stops)
            kept = [r[1] for r in left if r[1] is not None]
            if not kept:
                return ("run", None, False, False)
            expr = kept[0] if len(kept) == 1 else e if kept == e.values \
                else ast.copy_location(ast.BoolOp(e.op, kept), e)
            body = any(r[2] for r in left) if stops else all(r[2] for r in left)
            other = all(r[3] for r in left) if stops else any(r[3] for r in left)
            return ("run", expr, body, other)
        names = {n.id for n in ast.walk(e) if isinstance(n, ast.Name)}
        if not names & self.env.keys():
            return ("run", e, True, True)
        got = self.value(e)
        if got is not _NO:
            return ("const", got)
        if names & (self.runtime | _RUNTIME_ROOTS) - self.env.keys() or any(
                isinstance(n, ast.Call) and _dotted(n.func) not in _PURE
                and _dotted(n.func).partition(".")[0] not in self.env for n in ast.walk(e)):
            return ("run", e, True, True)  # request data, only compared with the switch
        return ("run", None, False, False)

    def value(self, e: ast.AST):
        got = _literal(e)
        if got is not _NO:
            return got
        if isinstance(e, ast.Name):
            v = self.env.get(e.id, _NO)
            return _NO if v is UNREAD else v
        try:
            if isinstance(e, ast.Compare) and len(e.ops) == 1:
                a, b = self.value(e.left), self.value(e.comparators[0])
                return _NO if a is _NO or b is _NO else _OPS[type(e.ops[0])](a, b)
            if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "get" \
                    and e.args and isinstance(e.func.value, ast.Name):
                held = self.env.get(e.func.value.id)
                key = self.value(e.args[0])
                if isinstance(held, _Kwargs) and key is not _NO:
                    got = held.get(key, self.value(e.args[1]) if len(e.args) > 1 else None)
                    return _NO if got is UNREAD else got
            if isinstance(e, ast.Call) and len(e.args) == 1 and _PURE.get(_dotted(e.func)) is not None:
                a = self.value(e.args[0])
                return _NO if a is _NO else _PURE[_dotted(e.func)](a)
            if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name):
                held, key = self.env.get(e.value.id), self.value(e.slice)
                if isinstance(held, _Kwargs) and key is not _NO:
                    got = held[key]
                    return _NO if got is UNREAD else got
        except (KeyError, TypeError, ValueError):
            pass
        return _NO

    def block(self, stmts: list) -> tuple:
        """(kept statements, whether what follows is no longer reached, or not for sure)."""
        out: list = []
        unsure = False  # a return inside a `try`, `with` or loop may have left
        for st in stmts:
            if unsure:
                break
            if isinstance(st, ast.If):
                r = self.test(st.test)
                if r[0] == "const":
                    kept, stop = self.block(st.body if r[1] else st.orelse)
                    out += kept
                    if stop or kept and isinstance(kept[-1], (ast.Return, ast.Raise)):
                        return out, True
                    continue
                _, expr, body_ok, else_ok = r
                body, stop_a = self.block(st.body) if body_ok else ([], _returns(st.body))
                other, stop_b = self.block(st.orelse) if else_ok else ([], _returns(st.orelse))
                if expr is not None and (body or other):
                    new = copy.copy(st)
                    new.test, new.body, new.orelse = self.expr(expr), body or [ast.copy_location(ast.Pass(), st)], other
                    out.append(new)
                if stop_a or stop_b:
                    return out, True
                continue
            if isinstance(st, (ast.While, ast.Assert)):
                r = self.test(st.test)
                loop = isinstance(st, ast.While)
                if r[0] == "const":
                    if bool(r[1]) is not loop:  # a loop never entered, an assert that always holds
                        continue
                elif not r[2 if loop else 3]:
                    unsure = loop and _returns(st.body)
                    continue
            if isinstance(st, ast.Match) and any(
                    isinstance(n, ast.Name) and n.id in self.env for n in ast.walk(st.subject)):
                continue
            if isinstance(st, _FUNC):
                new = copy.copy(st)
                shadowed = set(_params(st))
                inner = _Pruner({k: v for k, v in self.env.items() if k not in shadowed}, self.runtime | shadowed)
                new.body = inner.block(st.body)[0] or [ast.copy_location(ast.Pass(), st)]
                new._env = inner.env
                out.append(new)
                continue
            if isinstance(st, ast.ClassDef):
                out.append(st)
                continue
            new = copy.copy(st)
            for name, field in ast.iter_fields(st):
                if name in ("body", "orelse", "finalbody"):
                    kept, stop = self.block(field)
                    unsure = unsure or stop
                    setattr(new, name, kept or ([ast.copy_location(ast.Pass(), st)] if field else []))
                elif name == "handlers":
                    handlers = []
                    for h in field:
                        h2 = copy.copy(h)
                        kept, stop = self.block(h.body)
                        unsure = unsure or stop
                        h2.body = kept or [ast.copy_location(ast.Pass(), h)]
                        handlers.append(h2)
                    new.handlers = handlers
                elif isinstance(field, ast.expr):
                    setattr(new, name, self.expr(field))
                elif name == "items":
                    new.items = [ast.withitem(self.expr(i.context_expr), i.optional_vars) for i in field]
            out.append(new)
        return out, unsure

    def expr(self, e: ast.expr) -> ast.expr:
        """`e` with its conditional expressions decided and the switches it hands on written out."""
        if isinstance(e, ast.IfExp):
            r = self.test(e.test)
            if r[0] == "const":
                return self.expr(e.body if r[1] else e.orelse)
            if r[1] is None:
                return ast.copy_location(ast.Constant(None), e)
            if not (r[2] and r[3]):  # the side that is not proven to run is not evidence
                e = copy.copy(e)
                e.body = e.body if r[2] else ast.copy_location(ast.Constant(None), e)
                e.orelse = e.orelse if r[3] else ast.copy_location(ast.Constant(None), e)
        if isinstance(e, ast.BoolOp):  # an operand runs only when the ones before it let it
            stops = isinstance(e.op, ast.Or)
            for i, v in enumerate(e.values[:-1]):
                r = self.test(v)
                if bool(r[1]) is stops if r[0] == "const" else not r[3 if stops else 2]:
                    if i == 0:
                        return self.expr(v)
                    e = ast.copy_location(ast.BoolOp(e.op, e.values[:i + 1]), e)
                    break
        new = None
        for name, field in ast.iter_fields(e):
            if isinstance(field, ast.expr):
                got = self.expr(field)
            elif isinstance(field, list):
                got = [self.expr(x) if isinstance(x, ast.expr) else
                       self.keyword(x) if isinstance(x, ast.keyword) else x for x in field]
                if all(a is b for a, b in zip(got, field)):
                    got = field
            else:
                continue
            if got is not field:
                new = new or copy.copy(e)
                setattr(new, name, got)
        new = new or e
        if isinstance(new, ast.Call):
            args = [self.switch(a) for a in new.args]
            keywords: list = []
            for k in new.keywords:
                held = self.env.get(k.value.id) if k.arg is None and isinstance(k.value, ast.Name) else None
                if isinstance(held, _Kwargs) and all(v is None or isinstance(v, bool) for v in held.values()):
                    keywords += [ast.keyword(n, ast.copy_location(ast.Constant(v), k.value)) for n, v in held.items()]
                    continue
                value = self.switch(k.value) if k.arg is not None else k.value
                keywords.append(k if value is k.value else ast.copy_location(ast.keyword(k.arg, value), k))
            if args != new.args or keywords != new.keywords:
                new = copy.copy(new)
                new.args, new.keywords = args, keywords
        return new

    def keyword(self, k: ast.keyword) -> ast.keyword:
        value = self.expr(k.value)
        return k if value is k.value else ast.copy_location(ast.keyword(k.arg, value), k)

    def switch(self, a: ast.expr) -> ast.expr:
        v = self.env.get(a.id) if isinstance(a, ast.Name) else UNREAD
        return ast.copy_location(ast.Constant(v), a) if v is None or isinstance(v, bool) else a


def _returns(stmts: list) -> bool:
    return any(isinstance(n, ast.Return) for st in stmts for n in ast.walk(st))


def _settle_locals(fn: ast.AST, env: dict) -> set:
    """Extend `env` with names computed from switches alone; return the function's other names."""
    params = set(_params(fn))
    bound: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    bound.setdefault(t.id, []).append(n.value)
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign)) and isinstance(n.target, ast.Name) \
                and n.value is not None:
            bound.setdefault(n.target.id, []).append(n.value)
    other = (params | {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}) \
        - env.keys()
    for name, values in bound.items():
        reads = [{x.id for x in ast.walk(v) if isinstance(x, ast.Name)} for v in values]
        from_data = all(r & (_RUNTIME_ROOTS | other - {name}) or any(isinstance(x, ast.Call) for x in ast.walk(v))
                        for r, v in zip(reads, values))
        if name in env:  # a parameter bound again: request data replaces the switch, anything else hides it
            if from_data:
                del env[name]
                other.add(name)
            else:
                env[name] = UNREAD
        elif any(r & env.keys() for r in reads) and not from_data:
            got = _Pruner(env, other).test(values[0]) if len(values) == 1 else ("run", None)
            env[name] = got[1] if got[0] == "const" else UNREAD
            other.discard(name)
    return other


def _reads(fn: ast.AST, env: dict) -> bool:
    """A test, a call or a short-circuit of `fn` reads one of the switches."""
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.While, ast.IfExp, ast.Assert)):
            parts = [n.test]
        elif isinstance(n, ast.Call):
            parts = [*n.args, *(k.value for k in n.keywords)]
        elif isinstance(n, ast.BoolOp):
            parts = n.values
        elif isinstance(n, ast.Match):
            parts = [n.subject]
        elif isinstance(n, ast.Assign):
            parts = [n.value]
        else:
            continue
        if any(isinstance(x, ast.Name) and x.id in env for p in parts for x in ast.walk(p)):
            return True
    return False


def specialise(project: PyProject, target: Symbol, env: dict) -> Symbol:
    """`target` as it runs with `env`; `target` itself when no switch is read."""
    if not env or not isinstance(target.node, _FUNC):
        return target
    cache = project.__dict__.setdefault("_specialised", {})
    spec = repr(sorted((k, sorted(v.items()) if isinstance(v, _Kwargs) else v) for k, v in env.items()))
    key = (target.module, id(target.node), spec)
    got = cache.get(key)
    if got is None:
        got = target
        try:
            if _reads(target.node, env):
                held = dict(env)
                other = _settle_locals(target.node, held)
                node = copy.copy(target.node)
                node.body = _Pruner(held, other).block(target.node.body)[0] or [ast.copy_location(ast.Pass(), node)]
                node._env = held
                got = Symbol(target.module, target.qualname, target.kind, node, spec)
        except RecursionError:  # too deep to read: nothing in it is proven
            node = copy.copy(target.node)
            node.body = [ast.copy_location(ast.Pass(), node)]
            got = Symbol(target.module, target.qualname, target.kind, node, spec)
        cache[key] = got
    return got
