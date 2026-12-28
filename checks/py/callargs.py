"""A callee read with the arguments one call gives it. What the call does not prove is not evidence.

A switch is a parameter, or anything derived from one, unless the value given is plain request or user data (a
test of that data is not). A callee is read in one of two ways:
 - every test that reads a switch is computed from the literals at the call: what is left is what runs;
 - otherwise every branch on a switch stays, as taken or not: what denies inside it does not count, and if it
   may return, nothing after it counts either.
Comparing request or user data with a value the call gives is a test of the data, not of a switch."""
from __future__ import annotations

import ast
import copy
import operator
import re
from typing import Optional

from checks.py.project import PyProject, Symbol

UNREAD = type("Unread", (), {"__repr__": lambda self: "?"})()  # a switch whose value is not known
_ROOTS = frozenset({"request", "g", "session", "current_user"})
_RUNTIME_PKGS = ("flask.request", "flask.g", "flask.session", "flask_login.", "flask_jwt_extended.")
_TEST_LEAF = re.compile(r"(is|has|can)_|(bool|isinstance|hasattr|any|all|startswith|endswith)$")
# What was asked, not who asks: comparing it with a setting decides whether a check runs at all.
_ASKED = frozenset({"path", "full_path", "path_info", "url", "base_url", "url_path", "url_rule", "endpoint", "method",
                    "blueprint", "host", "remote_addr"})
_PARAM_MARKS = frozenset({"Depends", "Security", "Header", "Query", "Cookie", "Form", "Body", "Path", "File"})
_PURE = {"bool": bool, "str": str, "int": int, "len": len, "any": any, "all": all}
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
        ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
        ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
_NO = object()  # not a literal; as the value of an argument, not a switch


class _Kwargs(dict):
    """What a call puts into a `**name` parameter, when all of it is written."""


class _Unread(Exception):
    """A test reads a switch and cannot be computed."""


class _List(tuple):
    """A written list or set: held as a tuple, but the code that has it can change it."""


def _literal(node: ast.AST):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        out = tuple(_literal(e) for e in node.elts)
        if _NO in out:
            return _NO
        return out if isinstance(node, ast.Tuple) else _List(out)
    return _NO


def _dotted(node: ast.AST) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def _root(node: ast.AST) -> str:
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else ""


def _params(fn: ast.AST) -> list:
    a = fn.args
    return [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if x is not None]


def _names(node: ast.AST) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _assigned(fn: ast.AST) -> dict:
    """{name: the expressions it takes its value from}, anywhere in `fn`."""
    out: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            pairs = [(t, n.value) for t in n.targets]
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            pairs = [(n.target, n.value)]
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs = [(n.target, n.iter)]
        elif isinstance(n, ast.withitem):
            pairs = [(n.optional_vars, n.context_expr)]
        else:
            continue
        for target, value in pairs:
            for t in target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]:
                if isinstance(t, ast.Name) and value is not None:
                    out.setdefault(t.id, []).append(value)
    return out


def _plain(project: PyProject, caller: Optional[Symbol], module: str, e: ast.AST, depth: int = 4) -> bool:
    """`e` is request or user data as it is: not a test of it, not a setting, not a lookup."""
    fn = caller.node if caller is not None and isinstance(caller.node, _FUNC) else None

    def again(x: ast.AST, by: Optional[Symbol] = caller, where: str = module) -> bool:
        return depth > 0 and _plain(project, by, where, x, depth - 1)

    if isinstance(e, (ast.Await, ast.Starred, ast.Subscript)):
        return again(e.value)
    if isinstance(e, ast.Name):
        if e.id in _ROOTS or e.id in ("self", "cls") or project.qualify(module, e.id).startswith(_RUNTIME_PKGS):
            return True
        if fn is None:
            return False
        if any(e.id in _params(n) for n in ast.walk(fn) if isinstance(n, _FUNC)):
            return True
        values = _assigned(fn).get(e.id)
        return bool(values) and all(map(again, values))
    if isinstance(e, ast.Attribute):
        if _TEST_LEAF.match(e.attr):
            return False
        d = _dotted(e)
        if d and project.qualify(module, d).startswith(_RUNTIME_PKGS):
            return True
        if isinstance(e.value, ast.Name) and e.value.id in ("self", "cls"):
            return e.attr == "request"
        return again(e.value)
    if not isinstance(e, ast.Call):
        return False
    d = _dotted(e.func)
    leaf = e.func.attr if isinstance(e.func, ast.Attribute) else d
    if _TEST_LEAF.match(leaf):
        return False
    got = project.resolve(module, d) if d else None
    if got is not None and got.kind == "function":
        values = [n.value for n in ast.walk(got.node) if isinstance(n, ast.Return) and n.value is not None]
        return bool(values) and all(again(v, got, got.module) for v in values)
    if d and project.qualify(module, d).startswith(_RUNTIME_PKGS):
        return True
    if isinstance(e.func, ast.Attribute) and again(e.func.value):
        return True
    return (leaf in ("str", "int") or leaf.startswith(("decode", "verify"))) and any(map(again, e.args))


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
        if isinstance(expr, (ast.Tuple, ast.List)) and not any(isinstance(x, ast.Starred) for x in expr.elts):
            items = tuple(UNREAD if _literal(x) is _NO else _literal(x) for x in expr.elts)  # its length is known
            return items if isinstance(expr, ast.Tuple) else _List(items)
        return _NO if _plain(project, caller, module, expr) else UNREAD

    env: dict = {}
    given: set = set()
    extra = _Kwargs()
    rest: list = []  # what goes into `*name`
    splat_at = None  # the first parameter a `*args` may fill
    for i, a in enumerate(call.args):
        if isinstance(a, ast.Starred):
            splat_at = i
            rest.append(value(a.value))
            break
        if i < len(positional):
            given.add(positional[i])
            env[positional[i]] = value(a)
        else:
            rest.append(value(a))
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
            elif not _plain(project, caller, module, kw.value):
                open_kwargs = True
        elif kw.arg in names:
            given.add(kw.arg)
            env[kw.arg] = value(kw.value)
        else:
            extra[kw.arg] = value(kw.value)
    for i, name in enumerate(names):
        if name in given:
            continue
        default = defaults.get(name)
        if open_kwargs or splat_at is not None and splat_at <= i < len(positional):
            env[name] = UNREAD
        elif default is not None and not (isinstance(default, ast.Call)
                                          and _dotted(default.func).rpartition(".")[2] in _PARAM_MARKS):
            got = _literal(default)
            env[name] = UNREAD if got is _NO else got
    if args.vararg is not None:
        if splat_at is not None:
            env[args.vararg.arg] = UNREAD
        elif _NO not in rest:
            env[args.vararg.arg] = tuple(rest)  # its length is known, also when an item is not
    if args.kwarg is not None:
        env[args.kwarg.arg] = UNREAD if open_kwargs else extra
    return {k: v for k, v in env.items() if v is not _NO}


class _Strip(ast.NodeTransformer):
    """What may or may not run: nothing in it is a check."""

    def visit_Call(self, node: ast.Call):
        return ast.copy_location(ast.Constant(None), node)

    def visit_Raise(self, node: ast.AST):
        return ast.copy_location(ast.Pass(), node)

    visit_Assert = visit_Raise


def _strip(node):
    if isinstance(node, list):
        return [_strip(x) for x in node]
    return _Strip().visit(copy.deepcopy(node))


def _returns(stmts: list) -> bool:
    return any(isinstance(n, ast.Return) for st in stmts for n in ast.walk(st))


def _filled(held) -> bool:
    return isinstance(held, tuple) and bool(held)


class _Reader:
    """A copy of a function body as it runs with the switches in `env`. `maybe`: every branch on a switch
    stays; else every test of one is computed, or `_Unread` is raised."""

    def __init__(self, env: dict, data: set, maybe: bool):
        self.env = env
        self.data = data | _ROOTS  # names that hold request or user data, or a local that reads no switch
        self.maybe = maybe
        self.direct = True  # a comparison met now is itself the check, not what decides whether one runs

    def reads(self, e: ast.AST) -> bool:
        return bool(_names(e) & self.env.keys())

    def _is_data(self, e: ast.AST) -> bool:
        return not self.reads(e) and bool(_names(e) & self.data)

    def compares(self, e: ast.AST) -> bool:
        """`e` asks about the request or the user, with a value the call gives, and that is the check."""
        if not self._about_the_caller(e):
            return False
        if isinstance(e, ast.Compare) and len(e.ops) == 1 and not isinstance(e.ops[0], (ast.Is, ast.IsNot)):
            sides = (e.left, e.comparators[0])
            return any(self._is_data(a) and not (self.reads(b) and any(isinstance(n, ast.Call) for n in ast.walk(b)))
                       for a, b in (sides, sides[::-1]))
        if isinstance(e, ast.Call):
            root = _root(e.func)
            return isinstance(e.func, ast.Attribute) and root in self.data and root not in self.env
        return False

    def _about_the_caller(self, e: ast.AST) -> bool:
        """A comparison in `e` can be the check: it stands on its own, is not about what was asked, and has
        something to compare with."""
        return self.direct and not any(
            isinstance(n, ast.Attribute) and n.attr in _ASKED
            or isinstance(n, ast.Name) and self.env.get(n.id) == () for n in ast.walk(e))

    def switched(self, e: ast.AST) -> bool:
        if not self.reads(e):
            return False
        if isinstance(e, ast.UnaryOp):
            return self.switched(e.operand)
        if isinstance(e, ast.BoolOp):
            return any(self.operands(e, self.switched))
        return not self.compares(e)

    def operands(self, e: ast.BoolOp, ask) -> list:
        """`ask` of every operand. Beside a test that reads no switch, a comparison decides whether it runs."""
        was = self.direct
        self.direct = was and not (isinstance(e.op, ast.And) and not all(map(self.reads, e.values)))
        try:
            return [ask(v) for v in e.values]
        finally:
            self.direct = was

    def must(self, e: ast.expr, truth: bool) -> Optional[ast.expr]:
        """A condition free of switches under which `e` has the value `truth` whatever they are; None."""
        if not self.switched(e):
            return e if truth else ast.copy_location(ast.UnaryOp(ast.Not(), e), e)
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            return self.must(e.operand, not truth)
        if not isinstance(e, ast.BoolOp):
            return None
        need_all = isinstance(e.op, ast.And) == truth
        parts = self.operands(e, lambda v: self.must(v, truth))
        if need_all and None in parts:
            return None
        parts = [p for p in parts if p is not None]
        if len(parts) < 2:
            return parts[0] if parts else None
        return ast.copy_location(ast.BoolOp(ast.And() if need_all else ast.Or(), parts), e)

    def test(self, e: ast.expr) -> tuple:
        """("const", value) or ("run", what is left to ask); exact reading only."""
        got = _literal(e)
        if got is not _NO:
            return ("const", got)
        if not self.reads(e):
            return ("run", e)
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            kind, got = self.test(e.operand)
            if kind == "const":
                return ("const", not got)
            return ("run", e if got is e.operand else ast.copy_location(ast.UnaryOp(ast.Not(), got), e))
        if isinstance(e, ast.BoolOp):
            stops = isinstance(e.op, ast.Or)  # an operand with this truth decides the whole test
            left: list = []
            unread = False

            def asked(v: ast.expr) -> tuple:
                try:
                    return self.test(v)
                except _Unread:
                    return ("unread", None)

            for kind, got in self.operands(e, asked):
                if kind == "unread":
                    unread = True
                elif kind == "run":
                    left.append(got)
                elif bool(got) is stops:
                    return ("const", stops)
            if unread:
                raise _Unread
            if not left:
                return ("const", not stops)
            if len(left) == 1:
                return ("run", left[0])
            return ("run", e if left == e.values else ast.copy_location(ast.BoolOp(e.op, left), e))
        got = self.value(e)
        if got is not _NO:
            return ("const", got)
        read = _names(e) & self.env.keys()
        if self.compares(e) or self._about_the_caller(e) and _names(e) & self.data \
                and all(_filled(self.env[n]) for n in read):
            return ("run", e)  # a question about the request, over values the call writes out
        raise _Unread

    def value(self, e: ast.AST):
        got = _literal(e)
        if got is not _NO:
            return got
        if isinstance(e, ast.Name):
            v = self.env.get(e.id, _NO)
            return _NO if v is UNREAD or isinstance(v, tuple) and UNREAD in v else v
        try:
            if isinstance(e, ast.Compare) and len(e.ops) == 1:
                a, b = self.value(e.left), self.value(e.comparators[0])
                if a is _NO or b is _NO or isinstance(a, tuple) and isinstance(b, tuple):
                    return _NO  # a list and a tuple are both held as a tuple here, and are not equal in Python
                return _OPS[type(e.ops[0])](a, b)
            if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "get" \
                    and e.args and isinstance(e.func.value, ast.Name):
                held = self.env.get(e.func.value.id)
                key = self.value(e.args[0])
                if isinstance(held, _Kwargs) and key is not _NO:
                    got = held.get(key, self.value(e.args[1]) if len(e.args) > 1 else None)
                    return _NO if got is UNREAD else got
            if isinstance(e, ast.Call) and len(e.args) == 1 and _dotted(e.func) in _PURE:
                arg = e.args[0]
                if _dotted(e.func) in ("any", "all") and isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
                    empty = self.value(arg.generators[0].iter) == ()
                    return _dotted(e.func) == "all" if empty else _NO
                a = self.value(arg)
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
        unsure = False
        for st in stmts:
            if unsure:
                break
            if isinstance(st, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.Assert, ast.Match)):
                on = getattr(st, "test", None) or getattr(st, "iter", None) or getattr(st, "subject", None)
                self.direct = not any(isinstance(n, (ast.If, ast.IfExp)) for s in getattr(st, "body", [])
                                      if isinstance(st, ast.If) for n in ast.walk(s))
                if self.maybe and self.switched(on):
                    arms = [c.body for c in st.cases] if isinstance(st, ast.Match) \
                        else [getattr(st, "body", []), getattr(st, "orelse", [])]
                    if isinstance(st, ast.If):
                        for truth, arm in ((True, st.body), (False, st.orelse)):
                            sure = self.must(st.test, truth) if arm else None
                            if sure is not None:
                                kept = self.block(arm)[0]
                                out.append(ast.copy_location(ast.If(sure, kept or [ast.copy_location(ast.Pass(), st)],
                                                                    []), st))
                    if isinstance(st, ast.Match):
                        out += [s for arm in arms for s in _strip(arm)]
                    elif not isinstance(st, ast.Assert):
                        new = copy.copy(st)
                        if isinstance(st, (ast.If, ast.While)):
                            new.test = self.expr(st.test)
                        new.body, new.orelse = _strip(st.body), _strip(st.orelse)
                        out.append(new)
                    unsure = any(map(_returns, arms))
                    continue
                if not self.maybe and self.reads(on):
                    if isinstance(st, ast.Match):
                        raise _Unread
                    if isinstance(st, (ast.For, ast.AsyncFor)):
                        held = self.env.get(on.id) if isinstance(on, ast.Name) else None
                        held = held if _filled(held) else self.value(on)
                        if held is _NO:
                            raise _Unread
                        kind, got = ("const", bool(held)) if not held else ("run", on)
                    else:
                        kind, got = self.test(on)
                    if kind == "const":
                        if isinstance(st, ast.If) or not got:
                            if isinstance(st, ast.Assert):
                                out.append(st) if not got else None
                                continue
                            kept, stop = self.block(st.body if got else st.orelse)
                            out += kept
                            if stop or kept and isinstance(kept[-1], (ast.Return, ast.Raise)):
                                return out, True
                            continue
                        if isinstance(st, ast.Assert):
                            continue
                    elif isinstance(st, (ast.If, ast.While)):
                        st = copy.copy(st)
                        st.test = got
            self.direct = True
            if not self.maybe and self._left_early(st):
                raise _Unread
            if isinstance(st, _FUNC):
                new = copy.copy(st)
                shadowed = set(_params(st))
                inner = _Reader({k: v for k, v in self.env.items() if k not in shadowed}, self.data | shadowed,
                                self.maybe)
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
                elif name in ("handlers", "cases"):
                    arms = []
                    for h in field:
                        h2 = copy.copy(h)
                        kept, stop = self.block(h.body)
                        unsure = unsure or stop
                        h2.body = kept or [ast.copy_location(ast.Pass(), st)]
                        if self.maybe and name == "handlers" and not any(isinstance(s, ast.Raise) for s in kept) \
                                and any(isinstance(n, ast.If) and self.switched(n.test) for n in ast.walk(h)):
                            h2.type = None  # what it was meant to raise again may be swallowed
                        arms.append(h2)
                    setattr(new, name, arms)
                elif isinstance(field, ast.expr):
                    setattr(new, name, self.expr(field))
                elif name == "items":
                    new.items = [ast.withitem(self.expr(i.context_expr), i.optional_vars) for i in field]
            out.append(new)
        return self._returned(out, unsure), unsure

    def _left_early(self, st: ast.stmt) -> bool:
        """What a switch decides in `st` can be left without a denial: a handler goes on, or a loop is broken off."""
        if isinstance(st, ast.Try):
            return any(map(self.reads, st.body)) and any(
                not any(isinstance(n, ast.Raise) for n in ast.walk(h)) for h in st.handlers)
        return isinstance(st, (ast.For, ast.AsyncFor, ast.While)) and self.reads(st) \
            and any(isinstance(n, ast.Break) for n in ast.walk(st))

    def _returned(self, out: list, unsure: bool) -> list:
        """A function defined here is not what is handed back when the reading stopped early, the name is
        bound again, or what is returned depends on a switch."""
        defs = {s.name for s in out if isinstance(s, _FUNC)}
        if not defs:
            return out
        rest = [s for s in out if not isinstance(s, _FUNC)]
        if unsure or self.maybe and any(isinstance(n, ast.Return) and n.value is not None and self.reads(n.value)
                                        for s in rest for n in ast.walk(s)):
            return rest
        if any(isinstance(n, ast.Return) and n is not s and not (n.value is not None and _names(n.value) & defs)
               for s in rest for n in ast.walk(s)):
            return rest  # on some path what is handed back is not the wrapper
        rebound = defs & {n.id for s in rest for n in ast.walk(s)
                          if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        return [s for s in out if not (isinstance(s, _FUNC) and s.name in rebound)]

    def expr(self, e: ast.expr) -> ast.expr:
        """`e` with what may not run taken out, and the switches it hands on written out."""
        if isinstance(e, ast.IfExp) and self.reads(e.test):
            if not self.maybe:
                kind, got = self.test(e.test)
                if kind == "const":
                    return self.expr(e.body if got else e.orelse)
            elif self.switched(e.test):
                e = copy.copy(e)
                if self.must(e.test, True) is None:
                    e.body = _strip(e.body)
                if self.must(e.test, False) is None:
                    e.orelse = _strip(e.orelse)
        if isinstance(e, ast.BoolOp) and self.reads(e):  # an operand runs only when the ones before it let it
            stops = isinstance(e.op, ast.Or)
            for i, v in enumerate(e.values[:-1]):
                if self.maybe:
                    if self.switched(v):
                        e = ast.copy_location(ast.BoolOp(e.op, e.values[:i + 1] + _strip(e.values[i + 1:])), e)
                        break
                elif self.reads(v):
                    kind, got = self.test(v)
                    if kind == "const" and bool(got) is stops:
                        if i == 0:
                            return self.expr(v)
                        e = ast.copy_location(ast.BoolOp(e.op, e.values[:i + 1]), e)
                        break
        if self.maybe and isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)) \
                and any(self.switched(g.iter) for g in e.generators):
            return _strip(e)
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


def _fills(env: dict, data: set, value: ast.expr) -> bool:
    """`value`, read with what the call gave, is request or user data and not a test of it."""
    try:
        kind, got = _Reader(env, data, False).test(value)
    except _Unread:
        return False
    return kind == "run" and not isinstance(got, (ast.Compare, ast.BoolOp, ast.UnaryOp)) \
        and not _names(got) & env.keys() and bool(_names(got) & (_ROOTS | data))


def _mutable(v) -> bool:
    """The held value is, or holds, something that can be changed in place."""
    return isinstance(v, (_List, _Kwargs)) or isinstance(v, tuple) and any(map(_mutable, v))


def _items(v) -> tuple:
    return tuple(v.values()) if isinstance(v, _Kwargs) else v if isinstance(v, tuple) else ()


def _harmless(node: ast.AST, v, parents: dict) -> bool:
    """`node` gives the mutable value `v`, and what is done with it here can only read it: it cannot be changed
    through this use, or be reached under another name."""
    p = parents.get(node)
    deep = any(map(_mutable, _items(v)))  # a copy of it still hands out something that can be changed

    def item(at: ast.expr, where: ast.AST) -> bool:
        """`where` gives one value out of `v`."""
        key, got = _literal(at), None
        if isinstance(v, _Kwargs) and key is not _NO and isinstance(key, str):
            got = v.get(key)
        else:
            got = next((x for x in _items(v) if _mutable(x)), None)
        return not _mutable(got) or _harmless(where, got, parents)

    if isinstance(p, ast.Subscript) and p.value is node:
        if not isinstance(p.ctx, ast.Load):
            return False
        if isinstance(p.slice, ast.Slice):
            return not deep or _harmless(p, v, parents)
        return item(p.slice, p)
    if isinstance(p, ast.Attribute):
        call = parents.get(p)
        if not (isinstance(call, ast.Call) and call.func is p):
            return False  # a bound method kept, or an attribute that is not known
        if p.attr == "get" and isinstance(v, _Kwargs) and call.args:
            return item(call.args[0], call)
        if p.attr in ("index", "count", "isdisjoint", "issubset", "issuperset", "keys"):
            return True
        return p.attr in ("copy", "union", "intersection", "difference", "items", "values") and not deep
    if isinstance(p, (ast.Compare, ast.FormattedValue)) or isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not):
        return True
    if isinstance(p, (ast.If, ast.While, ast.IfExp, ast.Assert)) and p.test is node:
        return True
    if isinstance(p, (ast.BoolOp, ast.IfExp)):
        return _harmless(p, v, parents)  # the value goes on
    if isinstance(p, (ast.For, ast.AsyncFor, ast.comprehension)):
        return p.iter is node and not deep
    if isinstance(p, ast.BinOp):
        return not deep
    if isinstance(p, ast.Starred):
        return isinstance(p.ctx, ast.Load) and not deep
    if isinstance(p, ast.keyword):
        return p.arg is None and not deep  # `**name`: the callee gets a dict of its own
    if isinstance(p, ast.Call) and node in p.args:
        name = _dotted(p.func)
        if name in ("len", "bool", "str", "repr", "any", "all", "isinstance", "print", "sum", "min", "max"):
            return True
        if name in ("set", "list", "tuple", "sorted", "frozenset", "enumerate", "reversed", "dict", "zip"):
            return not deep
        return isinstance(p.func, ast.Attribute) and p.func.attr == "join" and isinstance(p.func.value, ast.Constant)
    return False


def _only_read(fn: ast.AST, name: str, v, parents: dict) -> bool:
    """Every use of `name` in `fn` only reads the value it holds."""
    for n in ast.walk(fn):
        if not isinstance(n, ast.Name) or n.id != name:
            continue
        if isinstance(n.ctx, ast.Load):
            if not _harmless(n, v, parents):
                return False
        elif isinstance(parents.get(n), ast.AugAssign):
            return False
    return True


def _settle(fn: ast.AST, env: dict) -> set:
    """Extend `env` with every name derived from a switch; return the function's other names."""
    params = set(_params(fn))
    bound = _assigned(fn)
    data = (params | {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}) \
        - env.keys()
    for name in params & env.keys() & bound.keys():  # a parameter bound again
        if env[name] is None and all(_fills(env, data, v) for v in bound[name]):
            del env[name]  # nothing was given: it holds what the request carries
            data.add(name)
        else:
            env[name] = UNREAD
    parents = {c: p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
    for name, v in list(env.items()):
        if _mutable(v) and not _only_read(fn, name, v, parents):
            env[name] = UNREAD  # something else may change it
    reads = {n: set().union(*map(_names, values)) for n, values in bound.items()}
    reader = _Reader(env, data, False)
    for _ in range(len(bound)):
        new = [n for n, values in bound.items() if n not in env and reads[n] & env.keys()
               and not all(isinstance(v, ast.Name) and _filled(env.get(v.id)) for v in values)]  # not an item
        if not new:
            break
        for name in new:
            got = ("run", None)
            if len(bound[name]) == 1:
                try:
                    got = reader.test(bound[name][0])
                except _Unread:
                    pass
            v = got[1] if got[0] == "const" else UNREAD
            env[name] = UNREAD if _mutable(v) and not _only_read(fn, name, v, parents) else v
            data.discard(name)
            reader.data.discard(name)
    return data


def _read(fn: ast.AST, env: dict) -> ast.AST:
    """A copy of `fn` as it runs with `env`."""
    node = copy.copy(fn)
    held = dict(env)
    data = _settle(fn, held)
    for maybe in (False, True):
        try:
            body = _Reader(held, data, maybe).block(fn.body)[0]
        except _Unread:
            continue
        break
    node.body = body or [ast.copy_location(ast.Pass(), node)]
    node._env, node._unread = held, maybe
    node._written = fn if maybe else None  # what is left out must not be why the rest looks sound
    # Not as written: what is left has to be a check that cannot be passed, also for a hook.
    node._changed = maybe or [ast.dump(s) for s in node.body] != [ast.dump(s) for s in fn.body]
    return node


def _written_as(v):
    """`v` as text that keeps a list apart from a tuple: they are read differently."""
    if isinstance(v, _Kwargs):
        return sorted((k, _written_as(x)) for k, x in v.items())
    if isinstance(v, tuple):
        return ["list" if isinstance(v, _List) else "tuple", *map(_written_as, v)]
    return v


def specialise(project: PyProject, target: Symbol, env: dict) -> Symbol:
    """`target` as it runs with `env`; `target` itself when no switch is read."""
    if not env or not isinstance(target.node, _FUNC):
        return target
    cache = project.__dict__.setdefault("_specialised", {})
    spec = repr(sorted((k, _written_as(v)) for k, v in env.items()))
    key = (target.module, id(target.node), spec)
    got = cache.get(key)
    if got is None:
        got = target
        try:
            if any(_names(st) & env.keys() for st in target.node.body):
                got = Symbol(target.module, target.qualname, target.kind, _read(target.node, env), spec)
        except RecursionError:  # too deep to read: nothing in it is proven
            node = copy.copy(target.node)
            node.body, node._unread, node._changed = [ast.copy_location(ast.Pass(), node)], True, True
            got = Symbol(target.module, target.qualname, target.kind, node, spec)
        cache[key] = got
    return got
