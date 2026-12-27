"""Routes registered through a project wrapper around `add_url_rule` / `add_resource`.

A registrar is a project function or method whose own body hands one of its parameters, as the
view or resource, to `add_url_rule`, `add_resource` or another registrar (at most 3 deep). A call
of a registrar is read by writing out the direct call it stands for, so the route then goes through
the same path as a direct one. What cannot be read is listed in `scan().unread`, for one scan note.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Optional

from checks.py.callgraph import _dotted, class_bases, find_method
from checks.py.project import PyProject, Symbol
from checks.py.rules_taint import _is_test_module

DIRECT = ("add_url_rule", "add_resource")
_FASTAPI = {"add_api_route": "endpoint", "add_api_websocket_route": "endpoint", "add_route": "route",
            "add_websocket_route": "route"}
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_MAX_DEPTH = 3
_MAX_URLS = 16
_APP_WORDS = frozenset({"app", "bp", "api", "blueprint", "router", "ns", "namespace"})


@dataclass(eq=False)
class Fn:
    """One function body: the calls of its own, and what its names are bound to."""
    module: str
    node: ast.AST
    cls: Optional[Symbol]  # the class a method belongs to
    parent: Optional[ast.AST]  # the function around a nested one
    calls: list = field(default_factory=list)  # (call, unconditional)
    binds: dict = field(default_factory=dict)  # name -> [(value or None, unconditional)]
    loops: dict = field(default_factory=dict)  # `for x in p:` -> x -> p
    touched: dict = field(default_factory=dict)  # name -> an attribute of it is changed here

    def __post_init__(self):
        a = self.node.args
        self.static = any(_dotted(d) == "staticmethod" for d in self.node.decorator_list)
        self.positional = [p.arg for p in a.posonlyargs + a.args]
        self.kwonly = [p.arg for p in a.kwonlyargs]
        self.vararg = a.vararg.arg if a.vararg else None
        self.kwarg = a.kwarg.arg if a.kwarg else None
        self.params = set(self.positional + self.kwonly + [x for x in (self.vararg, self.kwarg) if x])
        self.method = self.cls is not None and not self.static
        self.me = self.positional[0] if self.method and self.positional else None


@dataclass(eq=False)
class Site:
    """One call of an application or test module, with the functions around it."""
    module: str
    call: ast.Call
    fns: tuple  # Fn, outermost first
    cls: Optional[Symbol]
    decorator: bool
    applied: bool  # the result is called: `app.route(u)(view)`


@dataclass(eq=False)
class Registration:
    """The direct call that a call of a registrar stands for."""
    module: str  # where the call is written: the view and the urls are read there
    attr: str  # "add_url_rule" | "add_resource"
    call: ast.Call
    owner_module: str
    owner: str  # dotted name of the object registered on, "" when unknown
    wraps: list  # (module, decorator dotted name or None, unconditional)
    path_guess: bool  # the wrapper rewrites the url, or registers on an object it holds
    site: ast.Call = None


@dataclass
class Scan:
    registrations: dict = field(default_factory=dict)  # module -> [Registration]
    forwarders: set = field(default_factory=set)  # ids of calls whose registrations are all listed
    unread: list = field(default_factory=list)  # (rel file, line, col) of calls whose routes are not checked
    exempts: set = field(default_factory=set)  # ids of `.exempt(view)` calls inside followed registrars


def view_target(project: PyProject, module: str, expr: Optional[ast.AST], depth: int = 0):
    """(handler Symbol or None, display name) for a view_func / resource argument."""
    if expr is None or depth > 3:
        return None, "?"
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "as_view"):
        return view_target(project, module, expr.func.value, depth + 1)
    name = _dotted(expr)
    if not name:
        return None, "<lambda>" if isinstance(expr, ast.Lambda) else "?"
    sym = project.resolve(module, name)
    if sym is not None and sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call):
            return view_target(project, sym.module, value, depth + 1)
        return None, name.rsplit(".", 1)[-1]
    return sym, (sym.qualname.rsplit(".", 1)[-1] if sym else name.rsplit(".", 1)[-1])


def _names(node) -> list:
    return [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]


# -- indexing --------------------------------------------------------------------------------


# Only a module whose text has one of these (or a registrar's name) can hold anything read here.
_WORDS = re.compile("|".join(DIRECT + tuple(_FASTAPI))
                    + r"|^(?![ \t]*@).*\.route\(", re.MULTILINE)


def _index(project: PyProject, modules: list, fns: list, sites: list, refs: list) -> None:
    """Add the functions, call sites and non-call name loads of `modules`."""
    for mod in modules:
        symbols = project.symbols(mod.name)
        classes = {id(s.node): s for s in symbols.values() if s.kind == "class"}
        decorators: set = set()
        called: set = set()
        applied: set = set()
        stack = [(mod.pf.tree, (), None, True)]
        while stack:
            node, around, cls, top = stack.pop()
            fn = around[-1] if around else None
            if isinstance(node, (*_FUNC, ast.ClassDef)):
                decorators.update(id(d) for d in node.decorator_list)
                for d in node.decorator_list:
                    stack.append((d, around, cls, top))
            if isinstance(node, _FUNC):
                inner = Fn(mod.name, node, cls, fn.node if fn is not None else None)
                fns.append(inner)
                stack.extend((c, around + (inner,), None, True) for c in reversed(node.body))
                stack.extend((d, around, cls, top) for d in node.args.defaults + node.args.kw_defaults
                             if d is not None)
                continue
            if isinstance(node, ast.ClassDef):
                sym = classes.get(id(node)) or Symbol(mod.name, node.name, "class", node)
                stack.extend((c, around, sym, top) for c in reversed(node.body))
                continue
            if isinstance(node, ast.Call):
                called.add(id(node.func))
                if isinstance(node.func, ast.Call):
                    applied.add(id(node.func))
                sites.append(Site(mod.name, node, around, cls if not around else around[-1].cls,
                                  id(node) in decorators, id(node) in applied))
                if fn is not None:
                    fn.calls.append((node, top))
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                if id(node) not in called:
                    refs.append((mod.name, node, around))
            if fn is not None:
                _note_bindings(fn, node, top)
            inner_top = top and not isinstance(node, (ast.If, ast.IfExp, ast.Try, ast.While, ast.BoolOp,
                                                      *((ast.Match,) if hasattr(ast, "Match") else ()),
                                                      *((ast.TryStar,) if hasattr(ast, "TryStar") else ())))
            stack.extend((c, around, cls, inner_top) for c in reversed(list(ast.iter_child_nodes(node))))


def _note_bindings(fn: Fn, node, top: bool) -> None:
    targets, value = [], None
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        targets, value = [node.target], node.value
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        if isinstance(node.target, ast.Name) and isinstance(node.iter, ast.Name):
            fn.loops[node.target.id] = node.iter.id
        else:
            targets, value = [node.target], node.iter
    elif isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id == "setattr" and node.args:
            targets = [ast.Attribute(node.args[0], "?", ast.Store())]
        elif isinstance(func, ast.Attribute) and func.attr in ("append", "extend", "insert", "update") \
                and isinstance(func.value, ast.Attribute):
            targets = [func.value]
    for t in targets:
        for x in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t]):
            if isinstance(x, ast.Name):
                fn.binds.setdefault(x.id, []).append((value, top))
            elif isinstance(x, (ast.Attribute, ast.Subscript)):
                base = x
                while isinstance(base, (ast.Attribute, ast.Subscript)):
                    base = base.value
                if isinstance(base, ast.Name):
                    fn.touched[base.id] = True
                    if isinstance(x, ast.Subscript) and isinstance(x.value, ast.Name):
                        fn.binds.setdefault(base.id, []).append((None, top))


# -- what a forwarded expression stands for ---------------------------------------------------


@dataclass
class _From:
    param: Optional[str] = None
    wraps: list = field(default_factory=list)  # (decorator dotted or None, unconditional)
    rewritten: bool = False
    as_view: Optional[ast.AST] = None  # the name given to `.as_view()`


def _source(fn: Fn, node, top: bool, seen: frozenset = frozenset(), depth: int = 0) -> Optional[_From]:
    """The parameter `node` passes on, with the decorators put around it on the way. None when it
    is not a parameter passed on."""
    if depth > 20:
        return None
    if isinstance(node, ast.Name):
        name = node.id
        if name in fn.loops:
            name = fn.loops[name]
        if name in seen:
            return _From(name) if name in fn.params else None
        binds = fn.binds.get(name, [])
        out = _From(name) if name in fn.params else None
        for value, sure in binds:
            got = _source(fn, value, top and sure, seen | {name}, depth + 1) if value is not None else None
            if got is None:
                if out is not None:
                    out.rewritten = True
                    out.wraps.append((None, False))
                continue
            if out is None:
                out = got
            else:
                out.wraps += got.wraps
                out.rewritten = out.rewritten or got.rewritten
                out.as_view = out.as_view or got.as_view
        return out
    if isinstance(node, (ast.IfExp, ast.BoolOp)):  # one of several: what wraps it may not run
        sides = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values
        got = [_source(fn, x, False, seen, depth + 1) for x in sides]
        got = [g for g in got if g is not None]
        if not got or len({g.param for g in got}) != 1:
            return None
        got[0].wraps = [w for g in got for w in g.wraps]
        return got[0]
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "as_view":
            got = _source(fn, node.func.value, top, seen, depth + 1)
            if got is not None:
                got.as_view = node.args[0] if node.args else None
            return got
        maker = node.func.func if isinstance(node.func, ast.Call) else node.func
        for a in node.args:
            got = _source(fn, a, top, seen, depth + 1)
            if got is not None:
                got.wraps.append((_dotted(maker) or None, top))
                return got
    return None


def _params_in(fn: Fn, expr) -> list:
    """The parameters `expr` is built from, through locals."""
    out: list = []
    seen: set = set()
    todo = _names(expr)
    while todo:
        name = todo.pop(0)
        name = fn.loops.get(name, name)
        if name in seen or name == fn.me:
            continue
        seen.add(name)
        if name in fn.params:
            out.append(name)
        else:
            todo += [n for value, _ in fn.binds.get(name, []) if value is not None for n in _names(value)]
    return out


@dataclass
class _Bound:
    """A registrar's parameters as one call fills them."""
    values: dict = field(default_factory=dict)  # name -> expression
    star: list = field(default_factory=list)  # what `*name` receives
    extra: list = field(default_factory=list)  # keywords `**name` receives


def _bind(fn: Fn, call: ast.Call, skip_first: bool) -> _Bound:
    out = _Bound()
    positional = fn.positional[1:] if skip_first else fn.positional
    for i, a in enumerate(call.args):
        if isinstance(a, ast.Starred):
            out.star.append(a)
        elif i < len(positional) and not out.star:
            out.values[positional[i]] = a
        else:
            out.star.append(a)
    for k in call.keywords:
        if k.arg is not None and (k.arg in positional or k.arg in fn.kwonly):
            out.values[k.arg] = k.value
        else:
            out.extra.append(k)
    args = fn.node.args
    all_pos = fn.positional
    for name, default in zip(all_pos[len(all_pos) - len(args.defaults):], args.defaults):
        out.values.setdefault(name, default)
    for name, default in zip(fn.kwonly, args.kw_defaults):
        if default is not None:
            out.values.setdefault(name, default)
    return out


def _unknown() -> ast.AST:
    return ast.Call(ast.Name("_unread", ast.Load()), [], [])


def _substitute(fn: Fn, expr, bound: _Bound, top: bool) -> tuple:
    """(expressions at the call site, wraps, rewritten, as_view name) for one forwarded argument."""
    if isinstance(expr, ast.Starred):
        got = _source(fn, expr.value, top)
        if got is not None and got.param == fn.vararg:
            return list(bound.star), got.wraps, got.rewritten, None
        return [_unknown()], [], True, None
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        first = _source(fn, expr.values[0], top)
        if first is not None:
            value = bound.values.get(first.param)
            if value is not None and not (isinstance(value, ast.Constant) and value.value is None):
                return [value], first.wraps, first.rewritten, None
            return [expr.values[-1]], [], False, None
    got = _source(fn, expr, top)
    if got is not None:
        if got.param == fn.vararg:
            values = list(bound.star)
        else:
            value = bound.values.get(got.param)
            values = [] if value is None else [value]
        return values, got.wraps, got.rewritten, got.as_view
    used = _params_in(fn, expr)
    if used:
        values = [v for n in used for v in (bound.star if n == fn.vararg else [bound.values.get(n)]) if v is not None]
        return values or [_unknown()], [], True, None
    return [expr], [], False, None


# -- the scan ---------------------------------------------------------------------------------


@dataclass(eq=False)
class _Forward:
    fn: Fn  # the registrar
    call: ast.Call  # the call inside it
    top: bool
    attr: str
    target: Optional["_Registrar"] = None  # None for a direct add_url_rule / add_resource


@dataclass(eq=False)
class _Registrar:
    fn: Fn
    name: str
    forwards: list = field(default_factory=list)
    uses: list = field(default_factory=list)  # (site, resolved) | (site, _Registrar) for a forwarding use
    depth: int = 1


def _view_arg(call: ast.Call, attr: str) -> Optional[ast.AST]:
    index, name = (0, "resource") if attr == "add_resource" else (2, "view_func")
    if len(call.args) > index and not isinstance(call.args[0], ast.Starred):
        return call.args[index]
    return next((k.value for k in call.keywords if k.arg == name), None)


class _Scanner:
    def __init__(self, project: PyProject):
        self.project = project
        self.fns: list = []
        self.sites: list = []
        self.refs: list = []  # (module, expr node, fns) of a Name/Attribute load that is not itself called
        self.by_node: dict = {}  # id(function node) -> _Registrar
        self.by_name: dict = {}  # name -> [_Registrar]
        self.classes: dict = {}
        self.out = Scan()
        self.done: set = set()  # ids of calls already counted
        self._load()

    def _load(self) -> None:
        """Index the modules that register routes, then those that name a registrar, and so on."""
        left = list(self.project.iter_modules(include_tests=True))
        now = [m for m in left if _WORDS.search(m.pf.text)]
        for _ in range(_MAX_DEPTH + 1):
            if not now:
                return
            _index(self.project, now, self.fns, self.sites, self.refs)
            taken = {m.name for m in now}
            left = [m for m in left if m.name not in taken]
            self.by_node.clear()
            self.by_name.clear()
            self._find()
            now = [m for m in left if any(name in m.pf.text for name in self.by_name)] if self.by_name else []

    # -- which functions are registrars -----------------------------------------------------

    def _find(self) -> None:
        for depth in range(1, _MAX_DEPTH + 1):
            found = []
            for fn in self.fns:
                if not fn.params or fn.node.name in DIRECT:
                    continue
                known = self.by_node.get(id(fn.node))
                for call, top in fn.calls:
                    func = call.func
                    leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    if known is not None and any(f.call is call for f in known.forwards):
                        continue
                    if leaf in DIRECT and isinstance(func, ast.Attribute):
                        got = _source(fn, _view_arg(call, leaf), top) if _view_arg(call, leaf) is not None else None
                        if got is not None and got.param != fn.me:
                            found.append(_Forward(fn, call, top, leaf))
                    elif leaf in self.by_name:
                        for target in self._matches(Site(fn.module, call, (fn,), fn.cls, False, False))[0]:
                            if target.fn.node is fn.node:
                                continue
                            sent = _bind(target.fn, call, self._skips(target.fn, call))
                            if self._passes_view(fn, target, sent, top):
                                found.append(_Forward(fn, call, top, target.forwards[0].attr, target))
                                break
            if not found:
                return
            for forward in found:
                fn = forward.fn
                reg = self.by_node.get(id(fn.node))
                if reg is None:
                    reg = self.by_node[id(fn.node)] = _Registrar(fn, fn.node.name, depth=depth)
                    self.by_name.setdefault(fn.node.name, []).append(reg)
                reg.forwards.append(forward)

    def _passes_view(self, fn: Fn, target: _Registrar, sent: _Bound, top: bool) -> bool:
        """What `fn` gives `target` as its view is one of `fn`'s own parameters."""
        for forward in target.forwards:
            args = self._forwarded(forward, sent)
            if args is None:
                continue
            view = self._view_of(forward, args[0])
            if view is not None:
                got = _source(fn, view, top)
                if got is not None and got.param != fn.me:
                    return True
        return False

    # -- writing out the call a registrar call stands for ------------------------------------

    def _forwarded(self, forward: _Forward, bound: _Bound) -> Optional[tuple]:
        """(call with the call site's expressions in it, wraps, rewritten)."""
        fn, call = forward.fn, forward.call
        args: list = []
        kws: list = []
        direct_rule = forward.target is None and forward.attr == "add_url_rule"
        wraps: list = []
        rewritten = False
        view = _view_arg(call, forward.attr) if forward.target is None else None
        as_view = None
        for index, a in enumerate(call.args):
            values, w, r, named = _substitute(fn, a, bound, forward.top)
            if a is view or forward.target is not None:
                wraps += w
                as_view = as_view or named
            else:
                rewritten = rewritten or r
            if direct_rule and index < 3:  # by keyword: one forwarded argument may stand for several
                name = ("rule", "endpoint", "view_func")[index]
                kws += [ast.keyword(name, v) for v in (values[:_MAX_URLS] if name == "rule" else values[:1])]
            else:
                args += values[:_MAX_URLS]
        for k in call.keywords:
            if k.arg is None:
                got = _source(fn, k.value, forward.top)
                if got is not None and got.param == fn.kwarg:
                    kws += bound.extra
                    if fn.binds.get(fn.kwarg):
                        kws += [ast.keyword("endpoint", _unknown())] \
                            if not any(x.arg == "endpoint" for x in bound.extra) else []
                continue
            values, w, r, named = _substitute(fn, k.value, bound, forward.top)
            if k.value is view or (forward.target is not None and w):
                wraps += w
                as_view = as_view or named
            elif k.arg in ("rule", "urls"):
                rewritten = rewritten or r
            elif r and k.arg in ("endpoint", "methods"):
                values = [_unknown()]
            if values:
                kws += [ast.keyword(k.arg, v) for v in (values[:_MAX_URLS] if direct_rule and k.arg == "rule"
                                                        else values[:1])]
        if as_view is not None and forward.target is None and forward.attr == "add_url_rule" \
                and not any(k.arg == "endpoint" for k in kws):
            values = _substitute(fn, as_view, bound, forward.top)[0]
            if values:
                kws.append(ast.keyword("endpoint", values[0]))
        return ast.Call(call.func, args, kws), wraps, rewritten

    def _view_of(self, forward: _Forward, call: ast.Call) -> Optional[ast.AST]:
        """The view argument of a written-out call of `forward`'s target."""
        if forward.target is None:
            return _view_arg(call, forward.attr)
        inner = forward.target
        sent = _bind(inner.fn, call, self._skips(inner.fn, forward.call))
        for f in inner.forwards:
            got = self._forwarded(f, sent)
            if got is not None:
                view = self._view_of(f, got[0])
                if view is not None:
                    return view
        return None

    def _expand(self, reg: _Registrar, site: Site, bound: _Bound, receiver: tuple, seen: frozenset) -> list:
        """The direct registrations one call of `reg` stands for. `receiver` is (module, expr)."""
        if reg in seen or len(seen) >= _MAX_DEPTH:
            return []
        out = []
        for forward in reg.forwards:
            call, wraps, rewritten = self._forwarded(forward, bound)
            fn = forward.fn
            wraps = [(fn.module, name, sure) for name, sure in wraps] + self._changes(fn, forward)
            recv, module, guess = self._receiver(fn, forward, bound, receiver)
            if guess:  # what protects the object the instance holds is not known
                wraps.append((fn.module, None, False))
            if forward.target is None:
                owner = _dotted(recv) if recv is not None else ""
                calls = [call]
                if forward.attr == "add_url_rule":  # one registration per url the loop or `*urls` hands on
                    rules = [k for k in call.keywords if k.arg == "rule"]
                    rest = [k for k in call.keywords if k.arg != "rule"]
                    calls = [ast.Call(call.func, call.args, [k, *rest]) for k in rules] or [call]
                out += [Registration(site.module, forward.attr, c, module, owner, list(wraps),
                                     rewritten or guess, site.call) for c in calls]
                continue
            sent = _bind(forward.target.fn, call, self._skips(forward.target.fn, forward.call))
            for got in self._expand(forward.target, site, sent, (module, recv), seen | {reg}):
                got.wraps = wraps + got.wraps
                got.path_guess = got.path_guess or rewritten or guess
                out.append(got)
        # Branches that wrap differently: which one runs is not known.
        if len({tuple(sorted(str(w[1]) for w in r.wraps)) for r in out}) > 1:
            every = list(dict.fromkeys((w[0], w[1], False) for r in out for w in r.wraps))
            for r in out:
                r.wraps = every
        return out

    def _receiver(self, fn: Fn, forward: _Forward, bound: _Bound, receiver: tuple) -> tuple:
        """(expression, module, is a guess) for the object a forwarding call registers on."""
        func = forward.call.func
        base = func.value if isinstance(func, ast.Attribute) else None
        if base is None:
            return None, fn.module, False
        if isinstance(base, ast.Call) and _dotted(base.func) == "super":
            return receiver[1], receiver[0], False
        if isinstance(base, ast.Name):
            if base.id == fn.me:
                return receiver[1], receiver[0], False
            if base.id in fn.params:
                return bound.values.get(base.id), receiver[0], False
        d = _dotted(base)
        if d and d.split(".")[0] == fn.me:
            return receiver[1], receiver[0], True  # an object the instance holds
        return base, fn.module, False

    def _changes(self, fn: Fn, forward: _Forward) -> list:
        """What else the registrar does to the view it passes on."""
        view = _view_arg(forward.call, forward.attr) if forward.target is None else None
        got = _source(fn, view, forward.top) if view is not None else None
        if got is None:
            return []
        out = []
        names = {got.param} | ({view.id} if isinstance(view, ast.Name) else set())
        if names & set(fn.touched):
            out.append((fn.module, None, False))
        for call, top in fn.calls:
            if isinstance(call.func, ast.Attribute) and call.func.attr == "exempt" \
                    and any(isinstance(a, ast.Name) and a.id in names for a in call.args) \
                    and not any(w[0] == _dotted(call.func) for w in got.wraps):
                out.append((fn.module, _dotted(call.func) or None, top))
        return out

    # -- which registrar a call names --------------------------------------------------------

    def _skips(self, fn: Fn, call: ast.Call) -> bool:
        """The first parameter is filled by the receiver, not by an argument."""
        if not fn.method or not isinstance(call.func, ast.Attribute):
            return False
        is_class_method = any(_dotted(d) == "classmethod" for d in fn.node.decorator_list)
        d = _dotted(call.func.value)
        sym = self.project.resolve(fn.module, d) if d else None
        return is_class_method or not (sym is not None and sym.kind == "class")

    def _class_of(self, module: str, node, fns: tuple, cls: Optional[Symbol], depth: int = 0):
        """The project class `node` is an instance of; False when it is known to be something
        else; None when it cannot be told."""
        fn = fns[-1] if fns else None
        if depth > 3:
            return None
        if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.Tuple, ast.Constant, ast.ListComp, ast.DictComp)):
            return False
        if isinstance(node, ast.Call):
            d = _dotted(node.func)
            if d == "super":
                bases = class_bases(self.project, cls) if cls is not None else []
                return bases[0] if bases else None
            if not d:
                return None
            sym = self.project.resolve(module, d)
            if sym is not None:
                return sym if sym.kind == "class" else None
            q = self.project.qualify(module, d)
            if q.startswith(".") or self.project.local_unresolved(module, d):
                return None
            leaf = q.rpartition(".")[2]
            return False if leaf[:1].isupper() or leaf in ("set", "list", "dict") else None
        d = _dotted(node)
        if not d:
            return None
        if fn is not None and isinstance(node, ast.Name):
            if node.id == fn.me:
                return cls
            args = fn.node.args
            for p in args.posonlyargs + args.args + args.kwonlyargs:
                if p.arg == node.id:
                    ann = _dotted(p.annotation) if p.annotation is not None else ""
                    sym = self.project.resolve(module, ann) if ann else None
                    return sym if sym is not None and sym.kind == "class" else None
        for scope in reversed(fns):
            if isinstance(node, ast.Name) and node.id in scope.binds:
                values = [v for v, _ in scope.binds[node.id]]
                return self._class_of(module, values[0], fns, cls, depth + 1) if len(values) == 1 \
                    and values[0] is not None else None
        sym = self.project.resolve(module, d)
        if sym is None:
            return None
        if sym.kind == "class":
            return sym
        if sym.kind == "assign":
            value = getattr(sym.node, "value", None)
            return self._class_of(sym.module, value, (), None, depth + 1) if value is not None else None
        return None

    def _matches(self, site: Site) -> tuple:
        """(registrars this call runs, True when it runs one that cannot be told apart)."""
        func = site.call.func
        leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        return self._named(site.module, func, leaf, site.fns, site.cls)

    def _named(self, module: str, func, leaf: str, fns: tuple, cls: Optional[Symbol]) -> tuple:
        if isinstance(func, ast.Name):
            around = {id(f.node) for f in fns}
            local = [r for r in self.by_name.get(leaf, ()) if r.fn.parent is not None and id(r.fn.parent) in around]
            if local:
                return local[-1:], False
        d = _dotted(func)
        sym = self.project.resolve(module, d) if d else None
        if sym is not None and sym.kind in ("function", "method"):
            reg = self.by_node.get(id(sym.node))
            return ([reg] if reg is not None else []), False
        if not isinstance(func, ast.Attribute):
            return [], False
        methods = [r for r in self.by_name.get(func.attr, ()) if r.fn.cls is not None]
        if not methods:
            return [], False
        got = self._class_of(module, func.value, fns, cls)
        if got is False:
            return [], False
        if got is not None:
            found = find_method(self.project, got, func.attr)
            if found is not None:
                reg = self.by_node.get(id(found.node))
                return ([reg] if reg is not None else []), False
            receiver = func.value
            if not (fns and isinstance(receiver, ast.Name) and receiver.id == fns[-1].me):
                return [], False  # a class without that method
        return (methods[:1], False) if len({self._shape(r) for r in methods}) == 1 else ([], True)

    def _shape(self, reg: _Registrar, depth: int = 0) -> tuple:
        a = reg.fn.node.args
        return (ast.dump(a), tuple(sorted(ast.dump(f.call) for f in reg.forwards)),
                tuple(ast.dump(s) for s in reg.fn.node.body) if depth == 0 else ())

    # -- reading every call -------------------------------------------------------------------

    def count(self, module: str, node) -> None:
        if not _is_test_module(self.project.module(module).pf.rel) and id(node) not in self.done:
            self.done.add(id(node))
            self.out.unread.append((self.project.module(module).pf.rel.replace("\\", "/"), node.lineno,
                                    node.col_offset))

    def read(self) -> Scan:
        forwarding = {id(f.call): r for r in self.by_node.values() for f in r.forwards}
        for site in self.sites:
            call = site.call
            targets, unclear = self._matches(site) if self.by_name else ([], False)
            own = forwarding.get(id(call))
            for reg in targets:
                if own is not None:
                    reg.uses.append((site, own))
                    continue
                skip = self._skips(reg.fn, call)
                bound = _bind(reg.fn, call, skip)
                if reg.fn.method and isinstance(call.func, ast.Attribute):
                    if not skip and call.args:
                        receiver = (site.module, call.args[0])
                        bound = _bind(reg.fn, ast.Call(call.func, call.args[1:], call.keywords), True)
                    else:
                        receiver = (site.module, call.func.value)
                else:
                    receiver = (site.module, None)
                got = self._expand(reg, site, bound, receiver, frozenset())
                read = [r for r in got if self._resolved(r)]
                reg.uses.append((site, bool(got) and len(read) == len(got)))
                if not got or len(read) != len(got):
                    self.count(site.module, call)
                for r in read:
                    self.out.registrations.setdefault(site.module, []).append(r)
            if unclear and own is None:
                self.count(site.module, call)
        self._references()
        self._by_getattr()
        self._followed()
        self._direct(forwarding)
        return self.out

    def _resolved(self, r: Registration) -> bool:
        view = _view_arg(r.call, r.attr)
        sym = view_target(self.project, r.module, view)[0] if view is not None else None
        return sym is not None and sym.kind in ("function", "class", "method")

    def _by_getattr(self) -> None:
        """`getattr(api, "add_org_resource")`: its calls are not seen."""
        for site in self.sites:
            args = site.call.args
            if isinstance(site.call.func, ast.Name) and site.call.func.id == "getattr" and len(args) > 1 \
                    and isinstance(args[1], ast.Constant) and isinstance(args[1].value, str):
                named = self.by_name.get(args[1].value, ())
                if named and self._class_of(site.module, args[0], site.fns, site.cls) is not False:
                    for reg in named:
                        reg.uses.append((None, False))
                    self.count(site.module, site.call)

    def _references(self) -> None:
        """A registrar handed on as a value (`add = api.add_org_resource`): its calls are not seen."""
        if not self.by_name:
            return
        for module, node, fns in self.refs:
            leaf = node.attr if isinstance(node, ast.Attribute) else node.id
            if leaf not in self.by_name:
                continue
            targets, unclear = self._named(module, node, leaf, fns, fns[-1].cls if fns else None)
            for reg in targets:
                reg.uses.append((None, False))
            if targets or unclear:
                self.count(module, node)

    def _followed(self) -> None:
        """Every use of a registrar is listed: its own forwarding calls stand for nothing more."""
        followed: set = set()
        for _ in range(_MAX_DEPTH + 1):
            for reg in self.by_node.values():
                if reg.uses and all(u in followed if isinstance(u, _Registrar) else u for _, u in reg.uses):
                    followed.add(reg)
        for reg in followed:
            self.out.forwarders.update(id(f.call) for f in reg.forwards)
            self.out.exempts.update(
                id(c) for c, _ in reg.fn.calls
                if isinstance(c.func, ast.Attribute) and c.func.attr == "exempt"
                and any(isinstance(a, ast.Name) and a.id in reg.fn.params for a in c.args))
        for reg in self.by_node.values():
            if not reg.uses:  # nothing calls it that could be read
                for f in reg.forwards:
                    self.count(reg.fn.module, f.call)

    def _direct(self, forwarding: dict) -> None:
        """Direct registrations whose view cannot be read, `.route()` used as a function, and
        FastAPI/Starlette registrations inside a wrapper or with an endpoint that cannot be read."""
        for site in self.sites:
            call = site.call
            func = call.func
            if not isinstance(func, ast.Attribute) or id(call) in forwarding:
                continue
            attr = func.attr
            if attr in DIRECT:
                view = _view_arg(call, attr)
                if view is None and not (any(isinstance(a, ast.Starred) for a in call.args)
                                         or any(k.arg is None for k in call.keywords)):
                    continue
                sym = view_target(self.project, site.module, view)[0] if view is not None else None
                if sym is None or sym.kind == "assign":
                    if self._web_object(site):
                        self.count(site.module, call)
            elif attr == "route" and not site.decorator and self._web_object(site):
                first = call.args[0] if call.args else None
                url = isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.startswith("/")
                leaf = _dotted(func.value).rpartition(".")[2].lower()
                if url or site.applied or (first is not None and leaf in _APP_WORDS):
                    self.count(site.module, call)
            elif attr in _FASTAPI:
                key = "endpoint" if "api" in attr else _FASTAPI[attr]
                view = call.args[1] if len(call.args) > 1 else next(
                    (k.value for k in call.keywords if k.arg in (key, "endpoint")), None)
                if view is None:
                    continue
                d = _dotted(view)
                sym = self.project.resolve(site.module, d) if d else None
                fn = site.fns[-1] if site.fns else None
                wrapped = fn is not None and bool(set(_names(view)) & fn.params)
                if (wrapped or sym is None or sym.kind not in ("function", "method")) and self._web_object(site):
                    self.count(site.module, call)

    def _web_object(self, site: Site) -> bool:
        """The receiver is not known to be something other than a web app object."""
        base = site.call.func.value
        d = _dotted(base)
        if not d:
            return True
        sym = self.project.resolve(site.module, d)
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if isinstance(value, ast.Call):
            q = self.project.qualify(sym.module, _dotted(value.func))
            if q.startswith(("flask", "fastapi", "starlette")):
                return True
        got = self._class_of(site.module, base, site.fns, site.cls)
        if got is False:
            return isinstance(value, ast.Call) and self.project.qualify(
                sym.module, _dotted(value.func)).rpartition(".")[2] in ("Flask", "Blueprint", "Api", "Namespace")
        return True


def scan(project: PyProject) -> Scan:
    """Every registration through a wrapper, and what could not be read (cached per project)."""
    got = project.__dict__.get("_registrar_scan")
    if got is None:
        got = project.__dict__["_registrar_scan"] = _Scanner(project).read()
    return got
