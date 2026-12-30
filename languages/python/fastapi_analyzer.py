"""Deep-dive analyzer for FastAPI targets.

Routes are discovered on the shared Python project model: decorators (`get`, `post`,
..., `api_route`, `websocket`), `add_api_route` / `add_api_websocket_route`, sub-app
`mount` prefixes, `include_router` chains and `StaticFiles` mounts.

Auth is three-state (protected / unprotected / unknown) and is read from what the route
actually runs: `Depends(...)` / `Security(...)` parameter defaults, `Annotated[...]`
metadata, decorator / router / `include_router` / app `dependencies=`, and global
middleware. A guard "protects" only when its definition visibly denies requests; a
mechanism that cannot be read is unknown (REVIEW), never protected.
"""
from __future__ import annotations

import ast
import copy
import re
from dataclasses import dataclass, field
from typing import Optional

from checks.py import auth as pyauth
from checks.py import guards as pyguards
from checks.py.callgraph import find_method
from checks.py.entry import handler_ref
from checks.py.owner import append_project_level
from checks.py.rules import framework_findings
from checks.py.rules_taint import route_findings
from checks.py.project import Symbol, get_project
from checks.py.surface import return_kind
from checks.py.parse import quiet_parse
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.paths import extract_path_param_names, join_path_segments
from core.registry import register
from languages.python._app_index import AppIndex, object_doubt
from languages.python._ast_utils import (
    dotted_name,
    literal,
    mock_import_names,
    parse_decorators,
    source_range,
)

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
_MAX_VARIANTS = 16

# Dependency callables that plausibly indicate auth enforcement when their definition is
# not in the project (library or unresolved). Project-defined dependencies are judged by
# reading their bodies instead (checks/py/auth.py).
KNOWN_AUTH_INDICATORS = {
    "get_current_user",
    "require_auth",
    "verify_token",
    "get_current_active_user",
    "get_current_active_superuser",
    "current_active_user",
    "requires",
}

# FastAPI/Starlette security schemes: with the default `auto_error=True` they answer
# 401/403 when the credential is missing.
_SCHEMES = pyguards.SCHEME_LEAVES
_DEP_LEAVES = frozenset({"Depends", "Security"})
# Library middleware that is auth-named but does not itself deny requests.
_BENIGN_MW = frozenset({
    "AuthenticationMiddleware", "CORSMiddleware", "GZipMiddleware", "TrustedHostMiddleware",
    "HTTPSRedirectMiddleware", "SessionMiddleware", "ProxyHeadersMiddleware",
})
_COND_NODES = tuple(t for t in (
    ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While, ast.FunctionDef,
    ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, getattr(ast, "Match", None),
    getattr(ast, "TryStar", None)) if t is not None)
_ROUTE_REGISTRARS = ("add_api_route", "add_api_websocket_route", "add_route", "add_websocket_route")

_Key = tuple  # (module name, dotted name)


# -- helpers ------------------------------------------------------------------

def _walk(tree: ast.AST):
    """Yield (node, conditional): conditional when the node sits inside an if/try/with/loop,
    a function, a class or a lambda -- i.e. is not an unconditional module-level statement."""
    stack = [(tree, False)]
    while stack:
        node, cond = stack.pop()
        yield node, cond
        inner = cond or isinstance(node, _COND_NODES)
        stack.extend((c, inner) for c in ast.iter_child_nodes(node))


def _kw_node(call: ast.AST, name: str) -> Optional[ast.AST]:
    if isinstance(call, ast.Call):
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
    return None


def _arg_or_kw(call: ast.Call, index: int, name: str) -> Optional[ast.AST]:
    if len(call.args) > index:
        return call.args[index]
    return _kw_node(call, name)


def _prefix_of(call: ast.Call, node: Optional[ast.AST] = None) -> Optional[str]:
    """The literal prefix ("" when absent); None when given but not a literal string."""
    if node is None:
        node = _kw_node(call, "prefix")
        if node is None:
            return ""
    v = literal(node)
    return v if isinstance(v, str) else None


def _cat(*parts: Optional[str]) -> str:
    """Join path segments; "?" (unknown) is contagious. A trailing slash on the last segment stays."""
    if any(p is None or p == "?" for p in parts):
        return "?"
    joined = join_path_segments(*parts)
    last = next((p for p in reversed(parts) if p), "")
    if last.endswith("/") and joined != "/":
        joined += "/"
    return joined


def _key(project, module: str, dotted: str) -> _Key:
    sym = project.resolve(module, dotted)
    if sym is not None and sym.kind == "assign":
        return (sym.module, sym.qualname)
    return (module, dotted)


# -- dependency extraction ----------------------------------------------------

def _dep_target(call: ast.Call) -> Optional[ast.AST]:
    if call.args:
        return call.args[0]
    return _kw_node(call, "dependency")


def _is_dep_call(node: ast.AST) -> bool:
    d = dotted_name(node.func) if isinstance(node, ast.Call) else None
    return bool(d) and d.rpartition(".")[2] in _DEP_LEAVES


def _annotation_deps(project, module: str, ann: Optional[ast.AST], depth: int = 0) -> list:
    """[(module, Depends/Security call)] carried by an annotation: `Annotated[T, Depends(x)]`,
    optionally behind Optional/Union/`|` and module-level aliases of such annotations."""
    if ann is None or depth > 4:
        return []
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            return _annotation_deps(project, module, quiet_parse(ann.value, mode="eval").body, depth + 1)
        except SyntaxError:
            return []
    if isinstance(ann, (ast.Name, ast.Attribute)):
        d = dotted_name(ann)
        sym = project.resolve(module, d) if d else None
        if sym is not None and sym.kind == "assign":
            return _annotation_deps(project, sym.module, getattr(sym.node, "value", None), depth + 1)
        return []
    if isinstance(ann, ast.BinOp):
        return _annotation_deps(project, module, ann.left, depth + 1) + _annotation_deps(
            project, module, ann.right, depth + 1)
    if isinstance(ann, ast.Subscript):
        d = dotted_name(ann.value) or ""
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        if d.rpartition(".")[2] == "Annotated":
            out = _annotation_deps(project, module, elts[0], depth + 1) if elts else []
            return out + [(module, e) for e in elts[1:] if _is_dep_call(e)]
        out = []
        for e in elts:
            out += _annotation_deps(project, module, e, depth + 1)
        return out
    return []


def _param_deps(project, module: str, func) -> list:
    """[(param name, module, Depends/Security call)] for a handler's parameters."""
    args = func.args
    out = []
    positional = args.posonlyargs + args.args
    defaults = dict(zip((a.arg for a in reversed(positional)), reversed(args.defaults)))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    for a in [*positional, *args.kwonlyargs]:
        d = defaults.get(a.arg)
        if d is not None and _is_dep_call(d):
            out.append((a.arg, module, d))
        for m, call in _annotation_deps(project, module, a.annotation):
            out.append((a.arg, m, call))
    return out


def _unread_type(project, module: str, ann: Optional[ast.AST], depth: int = 0) -> Optional[str]:
    """The name in an annotation that comes from an unparsed file: it may be an alias carrying a dependency."""
    if ann is None or depth > 4:
        return None
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            return _unread_type(project, module, quiet_parse(ann.value, mode="eval").body, depth + 1)
        except SyntaxError:
            return None
    if isinstance(ann, (ast.Name, ast.Attribute)):
        d = dotted_name(ann)
        if not d:
            return None
        if project.unparsed_origin(module, d):
            return d
        sym = project.resolve(module, d)
        if sym is not None and sym.kind == "assign":
            return _unread_type(project, sym.module, getattr(sym.node, "value", None), depth + 1)
        return None
    if isinstance(ann, ast.BinOp):
        return (_unread_type(project, module, ann.left, depth + 1)
                or _unread_type(project, module, ann.right, depth + 1))
    if isinstance(ann, ast.Subscript):
        leaf = (dotted_name(ann.value) or "").rpartition(".")[2]
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        if leaf == "Annotated":
            if not elts or any(_is_dep_call(e) and _dep_target(e) is not None for e in elts[1:]):
                return None  # the dependency is written out here
            return _unread_type(project, module, elts[0], depth + 1)
        if leaf in ("Optional", "Union"):
            return next(filter(None, (_unread_type(project, module, e, depth + 1) for e in elts)), None)
    return None


def _unread_params(project, module: str, func) -> list:
    """Unknown guards for parameters whose dependency may be written in an unparsed file."""
    args = getattr(func, "args", None)
    if args is None:
        return []
    positional = args.posonlyargs + args.args
    defaults = dict(zip((a.arg for a in reversed(positional)), reversed(args.defaults)))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    out = []
    for a in [*positional, *args.kwonlyargs]:
        default = defaults.get(a.arg)
        dep = default is not None and _is_dep_call(default)
        if dep and _dep_target(default) is not None:
            continue
        name = _unread_type(project, module, a.annotation)
        if name is None and dep and a.annotation is not None:  # `x: Checker = Depends()`
            d = dotted_name(a.annotation)
            sym = project.resolve(module, d) if d else None
            if sym is not None and sym.kind == "class" and pyauth.rests_on_unparsed(project, sym):
                name = d
        if name:
            out.append(pyauth.unread_guard(name))
    return out


def _scheme_verdict(project, module: str, call: ast.Call) -> Optional[str]:
    """Verdict for a library security-scheme instance (`HTTPBearer()`), None when not one."""
    d = dotted_name(call.func)
    if not d or project.resolve(module, d, True) is not None:
        return None
    if d.rpartition(".")[2] not in _SCHEMES:
        return None
    flag = _kw_node(call, "auto_error")
    if isinstance(flag, ast.Constant) and flag.value is False:
        return "not_guard"  # the scheme returns None instead of denying
    # A scheme only extracts a credential; it never verifies it. Protection comes from a
    # project dependency that consumes the scheme and itself denies.
    return "unknown"


def _named_guard(project, module: str, dotted: str, depth: int, seen: frozenset,
                 call: Optional[ast.Call] = None) -> pyauth.Guard:
    got = _read_named_guard(project, module, dotted, depth, seen, call)
    return pyauth.settle(project, module, dotted, got, frozenset(KNOWN_AUTH_INDICATORS))


def _alias_twice(project, module: str, func) -> dict:
    """{parameter: alias} for the annotations that name more than one thing, one of which carries a dependency."""
    args = func.args
    out: dict = {}
    for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
        for n in ast.walk(a.annotation) if a.annotation is not None else ():
            d = dotted_name(n) if isinstance(n, (ast.Name, ast.Attribute)) else None
            if not d or not project.ambiguous(module, d):
                continue
            if any(o.kind == "assign" and _annotation_deps(project, o.module, getattr(o.node, "value", None))
                   for o in project.lookup(module, d)[2] if not isinstance(o, str)):
                out[a.arg] = d
    return out


def _param_guards(project, module: str, func, depth: int = 3, seen: frozenset = frozenset()) -> list:
    """The guards a function's parameters bring."""
    twice = _alias_twice(project, module, func)
    out = []
    for name, m, call in _param_deps(project, module, func):
        g = _dep_guard(project, m, call, depth, seen)
        if g is not None:
            out += pyauth.doubted([g]) if name in twice else [g]
    named = {name for name, _m, _c in _param_deps(project, module, func)}
    out += [pyauth.Guard(alias, "unknown", twice=True) for name, alias in twice.items() if name not in named]
    return out


def _body(sym: Symbol) -> Symbol:
    """`sym` without its signature: a factory called in a parameter default does not run what it defines there."""
    node = copy.copy(sym.node)
    node.args = ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[])
    return Symbol(sym.module, sym.qualname, sym.kind, node, "body")


def _denies_as_dependency(project, factory: str, depth: int, seen: frozenset):
    """Whether a function made by `factory` runs a check when it is the dependency: what `Depends(it)` would need."""
    def denies(node: ast.AST, at: Symbol) -> bool:
        fn = at if at.node is node else Symbol(at.module, f"{at.qualname}.{getattr(node, 'name', '<lambda>')}",
                                               "function", node)
        if depth > 0 and any(s.verdict == "protects"
                             for s in _param_guards(project, fn.module, node, depth - 1, seen)):
            return True
        strength = pyauth.deny_strength(project, fn if isinstance(node, ast.Lambda) else _body(fn), sent=False)
        named = any(pyauth._is_strict_auth_name(n.rpartition(".")[2]) for n in (fn.qualname, factory))
        return (strength == "strong" or strength == "weak" and named) and pyguards.guard_sound(project, fn, _PROFILE) \
            and pyguards.sends_its_denials(project, fn, _PROFILE)

    return denies


def _read_named_guard(project, module: str, dotted: str, depth: int, seen: frozenset,
                      call: Optional[ast.Call] = None) -> pyauth.Guard:
    """The guard `dotted` names; `call`: the dependency is what this call of it hands back."""
    g = _read_definition(project, module, dotted, depth, seen, call)
    sym = project.resolve(module, dotted, True)
    if g.verdict != "protects" or sym is None or sym.kind not in ("function", "method", "class"):
        return g
    # What a dependency returns is given to the route: an error answer there stops nothing.
    if g.symbol is not None and pyauth.deny_strength(project, g.symbol) == "strong" \
            and (pyauth.deny_strength(project, g.symbol, sent=False) != "strong"
                 or not pyguards.sends_its_denials(project, g.symbol, _PROFILE)):
        return pyauth.Guard(dotted, "unknown", g.symbol, twice=g.twice, lowered=True, switched=g.switched)
    if call is not None:
        if pyguards.makes_a_check(project, _PROFILE, KNOWN_AUTH_INDICATORS,
                                  _denies_as_dependency(project, dotted, depth, seen), module, call, sym):
            return g
    else:
        # A class named as the dependency is run by its constructor, judged as a function is.
        run = find_method(project, sym, "__init__") if sym.kind == "class" else sym
        if run is None or not any(isinstance(_dep_target(c), ast.Call)
                                  for _n, _m, c in _param_deps(project, run.module, run.node)):
            return g
        strength = pyauth.deny_strength(project, _body(run))
        strict = pyauth._is_strict_auth_name(sym.qualname.rpartition(".")[2])
        if (strength == "strong" or strength == "weak" and strict) and pyguards.guard_sound(project, run, _PROFILE):
            return g
        if depth > 0 and any(s.verdict == "protects"
                             for s in _param_guards(project, run.module, run.node, depth - 1, seen | {sym})):
            return g
    return pyauth.Guard(dotted, "unknown", g.symbol, twice=g.twice, lowered=True, switched=g.switched)


def _read_definition(project, module: str, dotted: str, depth: int, seen: frozenset,
                     call: Optional[ast.Call]) -> pyauth.Guard:
    sym = project.resolve(module, dotted, True)
    if sym is not None and sym.kind == "assign" and depth > 0:
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call):
            verdict = _scheme_verdict(project, sym.module, value)
            if verdict:
                return pyauth.Guard(dotted, verdict)
            inner = dotted_name(value.func)
            if inner and sym not in seen:
                g = _named_guard(project, sym.module, inner, depth - 1, seen | {sym}, value)
                if g.verdict != "not_guard" or g.symbol is not None:
                    return pyauth.Guard(dotted, g.verdict, g.symbol, g.unread, g.twice, g.was_never, g.lowered,
                                        g.switched)
    if sym is not None and sym.kind == "class" and find_method(project, sym, "__call__") is None:
        init = find_method(project, sym, "__init__")
        if init is not None:
            strength = pyauth.deny_strength(project, init)
            strict = pyauth._is_strict_auth_name(sym.qualname.rpartition(".")[2])
            if strength == "strong" or (strength == "weak" and strict):
                return pyguards.gate(project, pyauth.Guard(dotted, "protects", sym), _PROFILE)
            if pyauth.rests_on_unparsed(project, sym):
                return pyauth.unread_guard(dotted, sym)
            return pyauth.Guard(dotted, "never" if strict else "not_guard", sym)
    g = pyguards.gate(project, pyauth.classify_guard(project, module, dotted, KNOWN_AUTH_INDICATORS, call), _PROFILE)
    if sym is not None and sym.kind in ("function", "method") and depth > 0 and g.verdict != "protects":
        # A dependency that itself depends on a protecting dependency is protected through it.
        subs = _param_guards(project, sym.module, sym.node, depth - 1, seen | {sym})
        if any(s.verdict == "protects" for s in subs):
            return pyauth.Guard(dotted, "protects", sym)
        if any(s.unread for s in subs) or _unread_params(project, sym.module, sym.node):
            return pyauth.unread_guard(dotted, sym)
        if g.verdict != "never" and any(s.verdict == "unknown" for s in subs):
            return pyauth.Guard(dotted, "unknown", sym, twice=any(s.twice for s in subs),
                                lowered=g.lowered or any(s.lowered for s in subs),
                                switched=g.switched or any(s.switched for s in subs))
    return g


def _dep_guard(project, module: str, call: ast.Call, depth: int = 3,
               seen: frozenset = frozenset()) -> Optional[pyauth.Guard]:
    """The guard a `Depends(x)` / `Security(x)` call introduces; None when it names no callable."""
    g = _read_dep_guard(project, module, call, depth, seen)
    # An override this scan cannot tie to a dependency may replace any of them.
    return pyauth.doubted([g])[0] if g is not None and project.overrides_unread else g


def _read_dep_guard(project, module: str, call: ast.Call, depth: int, seen: frozenset) -> Optional[pyauth.Guard]:
    target = _dep_target(call)
    if target is None:
        return None
    if isinstance(target, ast.IfExp):  # which one runs is not read; rules on a protected route still report
        arms = [_read_dep_guard(project, module, ast.copy_location(ast.Call(call.func, [arm], []), call), depth, seen)
                for arm in (target.body, target.orelse)]
        return pyauth.Guard("<expression>", "unknown",
                            lowered=any(a is not None and (a.verdict == "protects" or a.lowered) for a in arms))
    if isinstance(target, ast.Call):
        verdict = _scheme_verdict(project, module, target)
        d = dotted_name(target.func)
        module = project.at(module, call, d)
        if verdict and d:
            return pyauth.Guard(d, verdict)
        return _named_guard(project, module, d, depth, seen, target) if d else pyauth.Guard("<expression>", "unknown")
    d = dotted_name(target)
    module = project.at(module, call, d)
    return _named_guard(project, module, d, depth, seen) if d else pyauth.Guard("<expression>", "unknown")


def _downgrade(gs: list) -> list:
    return [pyauth.Guard(g.name, "unknown", g.symbol, twice=g.twice, lowered=g.lowered) if g.verdict == "protects" else g
            for g in gs]


def _deps_expr_guards(project, module: str, expr: Optional[ast.AST], certain: bool = True) -> list:
    """Guards from a `dependencies=` expression; not-certain registrations never protect."""
    if expr is None or (isinstance(expr, ast.Constant) and expr.value is None):
        return []
    elts = None
    listed_twice = None  # the list's name, when it stands for more than one list
    if isinstance(expr, (ast.List, ast.Tuple)):
        elts = expr.elts
    elif isinstance(expr, (ast.Name, ast.Attribute)):
        d = dotted_name(expr)
        module = project.at(module, expr, d)
        sym = project.resolve(module, d) if d else None
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if d and project.ambiguous(module, d) and any(
                not isinstance(o, str) and getattr(getattr(o.node, "value", None), "elts", None)
                for o in project.lookup(module, d)[2]):
            listed_twice = d
        if isinstance(value, (ast.List, ast.Tuple)):
            module, elts = sym.module, value.elts
    if elts is None:
        return [pyauth.Guard("dependencies=<non-literal>", "unknown")]
    out = []
    for e in elts:
        if _is_dep_call(e):
            g = _dep_guard(project, module, e)
            if g is not None:
                out.append(g)
        else:
            out.append(pyauth.Guard("<expression>", "unknown"))
    if listed_twice:
        out = pyauth.doubted(out) + [pyauth.Guard(listed_twice, "unknown", twice=True)]
    return out if certain else _downgrade(out)


def _extra_param_names(func, path: str, project=None, module: str = "") -> list[str]:
    """Handler parameters that are neither path params nor dependency injections --
    FastAPI binds these from the query string (simple types) or the JSON body (Pydantic
    model params), so an id-like one here is just as much an IDOR candidate as one in
    the URL path.
    """
    path_names = set(extract_path_param_names(path))
    dep_names: set[str] = set()
    if project is not None:
        dep_names = {n for n, _m, _c in _param_deps(project, module, func)}
    else:
        dep_names = {n for n, _m, _c in _param_deps(_NoProject(), module, func)}
    all_names = [a.arg for a in (func.args.posonlyargs + func.args.args + func.args.kwonlyargs)]
    return [n for n in all_names if n not in path_names and n not in dep_names and n not in ("self", "cls")]


class _NoProject:
    """Stand-in so annotation scanning works without alias resolution."""

    def resolve(self, module, dotted):
        return None


# -- router / app graph -------------------------------------------------------

@dataclass
class _Obj:
    kind: str  # "app" | "router"
    own: Optional[str] = ""  # APIRouter(prefix=); None = non-literal
    deps: Optional[ast.AST] = None  # constructor `dependencies=`
    module: str = ""
    line: int = 0
    response_class: Optional[ast.AST] = None  # default_response_class=


@dataclass
class _Edge:
    parent: _Key
    prefix: Optional[str]
    deps: Optional[ast.AST]
    module: str
    top: bool  # registered unconditionally at module level
    kind: str  # "include" | "mount"
    sound: bool = True
    doubt: Optional[tuple] = None  # the parent's name stands for more than one object (`object_doubt`)


@dataclass
class _MwReg:
    owner: _Key
    module: str
    line: int
    top: bool
    cls: Optional[str] = None  # dotted middleware class
    fn: Optional[ast.AST] = None  # `@app.middleware("http")` function
    unknown: str = ""  # reason when the registration cannot be read


@dataclass
class _Registry:
    objs: dict = field(default_factory=dict)
    edges: dict = field(default_factory=dict)  # child key -> [_Edge]
    statics: list = field(default_factory=list)  # (parent key, prefix, module, line)
    mws: list = field(default_factory=list)
    route_mods: dict = field(default_factory=dict)  # owner key -> modules registering routes on it


def _make_obj(project, module: str, node: ast.Call) -> Optional[_Obj]:
    d = dotted_name(node.func)
    if not d:
        return None
    leaf = d.rpartition(".")[2]
    if leaf == "FastAPI":
        return _Obj("app", "", _kw_node(node, "dependencies"), module, node.lineno,
                    _kw_node(node, "default_response_class"))
    if leaf == "APIRouter":
        return _Obj("router", _prefix_of(node), _kw_node(node, "dependencies"), module, node.lineno,
                    _kw_node(node, "default_response_class"))
    return None


def _collect(project) -> _Registry:
    reg = _Registry()
    for mod in project.iter_modules(include_tests=True):
        for node, cond in _walk(mod.pf.tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                obj = _make_obj(project, mod.name, node.value)
                if names and obj is not None:
                    key = None
                    for n in names:
                        key = _key(project, mod.name, n)
                        reg.objs[key] = obj
                    mw = _kw_node(node.value, "middleware")
                    if mw is not None:
                        _ctor_middleware(reg, key, mod.name, node.value, mw, not cond)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for deco in parse_decorators(node):
                    owner, _, attr = deco.dotted.rpartition(".")
                    if owner and attr == "middleware":
                        sure = not cond and object_doubt(project, mod.name, deco.node, owner) is None
                        reg.mws.append(_MwReg(_key(project, mod.name, owner), mod.name, node.lineno, sure, fn=node))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                _collect_call(project, reg, mod, node, not cond)
    return reg


def _ctor_middleware(reg: _Registry, key: _Key, module: str, call: ast.Call, expr: ast.AST, top: bool) -> None:
    if not isinstance(expr, (ast.List, ast.Tuple)):
        reg.mws.append(_MwReg(key, module, call.lineno, top, unknown="FastAPI(middleware=<non-literal>)"))
        return
    for e in expr.elts:
        d = dotted_name(e.func) if isinstance(e, ast.Call) else None
        cls = dotted_name(e.args[0]) if d and d.rpartition(".")[2] == "Middleware" and e.args else None
        if cls:
            reg.mws.append(_MwReg(key, module, call.lineno, top, cls=cls))
        else:
            reg.mws.append(_MwReg(key, module, call.lineno, top, unknown="Middleware(<unresolved>)"))


def _collect_call(project, reg: _Registry, mod, node: ast.Call, top: bool) -> None:
    attr = node.func.attr
    parent = dotted_name(node.func.value)
    if not parent:
        return
    if attr == "include_router":
        child = _arg_or_kw(node, 0, "router")
        child_d = dotted_name(child) if child is not None else None
        if not child_d:
            return
        edge = _Edge(_key(project, mod.name, parent), _prefix_of(node), _kw_node(node, "dependencies"),
                     mod.name, top, "include", doubt=object_doubt(project, mod.name, node, parent))
        children = object_doubt(project, mod.name, node, child_d)
        for key in {_key(project, mod.name, child_d), *(children[0] if children else ())}:
            reg.edges.setdefault(key, []).append(edge)
    elif attr == "mount":
        path = _arg_or_kw(node, 0, "path")
        target = _arg_or_kw(node, 1, "app")
        if path is None or target is None:
            return
        prefix = _prefix_of(node, path)
        if isinstance(target, ast.Call):
            callee = dotted_name(target.func) or ""
            if callee.rpartition(".")[2] == "StaticFiles":
                reg.statics.append((_key(project, mod.name, parent), prefix, mod.name, node.lineno))
            return
        child_d = dotted_name(target)
        if child_d:
            edge = _Edge(_key(project, mod.name, parent), prefix, None, mod.name, top, "mount")
            reg.edges.setdefault(_key(project, mod.name, child_d), []).append(edge)
    elif attr == "add_middleware":
        top = top and object_doubt(project, mod.name, node, parent) is None
        cls = _arg_or_kw(node, 0, "middleware_class")
        cls_d = dotted_name(cls) if cls is not None else None
        owner = _key(project, mod.name, parent)
        if cls_d:
            reg.mws.append(_MwReg(owner, mod.name, node.lineno, top, cls=cls_d))
        else:
            reg.mws.append(_MwReg(owner, mod.name, node.lineno, top, unknown="add_middleware(<unresolved>)"))


@dataclass
class _Var:
    prefix: Optional[str]
    deps: list  # [(module, dependencies expr, certain)]
    apps: list  # app keys whose middleware wraps the route
    mounted: bool = False
    rooted: bool = False  # the chain reaches an app
    adds: bool = False  # an object on the way may be another one, which may bring a check


def _variants(reg: _Registry, key: _Key, seen: tuple = ()) -> list:
    """Every way `key` is reachable: path prefix, accumulated dependencies, wrapping apps."""
    obj = reg.objs.get(key)
    if obj is None:
        return [_Var("", [], [])]
    own_deps = [(obj.module, obj.deps, True)] if obj.deps is not None else []
    if key in seen:
        return [_Var(obj.own, own_deps, [])]
    seen = seen + (key,)
    edges = reg.edges.get(key, [])
    out: list = []
    if obj.kind == "app":
        mounts = [e for e in edges if e.kind == "mount"]
        if not mounts:
            return [_Var("", own_deps, [key], False, True)]
        for e in mounts:
            for pv in _variants(reg, e.parent, seen):
                out.append(_Var(_cat(pv.prefix, e.prefix), own_deps, pv.apps + [key], True, pv.rooted))
    else:
        if not edges:
            return [_Var(obj.own, own_deps, [])]
        for e in edges:
            for pv in _variants(reg, e.parent, seen):
                if e.kind == "include":
                    above = pv.deps if e.doubt is None else [(m, x, False) for m, x, _ in pv.deps]
                    deps = above + ([(e.module, e.deps, e.sound)] if e.deps is not None else []) + own_deps
                else:
                    deps = own_deps
                out.append(_Var(_cat(pv.prefix, e.prefix, obj.own), deps, pv.apps,
                                pv.mounted or e.kind == "mount", pv.rooted,
                                pv.adds or e.doubt is not None and e.doubt[1]))
    return out[:_MAX_VARIANTS] or [_Var(obj.own, own_deps, [])]


# -- middleware as global guards ----------------------------------------------

def _is_request(node: ast.AST) -> bool:
    d = dotted_name(node)
    return bool(d) and d.rpartition(".")[2] == "request"


_REQ_SCOPE = frozenset({"url", "base_url", "scope", "path_params", "app", "router"})
_AUTH_ROOTS = frozenset({"user", "auth", "state", "session"})
_STATE_ATTRS = frozenset({"user", "current_user", "identity", "principal", "account"})
_USER_POSITIVE = frozenset({"is_authenticated", "is_active", "id", "is_admin", "is_staff", "is_superuser"})
_SESSION_KEY = re.compile(r"(?i)user|uid|auth|login|token|identity|account")


def _scope_attr(node: ast.AST) -> Optional[str]:
    if (isinstance(node, ast.Attribute) and node.attr == "path" and isinstance(node.value, ast.Attribute)
            and node.value.attr == "url" and _is_request(node.value.value)):
        return "path"
    return None


def _scope_nodes(root: ast.AST):
    nodes = list(ast.walk(root))
    inner = {id(n.value) for n in nodes if _scope_attr(n)}
    for n in nodes:
        if _scope_attr(n):
            yield n
        elif isinstance(n, ast.Attribute) and n.attr in _REQ_SCOPE and _is_request(n.value) and id(n) not in inner:
            yield n
        elif isinstance(n, ast.Name) and n.id == "scope" and isinstance(n.ctx, ast.Load):
            yield n  # raw ASGI scope: route-dependent, not readable here


def _auth_leaf(project, module: str, n: ast.AST) -> bool:
    if isinstance(n, (ast.Name, ast.Attribute)):
        d = dotted_name(n)
        parts = d.split(".") if d else []
        if len(parts) > 1 and parts[0] == "request" and parts[1] in _AUTH_ROOTS:
            return True
    if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn)):
        left, right = n.left, n.comparators[0]
        if (isinstance(left, ast.Constant) and isinstance(left.value, str)
                and pyguards.AUTH_KEY.search(left.value)
                and isinstance(right, ast.Attribute) and right.attr in ("headers", "cookies")
                and _is_request(right.value)):
            return True
    return pyguards.credential_read(n, _is_request)


def _server_leaf(project, module: str, n: ast.AST, svars: set) -> bool:
    """Server-side auth state only: never a client-supplied header/cookie, never a negative flag."""
    if pyguards.negative_attr(n):
        return False
    if isinstance(n, ast.Name):
        return n.id in svars
    if isinstance(n, ast.Call):
        f = n.func
        if (isinstance(f, ast.Name) and f.id in ("hasattr", "getattr") and len(n.args) >= 2
                and dotted_name(n.args[0]) == "request.state" and isinstance(n.args[1], ast.Constant)
                and isinstance(n.args[1].value, str)):
            a = n.args[1].value
            return a in _STATE_ATTRS or "auth" in a.lower() or "login" in a.lower()
        if (isinstance(f, ast.Attribute) and f.attr == "get" and dotted_name(f.value) == "request.session"
                and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)):
            return bool(_SESSION_KEY.search(n.args[0].value))
        return pyguards.verifier_call(project, module, n, _PROFILE)
    if isinstance(n, ast.Subscript):
        key = n.slice
        return (dotted_name(n.value) == "request.session" and isinstance(key, ast.Constant)
                and isinstance(key.value, str) and bool(_SESSION_KEY.search(key.value)))
    if isinstance(n, ast.Attribute):
        d = dotted_name(n)
        parts = d.split(".") if d else []
        if len(parts) >= 3 and parts[0] == "request" and parts[1] == "state":
            return parts[2] in _STATE_ATTRS or "auth" in parts[2].lower() or "login" in parts[2].lower()
        if len(parts) >= 3 and parts[0] == "request" and parts[1] == "user":
            return parts[2] in _USER_POSITIVE
    return False


def _proceed(s: ast.AST) -> bool:
    """A `return` that lets the request continue: bare, or `return [await] call_next(...)`."""
    if not isinstance(s, ast.Return):
        return False
    v = s.value
    if v is None or (isinstance(v, ast.Constant) and v.value is None):
        return False  # a middleware must hand back a response
    if isinstance(v, ast.Await):
        v = v.value
    return isinstance(v, ast.Call) and (dotted_name(v.func) or "").rpartition(".")[2] == "call_next"


_PROFILE = pyguards.Profile(
    scope_attr=_scope_attr,
    scope_nodes=_scope_nodes,
    auth_leaf=_auth_leaf,
    server_leaf=_server_leaf,
    proceed=_proceed,
    verifier_prefixes=("fastapi_jwt_auth.", "fastapi_users.", "fastapi_login."),
    plain_params=True,
)


@dataclass
class _Mw:
    name: str
    file: str
    line: int
    owner: _Key
    style: str  # "http" (dispatch / @app.middleware) | "asgi" (__call__)
    exempt: pyguards.Exempt
    confident: bool
    unknown: bool = False
    lowered: bool = False  # see `guards.reading`
    switched: bool = False  # whether it denies depends on a setting that was not read

    @property
    def source(self) -> str:
        twice = pyauth.TWICE_SOURCE if self.exempt.twice else ""
        twice += pyauth.SWITCH_SOURCE if self.switched else ""
        return f"middleware '{self.name}' in {self.file}:{self.line}{twice}"


def _build_mws(project, reg: _Registry) -> list:
    out: list = []
    for r in reg.mws:
        mod = project.module(r.module)
        if mod is None or mod.is_test:
            continue  # middleware in test modules never counts
        obj = reg.objs.get(r.owner)
        confident = r.top and obj is not None
        if obj is not None:
            roots = {obj.module} | reg.route_mods.get(r.owner, set())
            confident = confident and r.module in pyguards.reachable(project, roots)
        file = mod.pf.rel.replace("\\", "/")
        if r.unknown:
            out.append(_Mw(r.unknown, file, r.line, r.owner, "http", pyguards.Exempt(), False, True))
            continue
        if r.fn is not None:
            sym = Symbol(mod.name, f"{r.fn.name}@{r.fn.lineno}", "function", r.fn)
            sure, loose, lowered, switched = pyguards.reading(project, sym, _PROFILE)
            if sure:
                out.append(_Mw(r.fn.name, file, r.line, r.owner, "http",
                               pyguards.scan_exempt(project, mod.name, sym, _PROFILE), confident, lowered=lowered))
            elif loose or lowered:
                out.append(_Mw(r.fn.name, file, r.line, r.owner, "http", pyguards.Exempt(), False, True,
                               lowered, switched))
            elif pyauth.rests_on_unparsed(project, sym):
                out.append(_Mw(r.fn.name, file, r.line, r.owner, "http", pyguards.Exempt(), False, True))
            elif pyauth.may_deny(project, sym):
                out.append(_Mw(r.fn.name, file, r.line, r.owner, "http",
                               pyguards.Exempt(unresolved=True, twice=True), False, True))
            continue
        leaf = r.cls.rpartition(".")[2]
        cls = project.resolve(r.module, r.cls)
        twice = project.ambiguous(r.module, r.cls)
        denies = lowered = False
        if cls is not None and cls.kind == "class":
            denies, loose, lowered, switched = pyguards.reading(project, cls, _PROFILE)
            if not denies and (loose or lowered):
                out.append(_Mw(leaf, file, r.line, r.owner, "http", pyguards.Exempt(), False, True,
                               lowered, switched))
                continue
        if not denies and (twice and pyauth.any_denies(project, r.module, r.cls)
                           or cls is not None and cls.kind == "class" and pyauth.may_deny(project, cls)):
            out.append(_Mw(leaf, file, r.line, r.owner, "http",
                           pyguards.Exempt(unresolved=True, twice=True), False, True))
            continue
        if (cls is None and project.unparsed_origin(r.module, r.cls)) or (
                cls is not None and cls.kind == "class" and not denies
                and pyauth.rests_on_unparsed(project, cls)):
            out.append(_Mw(leaf, file, r.line, r.owner, "http", pyguards.Exempt(), False, True))
            continue
        if cls is None or cls.kind != "class":
            if leaf not in _BENIGN_MW and pyauth.is_auth_named(leaf) and cls is None:
                out.append(_Mw(leaf, file, r.line, r.owner, "http", pyguards.Exempt(), False, True))
            continue
        style, entry = "http", find_method(project, cls, "dispatch")
        if entry is None:
            style, entry = "asgi", find_method(project, cls, "__call__")
        if entry is None or not denies:
            continue
        emod = project.module(entry.module) or mod
        exempt = pyguards.scan_exempt(project, emod.name, entry, _PROFILE)
        if twice or pyauth.leans(project, cls):
            exempt.unresolved = exempt.twice = True
        out.append(_Mw(cls.qualname, file, r.line, r.owner, style, exempt, confident, lowered=lowered))
    return out


def _mw_effect(reg: _Registry, mw: _Mw, route: Route, info: "_Info") -> str:
    """"yes": the middleware certainly guards this route; "no": certainly not; "maybe"."""
    if info.ws and mw.style == "http":
        return "no"  # BaseHTTPMiddleware / @app.middleware("http") never see websockets
    if mw.owner == info.owner or mw.owner in info.apps:
        scope = "maybe" if info.ws else "yes"
    elif info.rooted and mw.owner in reg.objs:
        return "no"
    else:
        scope = "maybe"
    if mw.unknown:
        return "maybe"
    ex = mw.exempt
    results = [pyguards.path_match(route.path, p) for p in ex.paths]
    results += [pyguards.prefix_match(route.path, p) for p in ex.path_prefixes]
    if "yes" in results:
        return "no"
    mounted = any(e.kind == "mount" for e in reg.edges.get(mw.owner, []))
    if ex.unresolved or "maybe" in results or scope == "maybe" or not mw.confident:
        return "maybe"
    if mounted and (ex.paths or ex.path_prefixes):
        return "maybe"  # the path a mounted app sees depends on the Starlette version
    return "yes"


# -- routes -------------------------------------------------------------------

@dataclass
class _Info:
    guards: list
    public: bool
    owner: _Key
    apps: list
    rooted: bool
    ws: bool
    doubt: frozenset = frozenset()  # the objects the route's owner may be, when that is not one


@dataclass
class _Pending:
    mod: object
    sub: Optional[str]
    owner: _Key
    methods: list
    ws: bool
    name: str
    line: int
    snippet: str
    sym: Optional[Symbol]
    guards: list
    public: bool
    response_class: Optional[ast.AST]
    extra: list
    doubt: Optional[tuple] = None  # the owner's name stands for more than one object (`object_doubt`)


def _is_html_class(project, module: str, node: Optional[ast.AST]) -> bool:
    d = dotted_name(node) if node is not None else None
    return bool(d) and d.rpartition(".")[2] == "HTMLResponse"


def _stacked_guards(project, module: str, decorators: list, skip_ids: set) -> tuple:
    guards: list = []
    public = False
    for d in decorators:
        if id(d.node) in skip_ids:
            continue
        if d.name in pyauth.PUBLIC_MARKERS:
            public = True
            continue
        here = project.at(module, d.node, d.dotted)
        call = d.node if isinstance(d.node, ast.Call) else None
        guards.append(pyguards.gate(
            project, pyauth.classify_guard(project, here, d.dotted, KNOWN_AUTH_INDICATORS, call), _PROFILE,
            KNOWN_AUTH_INDICATORS, call is None))
    return guards, public


_UNREAD_WIRING = re.compile(r"\bdependencies\s*=|\badd_middleware\b|\.middleware\(")


def _unread_globals(project, route: Route) -> list:
    """An unparsed file that wires dependencies or middleware, linked by imports to this route's modules."""
    mods = [project.module_for_rel(f) for f in (route.file, route.source_file) if f]
    return [("unknown", source) for source in pyguards.unread_sources(
        project, {m.name for m in mods if m is not None}, _UNREAD_WIRING)]


_ROUTE_NAMES = _HTTP_METHODS | {"api_route", "websocket"}


def _route_deco(project, module: str, d) -> Optional[tuple]:
    """(owner dotted, route kind, module the owner name lives in) for a route decorator.
    A bare name counts when it is bound at module level to `<obj>.<http-method>`
    (`get = app.get`)."""
    if not (d.args or "path" in d.kwargs):
        return None
    if "." in d.dotted:
        if d.name in _ROUTE_NAMES:
            return d.dotted.rpartition(".")[0], d.name, module
        return None
    sym = project.resolve(module, d.dotted)
    if sym is None or sym.kind != "assign" or "." in sym.qualname:
        return None
    value = getattr(sym.node, "value", None)
    owner = dotted_name(value.value) if isinstance(value, ast.Attribute) else None
    if owner and value.attr in _ROUTE_NAMES:
        return owner, value.attr, sym.module
    return None


def _find_routes(target_path, infos: dict, ctx: dict) -> list[Route]:
    project = get_project(target_path)
    reg = _collect(project)
    ctx.update(project=project, reg=reg)
    app_index = AppIndex(project)
    pending: list[_Pending] = []

    for mod in project.iter_modules(include_tests=True):
        tree = mod.pf.tree
        mock_names = mock_import_names(tree)

        def skip(owner_dotted: str, module: str = mod.name) -> bool:
            # `@patch(...)` parses like a route decorator; and an object proven to be a
            # Flask app is not ours. An unresolved object stays claimed.
            base = owner_dotted.split(".", 1)[0]
            return base in mock_names or app_index.foreign(module, owner_dotted, "fastapi")

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decorators = parse_decorators(node)
                route_decos = [(d, info) for d in decorators
                               for info in [_route_deco(project, mod.name, d)] if info is not None]
                skip_ids = {id(d.node) for d, _ in route_decos}
                for deco, (owner_dotted, kind, owner_mod) in route_decos:
                    if skip(owner_dotted, owner_mod):
                        continue
                    owner = _key(project, owner_mod, owner_dotted)
                    pos = next(j for j, d in enumerate(decorators) if d is deco)
                    ws = kind == "websocket"
                    if ws:
                        methods = ["WS"]
                    elif kind == "api_route":
                        given = deco.kwargs.get("methods")
                        listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                        methods = listed or ["GET"]
                    else:
                        methods = [kind.upper()]
                    sub = deco.args[0] if deco.args else deco.kwargs.get("path")
                    sub = sub if isinstance(sub, str) else None
                    guards = _param_guards(project, mod.name, node)
                    guards += _unread_params(project, mod.name, node)
                    if project.unparsed_origin(owner_mod, owner_dotted):
                        guards.append(pyauth.unread_guard(owner_dotted))
                    guards += _deps_expr_guards(project, mod.name, _kw_node(deco.node, "dependencies"))
                    stacked, public = _stacked_guards(
                        project, mod.name, [d for j, d in enumerate(decorators) if j > pos], skip_ids)
                    reg.route_mods.setdefault(owner, set()).add(mod.name)
                    pending.append(_Pending(
                        mod, sub, owner, methods, ws, node.name, deco.node.lineno,
                        f"@{deco.dotted}(...) def {node.name}(...)",
                        Symbol(mod.name, node.name, "function", node), guards + stacked, public,
                        _kw_node(deco.node, "response_class"), [],
                        object_doubt(project, owner_mod, deco.node, owner_dotted)))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner_dotted = dotted_name(node.func.value)
                if attr not in _ROUTE_REGISTRARS or not owner_dotted or skip(owner_dotted):
                    continue
                owner = _key(project, mod.name, owner_dotted)
                path = _arg_or_kw(node, 0, "path")
                sub = literal(path) if path is not None else None
                sub = sub if isinstance(sub, str) else None
                endpoint = _arg_or_kw(node, 1, "endpoint")
                ename = dotted_name(endpoint) if endpoint is not None else None
                sym = project.resolve(mod.name, ename) if ename else None
                if sym is not None and sym.kind not in ("function", "method"):
                    sym = None
                name = ename.rpartition(".")[2] if ename else ("<lambda>" if isinstance(endpoint, ast.Lambda) else "?")
                ws = "websocket" in attr
                if ws:
                    methods = ["WS"]
                else:
                    given = literal(_kw_node(node, "methods")) if _kw_node(node, "methods") is not None else None
                    listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                    methods = listed or ["GET"]
                guards: list = []
                public = False
                api = attr.startswith("add_api")
                if sym is not None:
                    if api:
                        guards = _param_guards(project, sym.module, sym.node)
                        guards += _unread_params(project, sym.module, sym.node)
                    if hasattr(sym.node, "decorator_list"):
                        stacked, public = _stacked_guards(
                            project, sym.module, parse_decorators(sym.node),
                            {id(d.node) for d in parse_decorators(sym.node)
                             if _route_deco(project, sym.module, d) is not None})
                        guards += stacked
                if ename and project.ambiguous(project.at(mod.name, endpoint, ename), ename):
                    guards = pyauth.doubted(guards)
                for unread in (ename, owner_dotted):
                    if unread and project.unparsed_origin(mod.name, unread):
                        guards.append(pyauth.unread_guard(unread))
                if api:
                    guards += _deps_expr_guards(project, mod.name, _kw_node(node, "dependencies"))
                reg.route_mods.setdefault(owner, set()).add(mod.name)
                pending.append(_Pending(
                    mod, sub, owner, methods, ws, name, node.lineno,
                    f"{owner_dotted}.{attr}({sub!r}, {name})", sym, guards, public,
                    _kw_node(node, "response_class"), [], object_doubt(project, mod.name, node, owner_dotted)))

    # An include/mount is only trusted when it is unconditional and its module is reachable.
    for children in reg.edges.values():
        for e in children:
            parent = reg.objs.get(e.parent)
            roots = set() if parent is None else {parent.module} | reg.route_mods.get(e.parent, set())
            e.sound = e.top and parent is not None and e.module in pyguards.reachable(project, roots)

    found: dict = {}
    for p in pending:
        obj = reg.objs.get(p.owner)
        for var in _variants(reg, p.owner):
            path = _cat(var.prefix, p.sub) if p.sub is not None else "?"
            guards = list(p.guards)
            for module, expr, certain in var.deps:
                certain = certain and not (p.doubt and obj is not None and expr is obj.deps)
                guards += _deps_expr_guards(project, module, expr, certain)
            if var.adds or p.doubt and p.doubt[1]:
                guards.append(pyauth.Guard(p.name, "unknown", twice=True))
            meta: dict = {"kind": "ws" if p.ws else "http"}
            rc = p.response_class if p.response_class is not None else (obj.response_class if obj else None)
            if p.ws:
                meta["api_surface"] = True
            elif _is_html_class(project, p.mod.name, rc):
                meta["api_surface"] = False
            else:
                meta["api_surface"] = not (p.sym is not None and return_kind(project, p.sym) == "html")
            route = Route(path=path, methods=list(p.methods), handler_name=p.name, file=p.mod.pf.rel,
                          line=p.line, raw_snippet=p.snippet, meta=meta)
            if p.public:
                route.explicit_access = "PermitAll"
            if p.sym is not None:
                ref = handler_ref(project, p.sym)
                if ref is not None:
                    meta["handler"] = ref
                hmod = project.module(p.sym.module) or p.mod
                route.source_start_line, route.source_end_line = source_range(p.sym.node)
                if hmod is not p.mod:
                    route.source_file = hmod.pf.rel
                if isinstance(p.sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    route.extra_param_names = _extra_param_names(p.sym.node, path, project, p.sym.module)
            infos[id(route)] = _Info(guards, p.public, p.owner, var.apps, var.rooted, p.ws,
                                     p.doubt[0] if p.doubt else frozenset())
            found.setdefault(p.mod.name, []).append((p.line, len(found.get(p.mod.name, [])), route))

    routes: list[Route] = []
    for mod in project.iter_modules(include_tests=True):
        routes.extend(r for _, _, r in sorted(found.get(mod.name, []), key=lambda t: (t[0], t[1])))
        for parent, prefix, smodule, line in reg.statics:
            if smodule != mod.name:
                continue
            for var in _variants(reg, parent):
                route = Route(path=_cat(var.prefix, prefix), methods=["GET"], handler_name="StaticFiles",
                              file=mod.pf.rel, line=line, raw_snippet="mount(..., StaticFiles(...))",
                              meta={"kind": "static", "api_surface": False})
                route.explicit_access = "PermitAll"
                route.meta["auth_state"] = pyauth.UNPROTECTED
                routes.append(route)
    return routes


@register("python", "fastapi")
class FastAPIAnalyzer(BaseFrameworkAnalyzer):
    def __init__(self, target_path):
        super().__init__(target_path)
        self._infos: dict = {}
        self._ctx: dict = {}
        self._mws: list = []
        self._guards: list = []

    def find_routes(self) -> list[Route]:
        self._infos, self._ctx = {}, {}
        routes = _find_routes(self.target_path, self._infos, self._ctx)
        self._mws = _build_mws(self._ctx["project"], self._ctx["reg"])
        self._guards = self._resolve_auth(routes)
        return routes

    def _resolve_auth(self, routes: list[Route]) -> list:
        """Decide and record the three-state auth result of every route; return all guards seen."""
        reg = self._ctx["reg"]
        guards: list = []
        for route in routes:
            info = self._infos.get(id(route))
            if info is None:  # static mounts are public by design
                continue
            globals_: list = []
            lowered = False
            for mw in self._mws:
                effect = _mw_effect(reg, mw, route, info)
                if effect != "no" and mw.owner in info.doubt:
                    effect, lowered = "maybe", True
                lowered = lowered or effect != "no" and mw.lowered
                if effect == "yes":
                    globals_.append(("protects", mw.source))
                elif effect == "maybe":
                    globals_.append(("unknown", f"{mw.source}; scope or exemptions not statically resolvable"))
            globals_ += _unread_globals(self._ctx["project"], route)
            result = pyauth.decide(info.guards, globals_, lowered)
            pyauth.apply(route, result)
            guards += result.guards
        return guards

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        findings: list[Finding] = []
        findings += pyauth.missing_auth_findings(routes)
        project = self._ctx.get("project") or get_project(self.target_path)
        findings += pyauth.never_denies_findings(self._guards, project)
        findings += route_findings(project, routes, self.framework)
        findings += framework_findings(project, routes, self.framework)
        # TODO: FastAPI-specific checks -- e.g. Pydantic models that accept
        # extra/unvalidated fields, response_model leaking sensitive fields.
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        for mw in self._mws:
            if not mw.unknown and mw.style == "http" and mw.confident:
                result.global_auth_source = (
                    mw.file, mw.line, f"middleware '{mw.name}', which denies unauthenticated requests")
                break
        append_project_level(self, result)
        return result
