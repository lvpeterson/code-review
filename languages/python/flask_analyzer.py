"""Deep-dive analyzer for Flask targets.

Uses Python's stdlib `ast` module to parse real decorator/call nodes instead
of regex line-windows -- handles multi-line decorators, arbitrary decorator
order, and Flask 2.x shortcut decorators (@app.get/@app.post/...) for free.
"""
from __future__ import annotations

import ast
import re
from types import SimpleNamespace
from dataclasses import dataclass, field
from typing import Optional

from checks import config as config_checks
from checks import idor as idor_checks
from core.base import BaseFrameworkAnalyzer
from core.bodyscan import extract_request_field_names
from core.fsutil import iter_files, read_text_safe
from core.models import Finding, Route, ScanResult
from core.paths import join_path_segments
from checks.py import auth as pyauth
from checks.py.callgraph import callees, class_bases, find_method, resolve_call
from checks.py.owner import append_project_level
from checks.py.project import Symbol, get_project
from checks.py.surface import HTTP_METHODS, return_kind
from core.registry import register
from languages.python._app_index import build_app_object_index
from languages.python._ast_utils import (
    dotted_name,
    literal,
    mock_import_names,
    parse_decorators,
    parse_source,
    source_range,
)

# For `@app.route(...)`, methods come from the `methods=` kwarg (default
# GET). The shortcut decorators fix the method outright.
_ROUTE_DECORATOR_METHODS = {
    "route": None,
    "get": ["GET"],
    "post": ["POST"],
    "put": ["PUT"],
    "patch": ["PATCH"],
    "delete": ["DELETE"],
}

# Decorator names trusted as auth enforcement when their definition is not in
# the project (library decorators). Project-defined decorators are judged by
# reading their bodies instead (checks/py/auth.py).
KNOWN_AUTH_INDICATORS = {
    "login_required",
    "jwt_required",
    "auth_required",
    "permission_required",
    "roles_required",
    "fresh_login_required",
    "roles_accepted",
    "auth_token_required",
    "http_auth_required",
    "verify_jwt_in_request",
}


# -- route discovery on the shared project model ---------------------------

_RESTFUL_PKGS = ("flask_restful", "flask_restx", "flask_restplus", "flask_smorest")
_MAX_PREFIXES = 16
_Key = tuple  # (module name, dotted name)


@dataclass
class _Obj:
    kind: str  # "app" | "blueprint" | "api" | "namespace"
    own: str = ""  # url_prefix / Api prefix / Namespace path
    api: bool = False  # routes registered here are an API surface
    parent: Optional[_Key] = None  # Api(app_or_blueprint)
    name: Optional[str] = None  # Blueprint name (literal) -- the endpoint prefix
    decorators: Optional[ast.AST] = None  # Api/Namespace `decorators=` expression
    module: str = ""  # module the object was created in


@dataclass
class _Registry:
    objs: dict = field(default_factory=dict)
    # child key -> [(parent key, prefix override or None)]
    mounts: dict = field(default_factory=dict)


def _key(project, module: str, dotted: str) -> _Key:
    sym = project.resolve(module, dotted)
    if sym is not None and sym.kind == "assign":
        return (sym.module, sym.qualname)
    return (module, dotted)


def _str_kw(call: ast.Call, name: str) -> Optional[str]:
    for kw in call.keywords:
        if kw.arg == name:
            v = literal(kw.value)
            return v if isinstance(v, str) and v else None
    return None


def _arg_or_kw(call: ast.Call, index: int, name: str) -> Optional[ast.AST]:
    if len(call.args) > index:
        return call.args[index]
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _kw_node(call: ast.Call, name: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _literal_of(node: Optional[ast.AST]):
    return literal(node) if node is not None else None


def _join(prefix: str, sub: str) -> str:
    joined = join_path_segments(prefix, sub)
    if sub.endswith("/") and joined != "/":
        joined += "/"
    return joined


def _collect(project) -> _Registry:
    reg = _Registry()
    for mod in project.iter_modules(include_tests=True):
        for node in ast.walk(mod.pf.tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                dotted = dotted_name(node.value.func)
                if names and dotted:
                    obj = _make_obj(project, mod.name, dotted, node.value)
                    if obj is not None:
                        for n in names:
                            reg.objs[_key(project, mod.name, n)] = obj
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
                attr = node.func.attr
                if attr not in ("register_blueprint", "add_namespace"):
                    continue
                parent = dotted_name(node.func.value)
                child = dotted_name(node.args[0])
                if not parent or not child:
                    continue
                if attr == "register_blueprint":
                    prefix = _str_kw(node, "url_prefix")
                else:
                    p = _literal_of(_arg_or_kw(node, 1, "path"))
                    prefix = p if isinstance(p, str) else None
                reg.mounts.setdefault(_key(project, mod.name, child), []).append(
                    (_key(project, mod.name, parent), prefix or None))
    return reg


def _make_obj(project, module: str, dotted: str, call: ast.Call) -> Optional[_Obj]:
    qualified = project.qualify(module, dotted)
    pkg, last = qualified.split(".")[0], qualified.rsplit(".", 1)[-1]
    if last == "Flask":
        return _Obj("app", module=module)
    if last == "Blueprint":
        bname = _literal_of(_arg_or_kw(call, 0, "name"))
        return _Obj("blueprint", _str_kw(call, "url_prefix") or "", api=pkg == "flask_smorest",
                    name=bname if isinstance(bname, str) and bname else None, module=module)
    if pkg not in _RESTFUL_PKGS:
        return None
    if last == "Api":
        parent = _arg_or_kw(call, 0, "app") or _arg_or_kw(call, 0, "blueprint")
        pname = dotted_name(parent) if parent is not None else None
        return _Obj("api", _str_kw(call, "prefix") or "", api=True,
                    parent=_key(project, module, pname) if pname else None,
                    decorators=_kw_node(call, "decorators"), module=module)
    if last == "Namespace":
        name = _literal_of(_arg_or_kw(call, 0, "name"))
        path = _literal_of(_arg_or_kw(call, 2, "path"))
        if not isinstance(path, str) or not path:
            path = "/" + name if isinstance(name, str) else ""
        return _Obj("namespace", path, api=True, decorators=_kw_node(call, "decorators"), module=module)
    return None


def _prefixes(reg: _Registry, key, seen: tuple = ()) -> Optional[list[str]]:
    """Every url prefix `key` is reachable under; None when `key` is on a cycle."""
    obj = reg.objs.get(key)
    if obj is None or obj.kind == "app":
        return [""]
    if key in seen:
        return None
    seen = seen + (key,)
    out: list[str] = []
    if obj.kind == "api":
        bases = (_prefixes(reg, obj.parent, seen) if obj.parent else None) or [""]
        out = [_join(b, obj.own) if obj.own else b for b in bases]
    else:
        for parent, override in reg.mounts.get(key, []):
            bases = _prefixes(reg, parent, seen)
            if bases is None:
                continue
            own = obj.own if override is None else override
            out.extend(_join(b, own) if own else b for b in bases)
        if not out:
            out = [obj.own]
    unique: list[str] = []
    for p in out:
        if p not in unique:
            unique.append(p)
    return unique[:_MAX_PREFIXES]


def _view_target(project, module: str, expr: Optional[ast.AST], depth: int = 0):
    """(handler Symbol or None, display name) for a view_func / resource argument."""
    if expr is None or depth > 3:
        return None, "?"
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "as_view"):
        return _view_target(project, module, expr.func.value, depth + 1)
    name = dotted_name(expr)
    if not name:
        return None, "<lambda>" if isinstance(expr, ast.Lambda) else "?"
    sym = project.resolve(module, name)
    if sym is not None and sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call):
            return _view_target(project, sym.module, value, depth + 1)
        return None, name.rsplit(".", 1)[-1]
    return sym, (sym.qualname.rsplit(".", 1)[-1] if sym else name.rsplit(".", 1)[-1])


def _is_restful_resource(project, cls) -> bool:
    for c in [cls, *class_bases(project, cls)]:
        for b in getattr(c.node, "bases", []):
            name = dotted_name(b)
            if name and project.qualify(c.module, name).split(".")[0] in _RESTFUL_PKGS:
                return True
    return False


def _class_methods(project, cls) -> list[str]:
    defined = sorted(m.upper() for m in HTTP_METHODS if find_method(project, cls, m) is not None)
    if defined:
        return defined
    for c in [cls, *class_bases(project, cls)]:
        for st in getattr(c.node, "body", []):
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "methods" for t in st.targets):
                val = literal(st.value)
                if isinstance(val, (list, tuple, set)):
                    got = [v.upper() for v in val if isinstance(v, str)]
                    if got:
                        return got
    return ["GET"]


# -- auth resolution -------------------------------------------------------

_UNKNOWN_EP = object()  # endpoint given but not a literal
_PUBLIC_LEAVES = pyauth.PUBLIC_MARKERS
# Request attributes that decide which route a request is for; a before_request
# hook that branches on them has route-dependent behaviour.
_SCOPE_ATTRS = frozenset({
    "endpoint", "path", "full_path", "url", "base_url", "url_rule", "blueprint",
    "blueprints", "view_args", "script_root", "host", "host_url", "root_path", "environ",
})
_MUTATORS = frozenset({
    "add", "update", "append", "extend", "insert", "remove", "discard", "pop", "clear",
    "setdefault", "difference_update", "intersection_update", "symmetric_difference_update",
})
_HOOK_ATTRS = ("before_request", "before_app_request")


@dataclass
class _RouteInfo:
    guards: list
    public: bool = False
    endpoints: list = field(default_factory=list)
    endpoint_certain: bool = False
    chains: list = field(default_factory=list)


@dataclass
class _Exempt:
    endpoints: set = field(default_factory=set)
    endpoint_prefixes: set = field(default_factory=set)
    paths: set = field(default_factory=set)
    path_prefixes: set = field(default_factory=set)
    unresolved: bool = False


@dataclass
class _Hook:
    name: str
    file: str
    line: int
    scope: str  # "app" | "blueprint" | "unresolved"
    key: Optional[_Key]
    exempt: _Exempt
    confident: bool = True  # registered unconditionally and reachable from the app

    @property
    def source(self) -> str:
        return f"before_request '{self.name}' in {self.file}:{self.line}"


def _chains(reg: _Registry, key, seen: tuple = ()) -> list:
    """Every upward mount chain of `key` as tuples (key, parent, ..., root)."""
    if key in seen:
        return []
    obj = reg.objs.get(key)
    parents: list = []
    if obj is not None:
        if obj.kind == "api" and obj.parent:
            parents = [obj.parent]
        elif obj.kind in ("blueprint", "namespace"):
            parents = [p for p, _ in reg.mounts.get(key, [])]
    if not parents:
        return [(key,)]
    out: list = []
    for p in parents:
        out.extend((key,) + c for c in _chains(reg, p, seen + (key,)))
    return out[:_MAX_PREFIXES] or [(key,)]


def _expr_dotted(node: ast.AST) -> Optional[str]:
    return dotted_name(node.func if isinstance(node, ast.Call) else node)


def _classify(project, module: str, dotted_names: list) -> tuple:
    guards: list = []
    public = False
    for d in dotted_names:
        if d.rpartition(".")[2] in _PUBLIC_LEAVES:
            public = True
            continue
        guards.append(pyauth.classify_guard(project, module, d, KNOWN_AUTH_INDICATORS))
    return guards, public


def _exprs_guards(project, module: str, elts: list) -> tuple:
    names: list = []
    unknown: list = []
    for e in elts:
        d = _expr_dotted(e)
        if d is None:
            unknown.append(pyauth.Guard("<expression>", "unknown"))
        else:
            names.append(d)
    guards, public = _classify(project, module, names)
    return guards + unknown, public


def _downgrade(guards: list) -> list:
    return [pyauth.Guard(g.name, "unknown", g.symbol) if g.verdict == "protects" else g for g in guards]


def _attr_guards(project, module: str, value: ast.AST, methods: list) -> tuple:
    """Guards from a `decorators` / `method_decorators` expression."""
    if isinstance(value, ast.Constant) and value.value is None:
        return [], False
    if isinstance(value, (ast.List, ast.Tuple)):
        return _exprs_guards(project, module, value.elts)
    if isinstance(value, ast.Dict):
        per: dict = {}
        for k, v in zip(value.keys, value.values):
            if not (isinstance(k, ast.Constant) and isinstance(k.value, str)
                    and isinstance(v, (ast.List, ast.Tuple))):
                return [pyauth.Guard("method_decorators", "unknown")], False
            per[k.value.lower()] = _exprs_guards(project, module, v.elts)[0]
        flat = [g for gs in per.values() for g in gs]
        covered = bool(methods) and all(
            any(g.verdict == "protects" for g in per.get(m.lower(), [])) for m in methods)
        return (flat if covered else _downgrade(flat)), False
    return [pyauth.Guard("decorators=<non-literal>", "unknown")], False


def _class_attr(project, cls, attr: str):
    for c in [cls, *class_bases(project, cls)]:
        found = None
        for st in getattr(c.node, "body", []):
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets):
                found = st.value
            elif (isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
                  and st.target.id == attr and st.value is not None):
                found = st.value
        if found is not None:
            return found, c
    return None


def _class_guards(project, cls, methods: list) -> tuple:
    guards: list = []
    public = False
    for attr in ("decorators", "method_decorators"):
        hit = _class_attr(project, cls, attr)
        if hit is not None:
            g, p = _attr_guards(project, hit[1].module, hit[0], methods)
            guards += g
            public = public or p
    return guards, public


def _obj_guards(project, reg, chains: list, methods: list) -> list:
    """Api/Namespace `decorators=` apply to every resource mounted under them."""
    shared = set.intersection(*(set(c) for c in chains)) if chains else set()
    out: list = []
    seen: set = set()
    for chain in chains:
        for key in chain:
            obj = reg.objs.get(key)
            if key in seen or obj is None or obj.decorators is None or obj.kind not in ("api", "namespace"):
                continue
            seen.add(key)
            gs, _ = _attr_guards(project, obj.module, obj.decorators, methods)
            out += gs if key in shared else _downgrade(gs)
    return out


def _endpoints(reg, owner_key, chains: list, base) -> tuple:
    """(candidate endpoint names, certain) for a route's `request.endpoint`."""
    if base is _UNKNOWN_EP or not base:
        return [], False
    obj = reg.objs.get(owner_key)
    if obj is None or obj.kind in ("api", "namespace"):
        return [base], False
    if obj.kind == "app":
        return [base], True
    cands = [base]
    certain = True
    for chain in chains:
        names = [reg.objs[k].name for k in chain if k in reg.objs and reg.objs[k].kind == "blueprint"]
        if not names or any(n is None for n in names):
            certain = False
            continue
        cands.append(f"{names[0]}.{base}")
        cands.append(".".join(reversed(names)) + f".{base}")
    return list(dict.fromkeys(cands)), certain


def _make_info(project, reg, module, owner_key, guard_names, all_names, sym, methods, base) -> _RouteInfo:
    guards, public = _classify(project, module, guard_names)
    public = public or any(n.rpartition(".")[2] in _PUBLIC_LEAVES for n in all_names)
    if sym is not None and sym.kind == "class":
        g, p = _class_guards(project, sym, methods)
        guards += g
        public = public or p
    chains = _chains(reg, owner_key)
    guards += _obj_guards(project, reg, chains, methods)
    eps, certain = _endpoints(reg, owner_key, chains, base)
    return _RouteInfo(guards, public, eps, certain, chains)


def _as_view_name(project, module: str, expr, depth: int = 0):
    if expr is None or depth > 3:
        return None
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "as_view":
        lit = _literal_of(_arg_or_kw(expr, 0, "name"))
        return lit if isinstance(lit, str) and lit else _UNKNOWN_EP
    name = dotted_name(expr)
    if not name:
        return None
    sym = project.resolve(module, name)
    if sym is not None and sym.kind == "assign":
        return _as_view_name(project, sym.module, getattr(sym.node, "value", None), depth + 1)
    return None


def _explicit_endpoint(node: Optional[ast.AST]):
    if node is None or (isinstance(node, ast.Constant) and node.value is None):
        return None
    lit = _literal_of(node)
    return lit if isinstance(lit, str) and lit else _UNKNOWN_EP


# -- before_request hooks and their literal exemptions -------------------------

def _is_request(node: ast.AST) -> bool:
    d = dotted_name(node)
    return bool(d) and d.rpartition(".")[2] == "request"


def _scope_attr(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Attribute) and node.attr in _SCOPE_ATTRS and _is_request(node.value):
        return node.attr
    return None


def _mutated(project, module: str, name: str, defining: ast.AST) -> bool:
    mod = project.module(module)
    if mod is None:
        return True
    for n in ast.walk(mod.pf.tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATORS
                and dotted_name(n.func.value) == name):
            return True
        if isinstance(n, ast.AugAssign) and dotted_name(n.target) == name:
            return True
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n is not defining:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name) and x.id == name:
                        return True
    return False


def _resolve_literal(project, module: str, node: ast.AST):
    """(module, value node) for a name bound once to a module-level literal."""
    d = dotted_name(node)
    sym = project.resolve(module, d) if d else None
    if sym is None or sym.kind != "assign" or "." in sym.qualname:
        return None
    value = getattr(sym.node, "value", None)
    if value is None or _mutated(project, sym.module, sym.qualname, sym.node):
        return None
    return sym.module, value


def _str_set(project, module: str, node: ast.AST, depth: int = 0) -> Optional[list]:
    """A literal list/tuple/set of strings (directly, via set()/frozenset(), or a name)."""
    if depth > 4:
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return vals if len(vals) == len(node.elts) else None
    if (isinstance(node, ast.Call) and dotted_name(node.func) in ("set", "frozenset", "tuple", "list")
            and not node.keywords):
        if not node.args:
            return []
        return _str_set(project, module, node.args[0], depth + 1) if len(node.args) == 1 else None
    if isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_literal(project, module, node)
        return _str_set(project, hit[0], hit[1], depth + 1) if hit else None
    return None


def _str_scalar(project, module: str, node: ast.AST, depth: int = 0) -> Optional[list]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if depth < 3 and isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_literal(project, module, node)
        return _str_scalar(project, hit[0], hit[1], depth + 1) if hit else None
    return None


def _term(project, module: str, t: ast.AST):
    """One endpoint/path comparison -> (kind, negative, values, attr node) or None."""
    neg = False
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        neg, t = True, t.operand
    if isinstance(t, ast.Compare) and len(t.ops) == 1:
        attr = _scope_attr(t.left)
        op, right = t.ops[0], t.comparators[0]
        if attr not in ("endpoint", "path"):
            return None
        if isinstance(op, (ast.In, ast.NotIn)):
            vals, op_neg = _str_set(project, module, right), isinstance(op, ast.NotIn)
        elif isinstance(op, (ast.Eq, ast.NotEq)):
            vals, op_neg = _str_scalar(project, module, right), isinstance(op, ast.NotEq)
        else:
            return None
        return None if vals is None else (attr, op_neg != neg, vals, t.left)
    if (isinstance(t, ast.Call) and isinstance(t.func, ast.Attribute) and t.func.attr == "startswith"
            and _scope_attr(t.func.value) in ("endpoint", "path") and len(t.args) == 1 and not t.keywords):
        vals = _str_scalar(project, module, t.args[0])
        if vals is None and isinstance(t.args[0], ast.Tuple):
            vals = _str_set(project, module, t.args[0])
        return None if vals is None else (_scope_attr(t.func.value) + "_prefix", neg, vals, t.func.value)
    return None


def _exit_only(body: list) -> bool:
    def bare(s) -> bool:
        return isinstance(s, ast.Return) and (
            s.value is None or (isinstance(s.value, ast.Constant) and s.value.value is None))
    ok = all(isinstance(s, (ast.Pass, ast.Assign)) or bare(s) for s in body)
    return ok and bool(body) and bare(body[-1])


def _recognize_if(project, module: str, node: ast.If) -> Optional[list]:
    """The exemption terms an `if` expresses, or None when it is not a clean exemption.
    Positive: `if <endpoint/path match>: return`. Negative: the guarded branch only runs
    for endpoints/paths outside the literal set."""
    if node.orelse:
        return None
    t = node.test
    if isinstance(t, ast.BoolOp):
        terms = [_term(project, module, v) for v in t.values]
        if isinstance(t.op, ast.Or):
            if all(x is not None and not x[1] for x in terms) and _exit_only(node.body):
                return terms
            return None
        neg = [x for x in terms if x is not None and x[1]]
        return neg or None
    term = _term(project, module, t)
    if term is None:
        return None
    if not term[1]:
        return [term] if _exit_only(node.body) else None
    return [term]


_KIND_FIELD = {"endpoint": "endpoints", "endpoint_prefix": "endpoint_prefixes",
               "path": "paths", "path_prefix": "path_prefixes"}


_AUTH_ROOTS = frozenset({"g", "current_user", "session"})
_AUTH_PKGS = ("flask_login", "flask_jwt_extended", "flask.g", "flask.session")
_AUTH_KEY = re.compile(r"(?i)auth|token|session|jwt|bearer|api[-_]?key|cookie")


def _credential_read(node: ast.AST) -> bool:
    """request.headers[...] / .get(...) / request.cookies... with an auth-like literal key."""
    def src(n) -> bool:
        return isinstance(n, ast.Attribute) and n.attr in ("headers", "cookies") and _is_request(n.value)
    key = None
    if isinstance(node, ast.Subscript) and src(node.value):
        key = node.slice
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
          and src(node.func.value) and node.args):
        key = node.args[0]
    return isinstance(key, ast.Constant) and isinstance(key.value, str) and bool(_AUTH_KEY.search(key.value))


def _reads_auth(project, module: str, node: ast.AST, auth_vars: set, depth: int = 2) -> bool:
    """True when `node` reads request authentication state."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in auth_vars:
            return True
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = dotted_name(n)
            if d:
                q = project.qualify(module, d)
                if d.split(".")[0] in _AUTH_ROOTS or q.startswith(_AUTH_PKGS):
                    return True
        if isinstance(n, ast.Attribute) and n.attr == "authorization" and _is_request(n.value):
            return True
        if _credential_read(n):
            return True
        if isinstance(n, ast.Call):
            d = dotted_name(n.func)
            if d:
                q = project.qualify(module, d)
                if pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]) or q in pyauth._VERIFY_QUALIFIED:
                    return True
                callee = project.resolve(module, d) if depth > 0 else None
                if callee is not None and callee.kind in ("function", "method") and any(
                        _reads_auth(project, callee.module, st, set(), depth - 1) for st in callee.node.body):
                    return True
    return False


def _auth_vars(project, module: str, fn: ast.AST) -> set:
    names: set = set()
    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                value = n.value
            elif isinstance(n, ast.NamedExpr):
                targets, value = [n.target], n.value
            else:
                continue
            if _reads_auth(project, module, value, names):
                names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _test_ok(project, module: str, test: ast.AST, auth_vars: set) -> bool:
    """A condition made only of auth-state reads and recognized literal exemptions."""
    if isinstance(test, ast.BoolOp):
        return all(_test_ok(project, module, v, auth_vars) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _test_ok(project, module, test.operand, auth_vars)
    return _term(project, module, test) is not None or _reads_auth(project, module, test, auth_vars)


_NEG_ATTRS = frozenset({"is_anonymous", "anonymous", "is_guest", "guest", "is_public"})
_G_ATTRS = frozenset({"user", "current_user", "identity", "principal", "account"})
_CU_POSITIVE = frozenset({"is_authenticated", "is_active", "id", "get_id", "is_admin", "is_staff", "is_superuser"})
_SESSION_KEY = re.compile(r"(?i)user|uid|auth|login|token|identity|account")
_BROAD_EXC = frozenset({"Exception", "BaseException", "HTTPException", "Unauthorized", "Forbidden"})


def _verifier_call(project, module: str, call: ast.Call) -> bool:
    d = dotted_name(call.func)
    if not d:
        return False
    q = project.qualify(module, d)
    return bool(pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]) or q in pyauth._VERIFY_QUALIFIED
                or q.startswith(("flask_login.", "flask_jwt_extended.")))


def _server_leaf(project, module: str, n: ast.AST, svars: set) -> bool:
    """Server-side auth state only: never a client-supplied header/cookie, never a negative flag."""
    if any(isinstance(x, ast.Attribute) and x.attr in _NEG_ATTRS for x in ast.walk(n)):
        return False
    if isinstance(n, ast.Name):
        return n.id in svars or n.id == "current_user"
    if isinstance(n, ast.Call):
        f = n.func
        if (isinstance(f, ast.Attribute) and f.attr == "get" and dotted_name(f.value) == "session"
                and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)):
            return bool(_SESSION_KEY.search(n.args[0].value))
        if isinstance(f, ast.Attribute) and f.attr == "get_id" and dotted_name(f.value) == "current_user":
            return True
        return _verifier_call(project, module, n)
    if isinstance(n, ast.Subscript):
        key = n.slice
        return (dotted_name(n.value) == "session" and isinstance(key, ast.Constant)
                and isinstance(key.value, str) and bool(_SESSION_KEY.search(key.value)))
    if isinstance(n, ast.Attribute):
        d = dotted_name(n)
        if not d:
            return False
        parts = d.split(".")
        if parts[0] == "g":
            return len(parts) > 1 and (parts[1] in _G_ATTRS or "auth" in parts[1].lower() or "login" in parts[1].lower())
        if parts[0] == "current_user":
            return len(parts) == 1 or parts[1] in _CU_POSITIVE
        return parts[0] == "request" and len(parts) > 1 and parts[1] == "authorization"
    return False


def _server_vars(project, module: str, fn: ast.AST) -> set:
    names: set = set()
    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                value = n.value
            elif isinstance(n, ast.NamedExpr):
                targets, value = [n.target], n.value
            else:
                continue
            if _server_leaf(project, module, value, names) or any(
                    isinstance(c, ast.Call) and _verifier_call(project, module, c) for c in ast.walk(value)):
                names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _auth_proceed(project, module: str, test: ast.AST, svars: set) -> bool:
    """A purely positive, server-side auth-state test (`g.user`, `current_user.is_authenticated`,
    ...): its true branch is the "authenticated, proceed" path. Negations, negative flags,
    client-controlled values and any non-auth operand disqualify it."""
    if isinstance(test, ast.BoolOp):
        return all(_auth_proceed(project, module, v, svars) for v in test.values)
    if isinstance(test, ast.UnaryOp):
        return False
    if isinstance(test, ast.Compare):
        if not all(isinstance(o, (ast.IsNot, ast.NotEq)) for o in test.ops):
            return False
        if not all(isinstance(c, ast.Constant) and c.value is None for c in test.comparators):
            return False
        return _server_leaf(project, module, test.left, svars)
    return _server_leaf(project, module, test, svars)


def _hook_sound(project, module: str, sym: Symbol, positive_exits: set) -> bool:
    """Existence of a deny is not enough: a hook protects only when every non-denying early
    exit sits under a literal exemption and every deny is unconditional or conditioned on
    auth state (never on the method, a config flag, the client address, ...)."""
    fn = sym.node
    auth_vars = _auth_vars(project, module, fn)
    svars = _server_vars(project, module, fn)
    tail = fn.body[-1] if getattr(fn, "body", None) else None

    def call_denies(call: ast.Call) -> bool:
        if pyauth._call_strength(project, sym, call) is not None:
            return True
        callee = resolve_call(project, sym, call)
        return callee is not None and callee.kind != "assign" and pyauth.deny_strength(project, callee, 2) == "strong"

    def denyish(n: ast.AST, in_handler: bool) -> bool:
        if isinstance(n, ast.Call):
            return call_denies(n)
        if isinstance(n, (ast.Raise, ast.Return)):
            return pyauth._node_strength(project, sym, n, in_handler) is not None
        return False

    def swallows(h: ast.ExceptHandler) -> bool:
        types = h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
        broad = any(t is None or (dotted_name(t) or "").rpartition(".")[2] in _BROAD_EXC for t in types)
        return broad and not any(isinstance(x, ast.Raise) or denyish(x, True) for st in h.body for x in ast.walk(st))

    def visit(n: ast.AST, conds: list, bad: bool, in_handler: bool, exit_ok: bool = False) -> bool:
        if denyish(n, in_handler):
            if bad or not all(_test_ok(project, module, c.test, auth_vars) for c in conds):
                return False
        elif (isinstance(n, ast.Return) and n is not tail and id(n) not in positive_exits and not exit_ok
              and not any(denyish(c, in_handler) for c in ast.walk(n))):
            return False
        if isinstance(n, ast.If):
            body_ok = exit_ok or _auth_proceed(project, module, n.test, svars)
            return (visit(n.test, conds, bad, in_handler, exit_ok)
                    and all(visit(c, conds + [n], bad, in_handler, body_ok) for c in n.body)
                    and all(visit(c, conds + [n], bad, in_handler, exit_ok) for c in n.orelse))
        if isinstance(n, ast.Try):
            swallow = any(swallows(h) for h in n.handlers)
            return (all(visit(c, conds, bad or swallow, in_handler, exit_ok) for c in n.body)
                    and all(visit(c, conds, bad, in_handler, exit_ok)
                            for c in [*n.handlers, *n.orelse, *n.finalbody]))
        if isinstance(n, ast.BoolOp):
            return all(visit(v, conds + [SimpleNamespace(test=w) for w in n.values[:i]], bad, in_handler, exit_ok)
                       for i, v in enumerate(n.values))
        nb = bad or isinstance(n, (ast.While, ast.For, ast.AsyncFor, ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.Lambda, ast.IfExp))
        nh = in_handler or isinstance(n, ast.ExceptHandler)
        return all(visit(c, conds, nb, nh, exit_ok) for c in ast.iter_child_nodes(n))

    return all(visit(st, [], False, False) for st in fn.body)


def _scan_hook(project, module: str, sym: Symbol) -> _Exempt:
    ex = _Exempt()
    consumed: set = set()
    positive_exits: set = set()
    for node in ast.walk(sym.node):
        if isinstance(node, ast.If):
            terms = _recognize_if(project, module, node) or []
            for kind, _neg, vals, attr in terms:
                getattr(ex, _KIND_FIELD[kind]).update(vals)
                consumed.add(id(attr))
            if terms and not terms[0][1]:
                positive_exits.update(id(r) for st in node.body for r in ast.walk(st) if isinstance(r, ast.Return))
    if not _hook_sound(project, module, sym, positive_exits):
        ex.unresolved = True
    if any(_scope_attr(n) and id(n) not in consumed for n in ast.walk(sym.node)):
        ex.unresolved = True
    # Helpers the hook calls may branch on the route in ways that are not readable.
    stack, seen = [(sym, 3)], {sym}
    while stack and not ex.unresolved:
        cur, depth = stack.pop()
        for callee in (callees(project, cur) if depth > 0 else []):
            if callee in seen or callee.kind == "assign":
                continue
            seen.add(callee)
            if any(_scope_attr(n) for n in ast.walk(callee.node)):
                ex.unresolved = True
                break
            stack.append((callee, depth - 1))
    return ex


def _hook_owner(project, reg, module: str, owner_dotted: str, attr: str):
    """(scope, scope key, owner object key) for the object a hook is registered on."""
    key = _key(project, module, owner_dotted)
    obj = reg.objs.get(key)
    if obj is None:
        return "unresolved", None, None
    if obj.kind == "app":
        return "app", key, key
    if obj.kind == "blueprint":
        return ("app", None, key) if attr == "before_app_request" else ("blueprint", key, key)
    return "unresolved", None, None


def _module_imports(project, name: str) -> set:
    """Project modules `name` imports (each import also loads its parent packages)."""
    mod = project.module(name)
    if mod is None:
        return set()
    targets = list(project._bindings.get(mod.name, {}).values()) + list(project._stars.get(mod.name, []))
    for n in ast.walk(mod.pf.tree):
        if isinstance(n, ast.Import):
            targets += [a.name for a in n.names]
    out: set = set()
    for t in targets:
        parts = t.split(".")
        for i in range(len(parts), 0, -1):
            m = project.module(".".join(parts[:i]))
            if m is not None:
                out.add(m.name)
    return out


def _reachable(project, roots: set) -> set:
    seen: set = set()
    stack = [r for r in roots if r]
    while stack:
        m = stack.pop()
        if m in seen:
            continue
        seen.add(m)
        stack.extend(_module_imports(project, m) - seen)
    return seen


def _collect_hooks(project, reg, route_mods: dict) -> list:
    hooks: list = []

    def add(mod, fn, owner_dotted, attr, unconditional, sym=None):
        if mod.is_test:
            return  # hooks in test modules never count
        sym = sym or Symbol(mod.name, f"{fn.name}@{fn.lineno}", "function", fn)
        if not pyauth.body_denies(project, sym):
            return
        scope, key, owner = _hook_owner(project, reg, mod.name, owner_dotted, attr)
        confident = unconditional
        if owner is not None:
            roots = {owner[0]} | route_mods.get(owner, set())
            confident = confident and mod.name in _reachable(project, roots)
        hooks.append(_Hook(fn.name, mod.pf.rel.replace("\\", "/"), fn.lineno, scope, key,
                           _scan_hook(project, mod.name, sym), confident))

    for mod in project.iter_modules(include_tests=True):
        top = {id(st) for st in mod.pf.tree.body}
        top_calls = {id(st.value) for st in mod.pf.tree.body if isinstance(st, ast.Expr)}
        for node in ast.walk(mod.pf.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for deco in parse_decorators(node):
                    owner, _, attr = deco.dotted.rpartition(".")
                    if owner and attr in _HOOK_ATTRS:
                        add(mod, node, owner, attr, id(node) in top)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in _HOOK_ATTRS and len(node.args) == 1):
                owner, target = dotted_name(node.func.value), dotted_name(node.args[0])
                sym = project.resolve(mod.name, target) if target else None
                if owner and sym is not None and sym.kind in ("function", "method"):
                    fsym = Symbol(sym.module, f"{sym.qualname}@{sym.node.lineno}", "function", sym.node)
                    add(project.module(sym.module) or mod, sym.node, owner, node.func.attr,
                        id(node) in top_calls, fsym)
    return hooks


def _single_app(reg) -> bool:
    return sum(1 for o in reg.objs.values() if o.kind == "app") == 1


def _scope_applies(reg, hook: _Hook, chains: list) -> str:
    if hook.scope == "unresolved":
        return "maybe"
    results: list = []
    for chain in chains:
        if hook.scope == "blueprint":
            results.append(hook.key in chain)
            continue
        apps = [k for k in chain if k in reg.objs and reg.objs[k].kind == "app"]
        if apps:
            results.append(hook.key is None or hook.key in apps)
        else:
            results.append(True if _single_app(reg) else None)
    if all(r is True for r in results):
        return "yes"
    return "no" if all(r is False for r in results) else "maybe"


def _route_regex(path: str):
    out, i = [], 0
    for m in re.finditer(r"<([^>]*)>", path):
        out.append(re.escape(path[i:m.start()]))
        out.append(r".+" if m.group(1).startswith("path:") else r"[^/]+")
        i = m.end()
    out.append(re.escape(path[i:]))
    return re.compile("".join(out))


def _norm_path(p: str) -> str:
    return p.rstrip("/") or "/"


def _path_match(route_path: str, lit: str) -> str:
    if route_path == "?":
        return "maybe"
    if _norm_path(route_path) == _norm_path(lit):
        return "yes"
    if "<" in route_path:
        rx = _route_regex(_norm_path(route_path))
        if rx.fullmatch(_norm_path(lit)) or rx.fullmatch(lit):
            return "yes"
    return "no"


def _prefix_match(route_path: str, prefix: str) -> str:
    if route_path == "?":
        return "maybe"
    static = route_path.split("<", 1)[0]
    if "<" not in route_path[:len(prefix)] and route_path.startswith(prefix):
        return "yes"
    if "<" in route_path and prefix.startswith(static):
        return "maybe"
    return "no"


def _hook_effect(reg, hook: _Hook, route: Route, info: Optional[_RouteInfo]) -> str:
    """"yes": the hook certainly runs for this route; "no": certainly not; "maybe"."""
    scope = _scope_applies(reg, hook, info.chains if info else [(None,)])
    if scope == "no":
        return "no"
    ex = hook.exempt
    results: list = []
    if ex.endpoints or ex.endpoint_prefixes:
        cands = info.endpoints if info else []
        if any(c in ex.endpoints or any(c.startswith(p) for p in ex.endpoint_prefixes) for c in cands):
            results.append("yes")
        elif not (info and info.endpoint_certain):
            results.append("maybe")
    results += [_path_match(route.path, p) for p in ex.paths]
    results += [_prefix_match(route.path, p) for p in ex.path_prefixes]
    if "yes" in results:
        return "no"
    if ex.unresolved or "maybe" in results or scope == "maybe" or not hook.confident:
        return "maybe"
    return "yes"


def _route_for(project, reg, mod, *, path, methods, sym, name, line, owner_key, snippet, info, infos):
    """Build a Route; `sym` is the resolved handler (None when unresolved)."""
    meta: dict = {"kind": "http"}
    owner = reg.objs.get(owner_key)
    surface = None
    if sym is not None:
        if sym.kind == "class" and _is_restful_resource(project, sym):
            surface = True
        if surface is None:
            surface = {"json": True, "html": False}.get(return_kind(project, sym))
    if surface is None and owner is not None and owner.api:
        surface = True
    if surface is not None:
        meta["api_surface"] = surface

    route = Route(path=path, methods=methods, handler_name=name, file=mod.pf.rel, line=line,
                  raw_snippet=snippet, meta=meta)
    if info.public:
        route.explicit_access = "PermitAll"
    infos[id(route)] = info
    if sym is not None:
        hmod = project.module(sym.module) or mod
        start, end = source_range(sym.node)
        body = "\n".join(hmod.pf.text.split("\n")[start - 1:end])
        route.source_file = hmod.pf.rel
        route.source_start_line, route.source_end_line = start, end
        route.extra_param_names = extract_request_field_names(body)
    return route


def _find_routes(target_path, infos: Optional[dict] = None, ctx: Optional[dict] = None) -> list[Route]:
    project = get_project(target_path)
    reg = _collect(project)
    infos = infos if infos is not None else {}
    if ctx is not None:
        ctx.update(project=project, reg=reg, route_mods={})
    app_index = build_app_object_index(target_path)
    routes: list[Route] = []

    for mod in project.iter_modules(include_tests=True):
        tree = mod.pf.tree
        mock_names = mock_import_names(tree)
        found: list[tuple[int, int, Route]] = []

        def skip(owner_dotted: str) -> bool:
            # `@patch(...)` / `@mock.patch(...)` parse like a route decorator --
            # drop anything bound to unittest.mock. The FastAPI veto needs
            # positive proof the object is not Flask; unresolved stays claimed.
            base = owner_dotted.split(".", 1)[0]
            return base in mock_names or app_index.get(base) == "fastapi"

        def add(route: Route) -> None:
            found.append((route.line, len(found), route))

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                decorators = parse_decorators(node)
                is_cls = isinstance(node, ast.ClassDef)
                route_decos = [
                    d for d in decorators
                    if d.args and ((d.name == "route" and "." in d.dotted) if is_cls
                                   else d.name in _ROUTE_DECORATOR_METHODS)
                ]
                for deco in route_decos:
                    if skip(deco.dotted):
                        continue
                    owner_dotted = deco.dotted.rpartition(".")[0] or deco.dotted
                    owner_key = _key(project, mod.name, owner_dotted)
                    owner = reg.objs.get(owner_key)
                    prefixes = _prefixes(reg, owner_key) or [""]
                    if owner is not None and owner.kind in ("api", "namespace"):
                        subs = [a for a in deco.args if isinstance(a, str)] or ["?"]
                    else:
                        subs = [deco.args[0] if isinstance(deco.args[0], str) else "?"]
                    sym = Symbol(mod.name, node.name, "class" if is_cls else "function", node)
                    route_nodes = {id(d.node) for d in route_decos}
                    others = [d for d in decorators if id(d.node) not in route_nodes
                              and not (d.name in _ROUTE_DECORATOR_METHODS and "." in d.dotted)]
                    if is_cls:
                        methods = _class_methods(project, sym)
                        guard_names: list[str] = []
                    else:
                        fixed = _ROUTE_DECORATOR_METHODS[deco.name]
                        given = deco.kwargs.get("methods")
                        listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                        methods = fixed or listed or ["GET"]
                        # Only decorators applied before the route registers (below it) guard the view.
                        pos = next(j for j, d in enumerate(decorators) if d is deco)
                        guard_names = [d.dotted for j, d in enumerate(decorators)
                                       if j > pos and id(d.node) not in route_nodes
                                       and not (d.name in _ROUTE_DECORATOR_METHODS and "." in d.dotted)]
                    ep_node = None
                    if isinstance(deco.node, ast.Call):
                        ep_node = next((kw.value for kw in deco.node.keywords if kw.arg == "endpoint"), None)
                    if ctx is not None:
                        ctx["route_mods"].setdefault(owner_key, set()).add(mod.name)
                    explicit = _explicit_endpoint(ep_node)
                    info = _make_info(project, reg, mod.name, owner_key, guard_names,
                                      [d.dotted for d in others], sym, methods,
                                      explicit if explicit is not None else node.name)
                    kind_word = "class" if is_cls else "def"
                    for sub in subs:
                        for prefix in prefixes:
                            path = _join(prefix, sub) if sub != "?" else sub
                            add(_route_for(
                                project, reg, mod, path=path, methods=list(methods), sym=sym, name=node.name,
                                line=deco.node.lineno, owner_key=owner_key, info=info, infos=infos,
                                snippet=f"@{deco.dotted}(...) {kind_word} {node.name}(...)"))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner_dotted = dotted_name(node.func.value)
                if attr not in ("add_url_rule", "add_resource") or not owner_dotted or skip(owner_dotted):
                    continue
                owner_key = _key(project, mod.name, owner_dotted)
                prefixes = _prefixes(reg, owner_key) or [""]
                given = None
                if attr == "add_url_rule":
                    rule = _literal_of(_arg_or_kw(node, 0, "rule"))
                    subs = [rule if isinstance(rule, str) else "?"]
                    sym, name = _view_target(project, mod.name, _arg_or_kw(node, 2, "view_func"))
                    given = _literal_of(_arg_or_kw(node, 99, "methods"))
                else:
                    subs = [v for v in (literal(a) for a in node.args[1:]) if isinstance(v, str)] or ["?"]
                    sym, name = _view_target(project, mod.name, node.args[0] if node.args else None)
                guard_module, guard_names = mod.name, []
                if sym is not None and sym.kind == "class":
                    methods = _class_methods(project, sym)
                else:
                    listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                    methods = listed or ["GET"]
                    if sym is not None and hasattr(sym.node, "decorator_list"):
                        guard_module = sym.module
                        guard_names = [d.dotted for d in parse_decorators(sym.node)
                                       if not (d.name in _ROUTE_DECORATOR_METHODS and "." in d.dotted)]
                if ctx is not None:
                    ctx["route_mods"].setdefault(owner_key, set()).add(mod.name)
                if attr == "add_url_rule":
                    explicit = _explicit_endpoint(_arg_or_kw(node, 1, "endpoint"))
                    if explicit is None:
                        explicit = _as_view_name(project, mod.name, _arg_or_kw(node, 2, "view_func"))
                    base = explicit or name
                else:
                    explicit = _explicit_endpoint(_kw_node(node, "endpoint"))
                    base = explicit or name.lower()
                info = _make_info(project, reg, guard_module, owner_key, guard_names, guard_names,
                                  sym, methods, base)
                for sub in subs:
                    for prefix in prefixes:
                        path = _join(prefix, sub) if sub != "?" else sub
                        add(_route_for(
                            project, reg, mod, path=path, methods=list(methods), sym=sym, name=name,
                            line=node.lineno, owner_key=owner_key, info=info, infos=infos,
                            snippet=f"{owner_dotted}.{attr}({sub!r}, {name})"))

        routes.extend(r for _, _, r in sorted(found, key=lambda t: (t[0], t[1])))
    return routes


def _detect_debug_mode(target_path) -> list[Finding]:
    """`app.run(debug=True)` or `app.debug = True` -- Flask's dev server
    debug mode, which exposes the interactive Werkzeug debugger/stack
    traces to anyone who can trigger a 500.
    """
    findings: list[Finding] = []
    for py_file in iter_files(target_path, (".py",)):
        text = read_text_safe(py_file)
        tree = parse_source(text, str(py_file))
        if tree is None:
            continue
        relative_file = str(py_file.relative_to(target_path))

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_dotted = dotted_name(node.func)
                if func_dotted and func_dotted.rsplit(".", 1)[-1] == "run":
                    for kw in node.keywords:
                        if kw.arg == "debug" and literal(kw.value) is True:
                            findings.append(
                                config_checks.debug_mode_finding(relative_file, node.lineno, f"{func_dotted}(debug=True)")
                            )
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    target_dotted = dotted_name(target)
                    if target_dotted and target_dotted.rsplit(".", 1)[-1] == "debug" and literal(node.value) is True:
                        findings.append(
                            config_checks.debug_mode_finding(relative_file, node.lineno, f"{target_dotted} = True")
                        )
    return findings


@register("python", "flask")
class FlaskAnalyzer(BaseFrameworkAnalyzer):
    def __init__(self, target_path):
        super().__init__(target_path)
        self._infos: dict = {}
        self._ctx: dict = {}
        self._hooks: list = []

    def find_routes(self) -> list[Route]:
        self._infos, self._ctx = {}, {}
        routes = _find_routes(self.target_path, self._infos, self._ctx)
        self._hooks = _collect_hooks(self._ctx["project"], self._ctx["reg"], self._ctx["route_mods"])
        return routes

    def _resolve_auth(self, routes: list[Route]) -> list:
        """Decide and record the three-state auth result of every route; return all guards seen."""
        reg = self._ctx.get("reg")
        guards: list = []
        for route in routes:
            info = self._infos.get(id(route))
            globals_: list = []
            if reg is not None:
                for hook in self._hooks:
                    effect = _hook_effect(reg, hook, route, info)
                    if effect == "yes":
                        globals_.append(("protects", hook.source))
                    elif effect == "maybe":
                        globals_.append(("unknown", f"{hook.source}; scope or exemptions not statically resolvable"))
            result = pyauth.decide(info.guards if info else [], globals_)
            pyauth.apply(route, result)
            guards += result.guards
        return guards

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        guards = self._resolve_auth(routes)
        findings: list[Finding] = []
        findings += idor_checks.check_id_param_routes(routes)
        findings += pyauth.missing_auth_findings(routes)
        project = self._ctx.get("project") or get_project(self.target_path)
        findings += pyauth.never_denies_findings(guards, project)
        findings += _detect_debug_mode(self.target_path)
        # TODO: Flask-specific checks -- e.g. flag routes using
        # request.args/json values directly in raw SQL, or missing CSRF
        # protection on state-changing routes.
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        for hook in self._hooks:
            if hook.scope == "app":
                result.global_auth_source = (
                    hook.file, hook.line, f"@before_request '{hook.name}', which denies unauthenticated requests")
                break
        append_project_level(self, result)
        return result
