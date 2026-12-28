"""Deep-dive analyzer for Flask targets.

Uses Python's stdlib `ast` module to parse real decorator/call nodes instead
of regex line-windows -- handles multi-line decorators, arbitrary decorator
order, and Flask 2.x shortcut decorators (@app.get/@app.post/...) for free.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Optional

from core.base import BaseFrameworkAnalyzer
from core.bodyscan import extract_request_field_names
from core.models import Finding, Route, ScanResult
from core.paths import join_path_segments
from checks.py import auth as pyauth
from checks.py import guards
from checks.py.callgraph import class_bases, find_method, unread_before
from checks.py.entry import handler_ref
from checks.py.owner import append_project_level
from checks.py.rules import framework_findings
from checks.py.rules_taint import route_findings
from checks.py.project import Symbol, get_project
from checks.py.registrars import DIRECT, scan as scan_registrars, view_target as _view_target, wrapper_calls
from checks.py.restful import LIBRARY_VIEWS, bindings as list_bindings, list_runs, takes_verb_dict
from checks.py.surface import HTTP_METHODS, return_kind
from core.registry import register
from languages.python._app_index import AppIndex, object_doubt
from languages.python._ast_utils import (
    dotted_name,
    literal,
    mock_import_names,
    parse_decorators,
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
    vague: set = field(default_factory=set)  # keys whose prefix is not a literal somewhere
    # child key -> [(parent key, prefix override or None)]
    mounts: dict = field(default_factory=dict)
    # child key -> the objects it may be mounted on, where the parent's name stands for more than one
    doubts: dict = field(default_factory=dict)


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


def _vague_prefix(call: ast.Call, mounting: str = "") -> bool:
    """The constructor or mounting call may set a prefix that is not written as a literal."""
    given = [k.value for k in call.keywords if k.arg in ("url_prefix", "prefix", "path")]
    if mounting == "add_namespace":
        given += call.args[1:2]
    if any(k.arg is None for k in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
        return True
    return any(not (isinstance(v, ast.Constant) and (v.value is None or isinstance(v.value, str))) for v in given)


def _path_unknown(reg, via, owner_key, chains: list) -> bool:
    """A wrapper's route: the url, or a prefix it may get, is not known."""
    if via.path_guess or not via.owner_known or owner_key not in reg.objs:
        return True
    keys = [k for chain in chains for k in chain]
    return any(k in reg.vague or k in reg.objs and reg.objs[k].kind == "blueprint" and k not in reg.mounts
               for k in keys)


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
                            if _vague_prefix(node.value):
                                reg.vague.add(_key(project, mod.name, n))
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
                if _vague_prefix(node, mounting=attr):
                    reg.vague.add(_key(project, mod.name, child))
                above = object_doubt(project, mod.name, node, parent)
                below = object_doubt(project, mod.name, node, child)
                mount = (_key(project, mod.name, parent), prefix or None)
                for key in {_key(project, mod.name, child), *(below[0] if below else ())}:
                    reg.mounts.setdefault(key, []).append(mount)
                    if above:
                        reg.doubts.setdefault(key, set()).update(above[0])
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


def _is_restful_resource(project, cls) -> bool:
    for c in [cls, *class_bases(project, cls)]:
        for b in getattr(c.node, "bases", []):
            name = dotted_name(b)
            if name and project.qualify(c.module, name).split(".")[0] in _RESTFUL_PKGS:
                return True
    return False


def _class_methods(project, cls) -> list[str]:
    return _own_methods(project, cls) or ["GET"]


def _own_methods(project, cls) -> list[str]:
    """The methods the class itself shows: its verb functions, else a literal `methods`."""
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
    return []


# -- auth resolution -------------------------------------------------------

_UNKNOWN_EP = object()  # endpoint given but not a literal
_PUBLIC_LEAVES = pyauth.PUBLIC_MARKERS
# Request attributes that decide which route a request is for; a before_request
# hook that branches on them has route-dependent behaviour.
_SCOPE_ATTRS = frozenset({
    "endpoint", "path", "full_path", "url", "base_url", "url_rule", "blueprint",
    "blueprints", "view_args", "script_root", "host", "host_url", "root_path", "environ",
})
_HOOK_ATTRS = ("before_request", "before_app_request")


@dataclass
class _RouteInfo:
    guards: list
    public: bool = False
    endpoints: list = field(default_factory=list)
    endpoint_certain: bool = False
    chains: list = field(default_factory=list)
    doubt: frozenset = frozenset()  # objects on the way that may be others (`object_doubt`)


@dataclass
class _Hook:
    name: str
    file: str
    line: int
    scope: str  # "app" | "blueprint" | "unresolved"
    key: Optional[_Key]
    exempt: guards.Exempt
    confident: bool = True  # registered unconditionally and reachable from the app
    lowered: bool = False  # it would be read as denying, and a rule says that is not proven
    silent: bool = False  # not evidence at all: kept only to mark the routes it runs for
    switched: bool = False  # whether it denies depends on a setting that was not read

    @property
    def source(self) -> str:
        twice = pyauth.TWICE_SOURCE if self.exempt.twice else ""
        twice += pyauth.SWITCH_SOURCE if self.switched else ""
        return f"before_request '{self.name}' in {self.file}:{self.line}{twice}"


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


_UNREAD_WIRING = re.compile(r"\bbefore_(app_)?request\b")


def _expr_dotted(node: ast.AST) -> Optional[str]:
    return dotted_name(node.func if isinstance(node, ast.Call) else node)


def _classify(project, module: str, exprs: list) -> tuple:
    """(guards, a public marker is among them) for decorator or list-element expressions."""
    found: list = []
    public = False
    for e in exprs:
        d = _expr_dotted(e)
        if d.rpartition(".")[2] in _PUBLIC_LEAVES:
            public = True
            continue
        call = e if isinstance(e, ast.Call) else None
        here = project.at(module, e, d)
        g = guards.gate(project, pyauth.classify_guard(project, here, d, KNOWN_AUTH_INDICATORS, call), _PROFILE,
                        KNOWN_AUTH_INDICATORS, call is None)
        if g.verdict == "protects" and call is not None \
                and pyauth.optional_login(project, here, call, guard=True) != "no":
            g = pyauth.Guard(g.name, "unknown", g.symbol, lowered=True)  # an optional login lets everybody in
        found.append(g)
    return found, public


def _exprs_guards(project, module: str, elts: list) -> tuple:
    named: list = []
    unknown: list = []
    for e in elts:
        if _expr_dotted(e) is None:
            unknown.append(pyauth.Guard("<expression>", "unknown"))
        else:
            named.append(e)
    found, public = _classify(project, module, named)
    return found + unknown, public


def _downgrade(gs: list, lowered: bool = False) -> list:
    """`lowered`: a rule says these are not proven to run (see `Guard.lowered`)."""
    return [pyauth.Guard(g.name, "unknown", g.symbol, twice=g.twice, lowered=lowered or g.lowered)
            if g.verdict == "protects" else g for g in gs]


def _attr_guards(project, module: str, value: ast.AST, methods: list, verbs: bool = False) -> tuple:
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
            per[k.value] = _exprs_guards(project, module, v.elts)[0]
        flat = [g for gs in per.values() for g in gs]
        if not verbs:  # not looked up by verb: nothing says what runs
            return _downgrade(flat, True), False
        if any(k != k.lower() for k in per):  # the lookup is by the lower-case verb
            flat = [g for k, gs in per.items() for g in (gs if k == k.lower() else _downgrade(gs, True))]
        covered = bool(methods) and all(
            any(g.verdict == "protects" for g in per.get(m.lower(), [])) for m in methods)
        return (flat if covered else _downgrade(flat)), False
    return [pyauth.Guard("decorators=<non-literal>", "unknown")], False


_LISTS = ("decorators", "method_decorators")
_LIST_CHANGES = frozenset({"remove", "clear", "pop", "__delitem__", "__setitem__"})


def _sets_list(st: ast.stmt, attr: str):
    if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets):
        return st.value
    if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == attr:
        return st.value
    return None


def _class_attr(project, cls, attr: str):
    """(value, class) of the list `cls` takes, in Python's order."""
    for c in [cls, *class_bases(project, cls)]:
        found = None
        for st in getattr(c.node, "body", []):
            value = _sets_list(st, attr)
            found = value if value is not None else found
        if found is not None:
            return found, c
    return None


def _assigned_outside(project) -> set:
    """(class, list name) for every `SomeClass.decorators = ...` written in the project."""
    hit = project.__dict__.get("_list_assigns")
    if hit is None:
        hit = project.__dict__["_list_assigns"] = set()
        for mod in project.iter_modules():
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.Attribute) and n.attr in _LISTS and not isinstance(n.ctx, ast.Load):
                    name = dotted_name(n.value)
                    got = project.resolve(mod.name, name) if name else None
                    if got is not None and got.kind == "class":
                        hit.add((got, n.attr))
    return hit


def _rebound(project, c, attr: str) -> bool:
    """The list of `c` is bound some other way than by the assignments of its class body."""
    if (c, attr) in _assigned_outside(project):
        return True
    plain = sum(1 for st in c.node.body if _sets_list(st, attr) is not None)
    if len(list_bindings(c.node).get(attr, ())) > plain:
        return True

    def own(n: ast.AST) -> bool:
        return isinstance(n, ast.Attribute) and n.attr == attr \
            and dotted_name(n.value) in ("self", "cls", c.qualname)

    return any(own(n) and not isinstance(n.ctx, ast.Load)
               or isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _LIST_CHANGES
               and own(n.func.value) for n in ast.walk(c.node))


def _class_guards(project, cls, methods: list) -> tuple:
    found: list = []
    public = False
    if pyauth.rests_on_unparsed(project, cls):
        found.append(pyauth.unread_guard(cls.qualname))  # an unread base may set method_decorators
    chain = [cls, *class_bases(project, cls)]
    verbs = takes_verb_dict(project, cls)
    for attr in _LISTS:
        hit = _class_attr(project, cls, attr)
        effective: list = []
        if hit is not None:
            effective, p = _attr_guards(project, hit[1].module, hit[0], methods, verbs)
            public = public or p
            if effective and not list_runs(project, cls, attr):
                effective = _downgrade(effective, True)
        # Another binding, or a base that was not read and stands first, may be what is taken.
        unsure = hit is not None and unread_before(project, cls, hit[1], LIBRARY_VIEWS) \
            or any(_rebound(project, c, attr) for c in chain)
        if unsure:
            effective = _downgrade(effective, True)
        if not any(g.verdict == "protects" or g.lowered for g in effective):
            # A list of the chain that Python does not take, or that may have been replaced, held a guard.
            for c in chain:
                for st in c.node.body:
                    value = _sets_list(st, attr)
                    if value is None or hit is not None and value is hit[0]:
                        continue
                    got = _attr_guards(project, c.module, value, methods, verbs)[0]
                    if any(g.verdict == "protects" for g in got):
                        effective = effective + (_downgrade(got, True) if unsure else
                                                 [pyauth.Guard(attr, "not_guard", lowered=True)])
        found += effective
    if pyauth.doubtful_bases(project, cls):
        # An inherited guard list may come from another definition of the base, or not exist in it.
        found = pyauth.doubted(found)
        if not found and any(
                _class_attr(project, o, attr) is not None
                for c in chain for b in c.node.bases if _expr_dotted(b)
                for o in project.lookup(c.module, _expr_dotted(b))[2]
                if not isinstance(o, str) and o.kind == "class" for attr in _LISTS):
            found = [pyauth.Guard(cls.qualname, "unknown", twice=True, lowered=True)]
    return found, public


def _obj_guards(project, reg, chains: list, methods: list, doubt: frozenset = frozenset()) -> list:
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
            out += gs if key in shared and key not in doubt else _downgrade(gs)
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


def _make_info(project, reg, module, owner_key, guard_exprs, all_names, sym, methods, base,
               owner: Optional[tuple] = None) -> _RouteInfo:
    """`owner`: what `object_doubt` says of the name the route is registered on."""
    found, public = _classify(project, module, guard_exprs)
    public = public or any(n.rpartition(".")[2] in _PUBLIC_LEAVES for n in all_names)
    if sym is not None and sym.kind == "class":
        g, p = _class_guards(project, sym, methods)
        found += g
        public = public or p
    chains = _chains(reg, owner_key)
    doubt = set(owner[0] if owner else ())
    for key in (k for chain in chains for k in chain):
        doubt |= reg.doubts.get(key, set())
    found += _obj_guards(project, reg, chains, methods, frozenset(doubt))
    if owner and owner[1]:  # the other object may be an Api with `decorators=`
        found.append(pyauth.Guard("<object>", "unknown", twice=True))
    eps, certain = _endpoints(reg, owner_key, chains, base)
    return _RouteInfo(found, public, eps, certain, chains, frozenset(doubt))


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


_AUTH_ROOTS = frozenset({"g", "current_user", "session"})
_AUTH_PKGS = ("flask_login", "flask_jwt_extended", "flask.g", "flask.session")


def _credential_read(node: ast.AST) -> bool:
    return guards.credential_read(node, _is_request)


_G_ATTRS = frozenset({"user", "current_user", "identity", "principal", "account"})
_CU_POSITIVE = frozenset({"is_authenticated", "is_active", "id", "get_id", "is_admin", "is_staff", "is_superuser"})
_SESSION_KEY = re.compile(r"(?i)user|uid|auth|login|token|identity|account")


def _server_leaf(project, module: str, n: ast.AST, svars: set) -> bool:
    """Server-side auth state only: never a client-supplied header/cookie, never a negative flag."""
    if guards.negative_attr(n):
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
        return guards.verifier_call(project, module, n, _PROFILE)
    if isinstance(n, ast.Compare):  # 'uid' in session
        return (len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn)) and isinstance(n.left, ast.Constant)
                and isinstance(n.left.value, str) and bool(_SESSION_KEY.search(n.left.value))
                and dotted_name(n.comparators[0]) == "session")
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
        return False  # request.authorization is a client-supplied header: presence is not auth
    return False


def _auth_leaf(project, module: str, n: ast.AST) -> bool:
    if isinstance(n, (ast.Name, ast.Attribute)):
        d = dotted_name(n)
        if d:
            q = project.qualify(module, d)
            if d.split(".")[0] in _AUTH_ROOTS or q.startswith(_AUTH_PKGS):
                return True
    if isinstance(n, ast.Attribute) and n.attr == "authorization" and _is_request(n.value):
        return True
    return _credential_read(n)


def _bare_exit(s: ast.AST) -> bool:
    return isinstance(s, ast.Return) and (
        s.value is None or (isinstance(s.value, ast.Constant) and s.value.value is None))


_PROFILE = guards.Profile(
    scope_attr=_scope_attr,
    scope_nodes=lambda root: (n for n in ast.walk(root) if _scope_attr(n)),
    auth_leaf=_auth_leaf,
    server_leaf=_server_leaf,
    proceed=_bare_exit,
    verifier_prefixes=("flask_login.", "flask_jwt_extended."),
)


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


def _collect_hooks(project, reg, route_mods: dict) -> list:
    hooks: list = []

    def add(mod, fn, owner_dotted, attr, unconditional, sym=None, twice=False, at=None):
        if mod.is_test:
            return  # hooks in test modules never count
        sym = sym or Symbol(mod.name, f"{fn.name}@{fn.lineno}", "function", fn)
        sure, loose, lowered, switched = guards.reading(project, sym, _PROFILE)
        unread = not sure
        other = unread and not pyauth.body_denies(project, sym) and pyauth.may_deny(project, sym)
        silent = False
        if unread and not other and not pyauth.rests_on_unparsed(project, sym) \
                and not pyauth.optional_unread(project, sym) and not pyauth.optional_unread(project, sym, loose=True) \
                and not loose:
            if not lowered:
                return
            silent = True
        exempt = guards.Exempt(unresolved=True, twice=other) if unread \
            else guards.scan_exempt(project, mod.name, sym, _PROFILE)
        if twice:  # the name it is registered by stands for more than one function
            exempt.unresolved = exempt.twice = True
        register(mod, fn.name, fn.lineno, owner_dotted, attr, unconditional, exempt, lowered or exempt.twice, silent,
                 switched, at)

    def register(mod, name, line, owner_dotted, attr, unconditional, exempt, lowered=False, silent=False,
                 switched=False, at=None):
        if at is not None and object_doubt(project, mod.name, at, owner_dotted):
            exempt.unresolved = exempt.twice = lowered = True  # which object gets the hook is not known
        scope, key, owner = _hook_owner(project, reg, mod.name, owner_dotted, attr)
        confident = unconditional
        if owner is not None:
            roots = {owner[0]} | route_mods.get(owner, set())
            confident = confident and mod.name in guards.reachable(project, roots)
        hooks.append(_Hook(name, mod.pf.rel.replace("\\", "/"), line, scope, key, exempt, confident, lowered, silent,
                           switched))

    for mod in project.iter_modules(include_tests=True):
        top = {id(st) for st in mod.pf.tree.body}
        top_calls = {id(st.value) for st in mod.pf.tree.body if isinstance(st, ast.Expr)}
        for node in ast.walk(mod.pf.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for deco in parse_decorators(node):
                    owner, _, attr = deco.dotted.rpartition(".")
                    if owner and attr in _HOOK_ATTRS:
                        add(mod, node, owner, attr, id(node) in top, at=deco.node)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in _HOOK_ATTRS and len(node.args) == 1):
                owner, target = dotted_name(node.func.value), dotted_name(node.args[0])
                here = project.at(mod.name, node.args[0], target)
                sym = project.resolve(here, target, True) if target else None
                twice = bool(target) and project.ambiguous(here, target)
                if owner and sym is not None and sym.kind in ("function", "method"):
                    fsym = Symbol(sym.module, f"{sym.qualname}@{sym.node.lineno}", "function", sym.node)
                    if twice and not pyauth.body_denies(project, fsym) and pyauth.any_denies(project, here, target):
                        if not mod.is_test:
                            register(mod, target, node.lineno, owner, node.func.attr, id(node) in top_calls,
                                     guards.Exempt(unresolved=True, twice=True), at=node)
                        continue
                    add(project.module(sym.module.partition("#")[0]) or mod, sym.node, owner, node.func.attr,
                        id(node) in top_calls, fsym, twice, at=node)
                elif owner and target and not mod.is_test and project.unparsed_origin(here, target):
                    register(mod, target, node.lineno, owner, node.func.attr, id(node) in top_calls,
                             guards.Exempt(unresolved=True), at=node)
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


def _hook_effect(reg, hook: _Hook, route: Route, info: Optional[_RouteInfo]) -> str:
    """"yes": the hook certainly runs for this route; "no": certainly not; "maybe"."""
    scope = "maybe" if info and hook.key in info.doubt else \
        _scope_applies(reg, hook, info.chains if info else [(None,)])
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
    results += [guards.path_match(route.path, p) for p in ex.paths]
    results += [guards.prefix_match(route.path, p) for p in ex.path_prefixes]
    if "yes" in results:
        return "no"
    if ex.unresolved or "maybe" in results or scope == "maybe" or not hook.confident:
        return "maybe"
    return "yes"


def _bound_once(project, module: str, name: str):
    """The literal list a module binds to `name` once and only reads; else None."""
    cache = project.__dict__.setdefault("_bound_once", {})
    if (module, name) not in cache:
        cache[module, name] = _literal_bound(project, module, name)
    return cache[module, name]


def _literal_bound(project, module: str, name: str):
    sym = project.resolve(module, name)
    if sym is None or sym.kind != "assign":
        return None
    uses = []
    for where in {module, sym.module}:
        tree = project.module(where).pf.tree
        uses += [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id in (name, sym.qualname)
                 and not isinstance(n.ctx, ast.Load) or isinstance(n, ast.arg) and n.arg == name
                 or isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == name]
    return _literal_of(getattr(sym.node, "value", None)) if len(uses) == 1 else None


def _methods_hidden(node: ast.Call, via) -> bool:
    """The registration a wrapper stands for does not show which methods the route takes."""
    if via.methods_unknown or any(k.arg is None for k in node.keywords):
        return True
    expr = _kw_node(node, "methods")
    if expr is None or (isinstance(expr, ast.Constant) and expr.value is None):
        return False
    value = literal(expr)
    return not (isinstance(value, (list, tuple)) and all(isinstance(m, str) for m in value))


def _route_for(project, reg, mod, *, path, methods, sym, name, line, owner_key, snippet, info, infos,
               resource_view=False, methods_unknown=False, path_unknown=False,
               via_wrapper=False):
    """Build a Route; `sym` is the resolved handler (None when unresolved)."""
    meta: dict = {"kind": "http"}
    if via_wrapper:  # its login check is never confirmed: see `_review_wrapped`
        meta["via_wrapper"] = True
    if methods_unknown:  # `methods` is what could be seen: no rule may take it for all of them
        meta["methods_unknown"] = True
        meta["methods_seen"] = list(methods)
    if path_unknown:
        meta["path_unknown"] = True
    owner = reg.objs.get(owner_key)
    if resource_view:  # mounted by an Api or Namespace, which serialises what a Resource returns
        meta["resource_view"] = True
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
    # The objects (blueprints, Apis) and apps the route is mounted on (read by the CSRF rules).
    owners, apps, certain = [], [], True
    for chain in info.chains:
        owners += [list(k) for k in chain if list(k) not in owners]
        hits = [list(k) for k in chain if k in reg.objs and reg.objs[k].kind == "app"]
        certain = certain and bool(hits)
        apps += [k for k in hits if k not in apps]
    meta["flask_owners"] = owners
    meta["flask_apps"] = apps if certain else []
    if info.public:
        route.explicit_access = "PermitAll"
    infos[id(route)] = info
    if sym is not None:
        ref = handler_ref(project, sym)
        if ref is not None:
            meta["handler"] = ref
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
    app_index = AppIndex(project)
    routes: list[Route] = []
    wrapped = scan_registrars(project)
    listed_routes: dict = {}  # (path, methods, handler, owner) -> the route listed for it

    for mod in project.iter_modules(include_tests=True):
        tree = mod.pf.tree
        mock_names = mock_import_names(tree)
        found: list[tuple[int, int, Route]] = []

        def skip(owner_dotted: str) -> bool:
            # `@patch(...)` / `@mock.patch(...)` parse like a route decorator --
            # drop anything bound to unittest.mock. The FastAPI veto needs
            # positive proof the object is not Flask; unresolved stays claimed.
            base = owner_dotted.split(".", 1)[0]
            return base in mock_names or app_index.foreign(mod.name, owner_dotted, "flask")

        def add(route: Route) -> None:
            found.append((route.line, len(found), route))

        forwarding = wrapper_calls(tree)  # read without the scan, which may have failed

        def register_call(node, attr, owner_module, owner_dotted, line, via=None, leftover=False) -> None:
            """A direct `add_url_rule` / `add_resource` call, or the one a registrar call stands for.
            `leftover`: a registrar's own call, listed because not every use of the registrar was."""
            view_module = via.view_module if via is not None else mod.name
            owner_key = _key(project, owner_module, owner_dotted if via is None or via.owner_known else "?")
            prefixes = _prefixes(reg, owner_key) or [""]
            given = None
            unread_methods = False  # a direct `methods=` that is not a literal list
            if attr == "add_url_rule":
                rule = _literal_of(_arg_or_kw(node, 0, "rule"))
                subs = [rule if isinstance(rule, str) else "?"]
                sym, name = _view_target(project, view_module, _arg_or_kw(node, 2, "view_func"))
                given = _literal_of(_arg_or_kw(node, 99, "methods"))
                expr = _kw_node(node, "methods")
                if via is None and expr is not None and not (isinstance(expr, ast.Constant) and expr.value is None):
                    if isinstance(expr, ast.Name):
                        given = _bound_once(project, mod.name, expr.id)
                    unread_methods = not (isinstance(given, (list, tuple))
                                          and all(isinstance(m, str) for m in given))
            else:
                found_subs = [literal(a) for a in node.args[1:]]
                if via is None:
                    subs = [v for v in found_subs if isinstance(v, str)] or ["?"]
                else:  # every url the call hands on, read or not
                    subs = list(dict.fromkeys(v if isinstance(v, str) else "?" for v in found_subs)) or ["?"]
                sym, name = _view_target(project, view_module, node.args[0] if node.args else None)
            if leftover:
                sym = None  # its view is a parameter, not what the module calls by that name
            guard_module, decos = view_module, []
            hidden = via is not None and attr == "add_url_rule" and _methods_hidden(node, via)
            if sym is not None and sym.kind == "class":
                methods = _class_methods(project, sym)
                hidden = hidden and not _own_methods(project, sym)
            else:
                listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                methods = listed or ["GET"]
                if via is not None and _kw_node(node, "methods") is not None and not listed \
                        and not isinstance(given, (list, tuple)) \
                        and not (isinstance(_kw_node(node, "methods"), ast.Constant)):
                    methods = ["GET", "POST"]  # the wrapper's methods cannot be read
                if hidden:
                    methods = list(dict.fromkeys(["GET", "POST", *listed]))
                hidden = hidden or unread_methods
                if sym is not None and hasattr(sym.node, "decorator_list"):
                    guard_module = sym.module
                    decos = [d for d in parse_decorators(sym.node)
                                   if not (d.name in _ROUTE_DECORATOR_METHODS and "." in d.dotted)]
            if ctx is not None:
                ctx["route_mods"].setdefault(owner_key, set()).add(mod.name)
                if owner_module != mod.name:
                    ctx["route_mods"][owner_key].add(owner_module)
            if attr == "add_url_rule":
                explicit = _explicit_endpoint(_arg_or_kw(node, 1, "endpoint"))
                if explicit is None:
                    explicit = _as_view_name(project, view_module, _arg_or_kw(node, 2, "view_func"))
                base = explicit or name
            else:
                explicit = _explicit_endpoint(_kw_node(node, "endpoint"))
                base = explicit or name.lower()
            decided = [] if hidden else methods  # a dict of decorators cannot cover methods that are not known
            info = _make_info(project, reg, guard_module, owner_key, [d.node for d in decos],
                              [d.dotted for d in decos], sym, decided, base,
                              object_doubt(project, owner_module, node, owner_dotted)
                              if owner_dotted and (via is None or via.owner_known) else None)
            expr = _arg_or_kw(node, 2, "view_func") if attr == "add_url_rule" else (node.args or [None])[0]
            referred = _expr_dotted(expr) if expr is not None else None
            if referred and project.ambiguous(project.at(view_module, expr, referred), referred):
                info.guards[:] = pyauth.doubted(info.guards)
            view = _expr_dotted(expr) if sym is None and expr is not None else None
            if view and project.unparsed_origin(view_module, view):
                info.guards.append(pyauth.unread_guard(view))
            if owner_dotted and project.unparsed_origin(owner_module, owner_dotted):
                info.guards.append(pyauth.unread_guard(owner_dotted))
            unsure_path = via is not None and _path_unknown(reg, via, owner_key, info.chains)
            shown = owner_dotted or "?"
            for sub in subs:
                for prefix in prefixes:
                    path = _join(prefix, sub) if sub != "?" else sub
                    same = (path, tuple(methods), hidden, sym, owner_key)
                    if via is not None and not via.path_guess and sym is not None and same in listed_routes:
                        listed_routes[same].meta["via_wrapper"] = True  # registered twice: listed once
                        continue
                    listed_routes[same] = route = _route_for(
                        project, reg, mod, path=path, methods=list(methods), sym=sym, name=name,
                        line=line, owner_key=owner_key, info=info, infos=infos, resource_view=attr == "add_resource",
                        methods_unknown=hidden, path_unknown=unsure_path,
                        via_wrapper=via is not None or id(node) in forwarding,
                        snippet=f"{shown}.{attr}({sub!r}, {name})")
                    add(route)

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
                    owner_dotted = deco.dotted.rpartition(".")[0] or deco.dotted
                    if skip(owner_dotted):
                        continue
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
                        guard_exprs: list = []
                    else:
                        fixed = _ROUTE_DECORATOR_METHODS[deco.name]
                        given = deco.kwargs.get("methods")
                        listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                        methods = fixed or listed or ["GET"]
                        # Only decorators applied before the route registers (below it) guard the view.
                        pos = next(j for j, d in enumerate(decorators) if d is deco)
                        guard_exprs = [d.node for j, d in enumerate(decorators)
                                       if j > pos and id(d.node) not in route_nodes
                                       and not (d.name in _ROUTE_DECORATOR_METHODS and "." in d.dotted)]
                    ep_node = None
                    if isinstance(deco.node, ast.Call):
                        ep_node = next((kw.value for kw in deco.node.keywords if kw.arg == "endpoint"), None)
                    if ctx is not None:
                        ctx["route_mods"].setdefault(owner_key, set()).add(mod.name)
                    explicit = _explicit_endpoint(ep_node)
                    info = _make_info(project, reg, mod.name, owner_key, guard_exprs,
                                      [d.dotted for d in others], sym, methods,
                                      explicit if explicit is not None else node.name,
                                      object_doubt(project, mod.name, deco.node, owner_dotted))
                    if project.unparsed_origin(mod.name, owner_dotted):
                        info.guards.append(pyauth.unread_guard(owner_dotted))
                    kind_word = "class" if is_cls else "def"
                    for sub in subs:
                        for prefix in prefixes:
                            path = _join(prefix, sub) if sub != "?" else sub
                            add(_route_for(
                                project, reg, mod, path=path, methods=list(methods), sym=sym, name=node.name,
                                line=deco.node.lineno, owner_key=owner_key, info=info, infos=infos,
                                resource_view=is_cls and (owner is None or owner.kind in ("api", "namespace")),
                                snippet=f"@{deco.dotted}(...) {kind_word} {node.name}(...)"))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner_dotted = dotted_name(node.func.value)
                if attr not in DIRECT or not owner_dotted or skip(owner_dotted) or id(node) in wrapped.forwarders:
                    continue
                left = wrapped.leftover.get(id(node))
                register_call(node, attr, mod.name, owner_dotted, node.lineno, left, left is not None)

        for reg_call in wrapped.registrations.get(mod.name, ()):
            if reg_call.owner and app_index.foreign(reg_call.owner_module, reg_call.owner, "flask"):
                continue
            register_call(reg_call.call, reg_call.attr, reg_call.owner_module, reg_call.owner,
                          reg_call.site.lineno, reg_call)

        routes.extend(r for _, _, r in sorted(found, key=lambda t: (t[0], t[1])))
    return routes


def _review_wrapped(route: Route, own: list, globals_: list) -> None:
    """The one rule for a route a project helper registered: whether it needs a login is not known.
    The guards that were seen are a hint for the reader, never a verdict."""
    seen = [g.name for g in own if g.verdict == "protects"] + [s for v, s in globals_ if v == "protects"]
    # What the guards alone would say: for the rules that only ever add a finding on it, never to clear one.
    route.meta["auth_normal"] = route.meta["auth_state"]
    route.meta["auth_state"] = pyauth.UNKNOWN
    route.meta["auth_source"] = None
    route.meta["auth_unresolved"] = "registered through a project helper"
    route.meta["auth_seen"] = list(dict.fromkeys(seen))
    route.auth_decorators = []
    route.explicit_access = None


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
        seen_guards: list = []
        for route in routes:
            info = self._infos.get(id(route))
            globals_: list = []
            lowered = False
            if reg is not None:
                for hook in self._hooks:
                    effect = _hook_effect(reg, hook, route, info)
                    lowered = lowered or effect != "no" and (hook.lowered or info is not None and hook.key in info.doubt)
                    if hook.silent:
                        continue
                    if effect == "yes":
                        globals_.append(("protects", hook.source))
                    elif effect == "maybe":
                        globals_.append(("unknown", f"{hook.source}; scope or exemptions not statically resolvable"))
            if reg is not None:
                project = self._ctx["project"]
                mods = [project.module_for_rel(f) for f in (route.file, route.source_file) if f]
                globals_ += [("unknown", s) for s in guards.unread_sources(
                    project, {m.name for m in mods if m is not None}, _UNREAD_WIRING)]
            result = pyauth.decide(info.guards if info else [], globals_, lowered)
            pyauth.apply(route, result)
            seen_guards += result.guards
            if route.meta.get("via_wrapper"):  # last, so that nothing above can change it
                _review_wrapped(route, info.guards if info else [], globals_)
        return seen_guards

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        seen_guards = self._resolve_auth(routes)
        findings: list[Finding] = []
        findings += pyauth.missing_auth_findings(routes)
        project = self._ctx.get("project") or get_project(self.target_path)
        findings += pyauth.never_denies_findings(seen_guards, project)
        findings += route_findings(project, routes, self.framework)
        findings += framework_findings(project, routes, self.framework)
        # TODO: Flask-specific checks -- e.g. flag routes using
        # request.args/json values directly in raw SQL, or missing CSRF
        # protection on state-changing routes.
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        for hook in self._hooks:
            if hook.scope == "app" and not hook.silent:
                result.global_auth_source = (
                    hook.file, hook.line, f"@before_request '{hook.name}', which denies unauthenticated requests")
                break
        append_project_level(self, result)
        return result
