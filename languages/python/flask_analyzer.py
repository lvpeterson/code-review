"""Deep-dive analyzer for Flask targets.

Uses Python's stdlib `ast` module to parse real decorator/call nodes instead
of regex line-windows -- handles multi-line decorators, arbitrary decorator
order, and Flask 2.x shortcut decorators (@app.get/@app.post/...) for free.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Optional

from checks import auth as auth_checks
from checks import config as config_checks
from checks import idor as idor_checks
from core.base import BaseFrameworkAnalyzer
from core.bodyscan import extract_request_field_names
from core.fsutil import iter_files, read_text_safe
from core.models import Finding, Route, ScanResult
from core.paths import join_path_segments
from checks.py.callgraph import class_bases, find_method
from checks.py.owner import append_project_level
from checks.py.project import Symbol, get_project
from checks.py.surface import HTTP_METHODS, return_kind
from core.registry import register
from languages.python._app_index import build_app_object_index
from languages.python._ast_utils import (
    dotted_name,
    iter_functions,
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

# Decorators that plausibly indicate auth enforcement. Extend this list to
# match whatever this codebase actually uses (custom decorators,
# flask-login, flask-jwt-extended, etc).
KNOWN_AUTH_INDICATORS = {
    "login_required",
    "jwt_required",
    "auth_required",
    "permission_required",
    "roles_required",
}

# Textual markers inside a @before_request body that plausibly mean it's
# enforcing auth rather than e.g. opening a DB connection or logging. This
# is a presence check, not real behavioral analysis -- see
# checks/auth.py:apply_global_auth_note for why it stays that shallow.
_GLOBAL_AUTH_BODY_MARKERS = (
    "abort(401", "abort(403", "current_user.is_authenticated", "g.user",
    "unauthorized", "Unauthorized", *KNOWN_AUTH_INDICATORS,
)


def _detect_global_before_request_auth(target_path) -> tuple[str, int, str] | None:
    for py_file in iter_files(target_path, (".py",)):
        text = read_text_safe(py_file)
        tree = parse_source(text, str(py_file))
        if tree is None:
            continue
        lines = text.split("\n")

        for func in iter_functions(tree):
            if not any(d.name == "before_request" for d in parse_decorators(func)):
                continue
            start, end = source_range(func)
            body_text = "\n".join(lines[start - 1:end])
            if any(marker in body_text for marker in _GLOBAL_AUTH_BODY_MARKERS):
                relative_file = str(py_file.relative_to(target_path))
                return relative_file, func.lineno, f"@before_request '{func.name}', which appears to check auth"
    return None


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
        return _Obj("app")
    if last == "Blueprint":
        return _Obj("blueprint", _str_kw(call, "url_prefix") or "", api=pkg == "flask_smorest")
    if pkg not in _RESTFUL_PKGS:
        return None
    if last == "Api":
        parent = _arg_or_kw(call, 0, "app") or _arg_or_kw(call, 0, "blueprint")
        pname = dotted_name(parent) if parent is not None else None
        return _Obj("api", _str_kw(call, "prefix") or "", api=True,
                    parent=_key(project, module, pname) if pname else None)
    if last == "Namespace":
        name = _literal_of(_arg_or_kw(call, 0, "name"))
        path = _literal_of(_arg_or_kw(call, 2, "path"))
        if not isinstance(path, str) or not path:
            path = "/" + name if isinstance(name, str) else ""
        return _Obj("namespace", path, api=True)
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


def _route_for(project, reg, mod, *, path, methods, sym, name, line, owner_key, snippet, auth):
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
                  auth_decorators=auth, raw_snippet=snippet, meta=meta)
    if sym is not None:
        hmod = project.module(sym.module) or mod
        start, end = source_range(sym.node)
        body = "\n".join(hmod.pf.text.split("\n")[start - 1:end])
        route.source_file = hmod.pf.rel
        route.source_start_line, route.source_end_line = start, end
        route.extra_param_names = extract_request_field_names(body)
    return route


def _find_routes(target_path) -> list[Route]:
    project = get_project(target_path)
    reg = _collect(project)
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
                    if is_cls:
                        methods = _class_methods(project, sym)
                        auth: list[str] = []
                    else:
                        fixed = _ROUTE_DECORATOR_METHODS[deco.name]
                        given = deco.kwargs.get("methods")
                        listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                        methods = fixed or listed or ["GET"]
                        auth = [d.name for d in decorators if d not in route_decos]
                    kind_word = "class" if is_cls else "def"
                    for sub in subs:
                        for prefix in prefixes:
                            path = _join(prefix, sub) if sub != "?" else sub
                            add(_route_for(
                                project, reg, mod, path=path, methods=list(methods), sym=sym, name=node.name,
                                line=deco.node.lineno, owner_key=owner_key, auth=auth,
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
                auth = []
                if sym is not None and sym.kind == "class":
                    methods = _class_methods(project, sym)
                else:
                    listed = [m.upper() for m in given if isinstance(m, str)] if isinstance(given, (list, tuple)) else []
                    methods = listed or ["GET"]
                    if sym is not None:
                        auth = [d.name for d in parse_decorators(sym.node)
                                if d.name not in _ROUTE_DECORATOR_METHODS]
                for sub in subs:
                    for prefix in prefixes:
                        path = _join(prefix, sub) if sub != "?" else sub
                        add(_route_for(
                            project, reg, mod, path=path, methods=list(methods), sym=sym, name=name,
                            line=node.lineno, owner_key=owner_key, auth=auth,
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
    def find_routes(self) -> list[Route]:
        return _find_routes(self.target_path)

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        findings: list[Finding] = []
        findings += idor_checks.check_id_param_routes(routes)
        findings += auth_checks.check_missing_auth_indicator(routes, KNOWN_AUTH_INDICATORS)
        findings += _detect_debug_mode(self.target_path)
        # TODO: Flask-specific checks -- e.g. flag routes using
        # request.args/json values directly in raw SQL, or missing CSRF
        # protection on state-changing routes.
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        detected = _detect_global_before_request_auth(self.target_path)
        if detected:
            auth_checks.apply_global_auth_note(result, *detected)
        append_project_level(self, result)
        return result
