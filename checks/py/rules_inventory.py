"""API inventory.

  docs_exposed     -> PY-INV-001 (API documentation served to anyone)
  api_versions     -> PY-INV-002 (older API versions still mounted)
  debug_endpoints  -> PY-INV-003 (debug, IDE, introspection, metrics and health endpoints)
  django_admin     -> PY-INV-004 (admin on the default path)

Rules that read library mounts rather than routes run in every web framework analyzer; their
findings are marked as code findings so the merge keeps one copy.
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from checks.py import auth as pyauth
from checks.py import config_model as cm
from checks.py import entry as pyentry
from checks.py.callgraph import _dotted
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import any_api, app_modules, call_sites, py_finding
from checks.py.rules_config_web import _guard_value, _instance_sites
from checks.py.rules_flows import (_FUNC, _assigned, _chain, _class_attr, _kw, _method, _qual, _ref, dev_nodes,
                                   dev_route, drf_rates, skip_file)

_WEB = ("flask", "fastapi", "django")


def _make(rid: str, severity: str, title: str, text: str, file, line: int, *, review: bool = False,
          api=None, route=None, shared: bool = False):
    f = py_finding(rid, severity, title, text, str(file), line, route=route,
                   confidence="REVIEW" if review else None, api_surface=api)
    if shared:
        f._code_rule = True  # type: ignore[attr-defined]  # every analyzer emits it: merge keeps one
    return f


def _live_calls(project: PyProject) -> list:
    """(site, module) for every call that can run in production."""
    out = []
    cache: dict = {}
    for s in call_sites(project):
        mod = project.module(s.module)
        if mod is None or skip_file(mod.pf.rel.replace("\\", "/")):
            continue
        if s.module not in cache:
            cache[s.module] = dev_nodes(project, mod)
        if id(s.call) not in cache[s.module]:
            out.append((s, mod))
    return out


def _switch(project: PyProject, module: str, node) -> Optional[bool]:
    """Whether a flag expression is on in production; None when it cannot be read."""
    if _guard_value(project, module, node, cm.flask_apps(project) + cm.asgi_apps(project)) is False:
        return False
    v = cm.read_value(project, module, node)
    if v.state == "const":
        return bool(v.value)
    return False if v.state == "env" else None


def _setting(project: PyProject, name: str, default) -> Optional[bool]:
    """Truthiness of `settings.<name>` over every settings module; None when it cannot be told."""
    flags = set()
    for view in cm.django_settings(project):
        v = view.get(name)
        if v.state == "absent":
            flags.add(bool(default.value) if isinstance(default, ast.Constant) and view.complete else None)
        elif v.state == "env":
            flags.add(False if v.optional else None)
        else:
            flags.add(cm.truthy(v))
    return flags.pop() if len(flags) == 1 else None


def _flag(project: PyProject, module: str, node) -> Optional[bool]:
    """Whether a condition holds where nothing is configured: False for a flag that is off by
    default, None when it cannot be read."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        got = _flag(project, module, node.operand)
        return None if got is None else not got
    if isinstance(node, ast.BoolOp):
        got = [_flag(project, module, v) for v in node.values]
        decides = isinstance(node.op, ast.Or)
        if decides in got:
            return decides
        return None if None in got else not decides
    if _guard_value(project, module, node, cm.flask_apps(project) + cm.asgi_apps(project)) is False:
        return False
    if isinstance(node, ast.Attribute) and _qual(project, module, node).startswith("django.conf.settings."):
        return _setting(project, node.attr, None)
    if isinstance(node, ast.Call) and _dotted(node.func) == "getattr" and len(node.args) >= 2 \
            and _qual(project, module, node.args[0]) == "django.conf.settings" \
            and isinstance(node.args[1], ast.Constant):
        return _setting(project, str(node.args[1].value), node.args[2] if len(node.args) > 2 else None)
    v = cm.read_value(project, module, node)
    if v.state == "env":
        return False if v.optional else None
    return cm.truthy(v)


def _runs(project: PyProject, module: str, mod, call: ast.Call) -> Optional[bool]:
    """Whether the `if`s around `call` let it run by default."""
    got = []
    for n in ast.walk(mod.pf.tree):
        if not isinstance(n, (ast.If, ast.IfExp)):
            continue
        for branch, wanted in ((n.body, True), (n.orelse, False)):
            if any(x is call for st in (branch if isinstance(branch, list) else [branch]) for x in ast.walk(st)):
                value = _flag(project, module, n.test)
                got.append(None if value is None else value is wanted)
    if False in got:
        return False
    return None if None in got else True


# -- PY-INV-001 ---------------------------------------------------------------------------------

_DOC_ARGS = {"openapi_url": "/openapi.json", "docs_url": "/docs", "redoc_url": "/redoc"}


def _url_state(app, name: str) -> Optional[bool]:
    v = app.kwargs.get(name)
    if v is None or v.state == "absent":
        return True
    if v.state == "const":
        return bool(v.value)
    if v.state == "env":
        return False  # no default ships: unset is None, and a required variable is not flagged
    return None


def _fastapi_docs(project: PyProject, routes: list) -> list:
    out = []
    protected = any(r.meta.get("auth_state") == pyauth.PROTECTED or r.meta.get("auth_lowered") for r in routes)
    for app in cm.asgi_apps(project):
        if app.kind != "fastapi" or skip_file(app.file):
            continue
        schema = _url_state(app, "openapi_url")
        pages = [_url_state(app, n) for n in ("docs_url", "redoc_url")]
        if schema is False or pages == [False, False]:
            continue
        review = schema is None or True not in pages or not app.complete
        severity = "medium" if protected and not review else "low"
        v = app.kwargs.get("openapi_url") or app.kwargs.get("docs_url")
        file, line = (v.file, v.line) if v is not None and v.line else (app.file, app.line)
        out.append(_make("PY-INV-001", severity, "API documentation is served without authentication",
                         f"The FastAPI app `{app.name}` serves its OpenAPI schema and documentation pages to anyone"
                         + (", while some of its routes need authentication" if protected else "")
                         + ". Pass openapi_url=None in production, or serve the documentation behind authentication.",
                         file, line, review=review, api=any_api(routes)))
    return out


_AUTH_PERMS = frozenset({"IsAuthenticated", "IsAdminUser"})
_LOGIN_WRAPPERS = frozenset({"login_required", "staff_member_required", "permission_required"})


def _perm_status(items) -> Optional[bool]:
    """True: these permission classes need a user. False: open. None: cannot be told."""
    if not isinstance(items, (list, tuple)):
        return None
    leaves = [x.rsplit(".", 1)[-1] if isinstance(x, str) else "" for x in items]
    if any(x in _AUTH_PERMS and str(i).startswith("rest_framework.") for x, i in zip(leaves, items)):
        return True
    return False if all(str(i) == "rest_framework.permissions.AllowAny" for i in items) else None


def _perm_node(project: PyProject, module: str, node) -> Optional[bool]:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    return _perm_status([_qual(project, module, e) for e in node.elts])


def _default_perms(project: PyProject, setting: str, key: str) -> Optional[bool]:
    flags = []
    for view in cm.django_settings(project):
        v = view.get(setting)
        if v.state == "absent":
            flags.append(False if view.complete else None)
            continue
        conf = v.value if v.state == "const" else v.full
        if not isinstance(conf, dict):
            flags.append(None)
        else:
            flags.append(_perm_status(conf[key]) if key in conf else False)
    if flags and all(f is True for f in flags):
        return True
    return None if None in flags else False


def _wrapped_in_login(project: PyProject, module: str, mod, call: ast.Call) -> bool:
    return any(isinstance(n, ast.Call) and n is not call and len(n.args) == 1
               and any(x is call for x in ast.walk(n.args[0]))
               and _qual(project, module, n.func.func if isinstance(n.func, ast.Call) else n.func)
               .rsplit(".", 1)[-1] in _LOGIN_WRAPPERS
               for n in ast.walk(mod.pf.tree))


def _django_docs(project: PyProject, routes: list) -> list:
    out = []
    assigned = _assigned(project)
    yasg = {assigned.get(id(s.call)): s for s in call_sites(project)
            if s.qualified.startswith("drf_yasg.") and s.qualified.endswith("get_schema_view")}
    for s, mod in _live_calls(project):
        f = s.call.func
        if not isinstance(f, ast.Attribute):
            continue
        q = _qual(project, s.module, f.value)
        if f.attr == "as_view" and q.startswith("drf_spectacular.views."):
            node = _kw(s.call, "permission_classes")
            state = (_perm_node(project, s.module, node) if node is not None
                     else _default_perms(project, "SPECTACULAR_SETTINGS", "SERVE_PERMISSIONS"))
            name = "drf-spectacular"
        elif f.attr in ("with_ui", "without_ui") and _ref(project, s.module, f.value) in yasg:
            view = yasg[_ref(project, s.module, f.value)]
            node = _kw(view.call, "permission_classes")
            state = (_perm_node(project, view.module, node) if node is not None
                     else _default_perms(project, "REST_FRAMEWORK", "DEFAULT_PERMISSION_CLASSES"))
            name = "drf-yasg"
        else:
            continue
        runs = _runs(project, s.module, mod, s.call)
        if state is True or runs is False or _wrapped_in_login(project, s.module, mod, s.call):
            continue
        out.append(_docs_finding(name, mod.pf.rel, s.call.lineno, state is None or runs is None, routes))
    return out


def _docs_finding(name: str, file, line: int, review: bool, routes: list):
    return _make("PY-INV-001", "low" if review else "medium", "API documentation is served without authentication",
                 f"This {name} documentation endpoint "
                 + ("could not be confirmed to need authentication." if review else "needs no authentication.")
                 + " Require an authenticated (staff) user, or do not mount it in production.",
                 file, line, review=review, api=any_api(routes))


def _flask_guarded(project: PyProject) -> bool:
    """An app-wide before_request hook denies some requests, so it may cover the docs."""
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, _FUNC) and any(
                    isinstance(d, ast.Attribute) and d.attr in ("before_request", "before_app_request")
                    for d in n.decorator_list):
                if pyauth.body_denies(project, Symbol(mod.name, n.name, "function", n)):
                    return True
    return False


def _flask_docs(project: PyProject, routes: list) -> list:
    out = []
    guarded = None
    found = []
    for s, mod in _live_calls(project):
        if s.qualified in ("flasgger.Swagger", "flasgger.base.Swagger"):
            runs = _runs(project, s.module, mod, s.call)
            if runs is not False:
                found.append(("flasgger", mod.pf.rel, s.call.lineno,
                              runs is None or _kw(s.call, "decorators") is not None))
    for s, opts, splat, _app in _instance_sites(project, "flask_restx.Api"):
        mod = project.module(s.module)
        if mod is None or skip_file(mod.pf.rel.replace("\\", "/")) or id(s.call) in dev_nodes(project, mod):
            continue
        runs = _runs(project, s.module, mod, s.call)
        if runs is False:
            continue
        review = splat or runs is None
        if "doc" in opts:
            v = cm.read_value(project, *opts["doc"])
            if v.state == "const" and v.value in (False, None, ""):
                continue
            review = review or v.state != "const"
        found.append(("flask-restx", mod.pf.rel, s.call.lineno, review))
    for name, file, line, review in found:
        guarded = _flask_guarded(project) if guarded is None else guarded
        out.append(_docs_finding(name, file, line, review or guarded, routes))
    return out


def docs_exposed(project: PyProject, routes: list, framework: str) -> list:
    if framework == "fastapi":
        return _fastapi_docs(project, routes)
    if framework == "django":
        return _django_docs(project, routes)
    return _flask_docs(project, routes) if framework == "flask" else []


# -- PY-INV-002 ---------------------------------------------------------------------------------

_VERSION = re.compile(r"^v(\d+)$", re.I)
_PARAM = re.compile(r"^(\{.*\}|<.*>|:.*|\(.*\))$")
_RANK = {pyauth.PROTECTED: 2, pyauth.UNKNOWN: 1, pyauth.UNPROTECTED: 0}


def _segments(path: str) -> list:
    return [s for s in str(path).strip("^$").split("/") if s]


def _auth(route) -> str:
    if route.explicit_access:
        return pyauth.UNPROTECTED
    return route.meta.get("auth_state") or pyauth.UNKNOWN


def _newer_rank(route) -> int:
    """A newer version whose check is no longer proven still has one to compare the older with."""
    return _RANK[pyauth.PROTECTED if route.meta.get("auth_lowered") else _auth(route)]


def _versioned(project: PyProject, routes: list) -> dict:
    """{version: [(resource, route)]} in route order."""
    out: dict = {}
    for r in routes:
        if r.meta.get("kind") == "static" or dev_route(project, r):
            continue
        segs = _segments(r.path)
        for i, s in enumerate(segs):
            m = _VERSION.match(s)
            if m:
                resource = "/".join("{}" if _PARAM.match(x) else x for x in segs[i + 1:])
                out.setdefault(int(m.group(1)), []).append((resource, r))
                break
    return out


def _route_versions(project: PyProject, routes: list) -> list:
    groups = _versioned(project, routes)
    if len(groups) < 2:
        return []
    newest = max(groups)
    out = []
    for version in sorted(groups)[:-1]:
        weaker = []
        for resource, r in groups[version]:
            newer = [o for v, rows in groups.items() if v > version for res, o in rows if res == resource]
            if not r.meta.get("methods_unknown"):     # hidden methods may be any: compare with every newer one
                newer = [o for o in newer
                         if o.meta.get("methods_unknown") or set(o.methods) & set(r.methods)] or newer
            if newer and _RANK[_auth(r)] < max(_newer_rank(o) for o in newer):
                weaker.append(r.path)
        old = sorted({_auth(r) for _res, r in groups[version]})
        new = sorted({_auth(r) for _res, r in groups[newest]})
        note = (f"These routes have weaker authentication than the newer version: {', '.join(weaker[:5])}."
                if weaker else
                "Authentication states match the newer version." if old == new else
                f"Authentication states differ from the newer version ({', '.join(old)} against {', '.join(new)}).")
        first = groups[version][0][1]
        out.append(_make("PY-INV-002", "medium" if weaker else "low", f"Older API version v{version} is still mounted",
                         f"Version v{version} is served next to v{newest}. {note} Confirm it is meant to stay live "
                         "and has the same controls, or remove it.", first.file, first.line, review=True,
                         route=first, api=first.meta.get("api_surface")))
    return out


def _drf_versions(project: PyProject, routes: list) -> list:
    out: list = []
    views = cm.django_settings(project)
    any_allowed = False
    for view, (conf, _readable) in zip(views, drf_rates(project)):
        if not conf:
            continue
        allowed = conf.get("ALLOWED_VERSIONS")
        any_allowed = any_allowed or bool(allowed)
        if isinstance(allowed, (list, tuple, set)) and len(allowed) > 1:
            text = f"DRF accepts several API versions ({', '.join(str(x) for x in list(allowed)[:6])})."
        elif allowed is not None and not isinstance(allowed, (list, tuple, set)):
            text = "DRF ALLOWED_VERSIONS could not be read."
        elif not allowed and conf.get("DEFAULT_VERSIONING_CLASS") is not None:
            text = "DRF versioning is on with no ALLOWED_VERSIONS, so any version the client names is accepted."
        else:
            continue
        v = view.get("REST_FRAMEWORK")
        out.append(_make("PY-INV-002", "low", "Several API versions are accepted",
                         text + " Confirm the older versions are meant to stay live and have the same controls.",
                         v.file or view.file, v.line or 1, review=True, api=any_api(routes)))
    if not any_allowed:
        for mod in app_modules(project):
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.ClassDef) and not skip_file(mod.pf.rel.replace("\\", "/")):
                    for st in n.body:
                        if isinstance(st, ast.Assign) and any(_dotted(t) == "versioning_class" for t in st.targets) \
                                and not (isinstance(st.value, ast.Constant) and st.value.value is None):
                            out.append(_make("PY-INV-002", "low", "Several API versions are accepted",
                                             "This view is versioned and no ALLOWED_VERSIONS is set, so any version "
                                             "the client names is accepted.", mod.pf.rel, st.lineno, review=True,
                                             api=any_api(routes)))
    return out


def api_versions(project: PyProject, routes: list, framework: str) -> list:
    if framework not in _WEB:
        return []
    out = _route_versions(project, routes)
    return out + _drf_versions(project, routes) if framework == "django" else out


# -- PY-INV-003: GraphQL ------------------------------------------------------------------------

_STRAWBERRY = ("strawberry.flask.views.GraphQLView", "strawberry.flask.views.AsyncGraphQLView",
               "strawberry.django.views.GraphQLView", "strawberry.django.views.AsyncGraphQLView",
               "strawberry.fastapi.GraphQLRouter", "strawberry.asgi.GraphQL")
_ARIADNE = ("ariadne.asgi.GraphQL", "ariadne.wsgi.GraphQL")
# library -> the IDE is served unless it is turned off
_GQL = {**{n: True for n in _STRAWBERRY + _ARIADNE + ("starlette.graphql.GraphQLApp",)},
        **{n: False for n in ("graphene_django.views.GraphQLView", "graphene_django.views.AsyncGraphQLView",
                              "flask_graphql.GraphQLView", "graphql_server.flask.GraphQLView",
                              "graphql_server.flask.views.GraphQLView", "starlette_graphene3.GraphQLApp")}}
_NO_INTROSPECTION = frozenset({"NoSchemaIntrospectionCustomRule", "DisableIntrospection"})


def _gql_target(project: PyProject, site) -> tuple:
    """(library name, project subclass or None) of a call that builds a GraphQL view."""
    f = site.call.func
    cls = f.value if isinstance(f, ast.Attribute) and f.attr == "as_view" else f
    q = _qual(project, site.module, cls)
    if q in _GQL:
        return q, None
    sym = project.resolve(site.module, _dotted(cls)) if _dotted(cls) else None
    if sym is not None and sym.kind == "class":
        for c in _chain(project, sym):
            for b in c.node.bases:
                if _qual(project, c.module, b) in _GQL:
                    return _qual(project, c.module, b), sym
    return "", None


def _disables(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """The list (or call) certainly carries a rule that turns introspection off."""
    if node is None or depth > 4:
        return False
    if isinstance(node, (ast.List, ast.Tuple)):
        return any(_disables(project, module, e, depth + 1) for e in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _disables(project, module, node.left, depth + 1) or _disables(project, module, node.right, depth + 1)
    if isinstance(node, ast.IfExp):
        return _disables(project, module, node.body, depth + 1) and _disables(project, module, node.orelse, depth + 1)
    if isinstance(node, ast.Call):
        if _dotted(node.func).rsplit(".", 1)[-1] in _NO_INTROSPECTION:
            return True
        return _dotted(node.func).rsplit(".", 1)[-1] == "AddValidationRules" and \
            any(_disables(project, module, a, depth + 1) for a in node.args)
    d = _dotted(node)
    if d.rsplit(".", 1)[-1] in _NO_INTROSPECTION:
        return True
    sym = project.resolve(module, d) if d else None
    value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
    return value is not None and _disables(project, sym.module, value, depth + 1)


def _graphql(project: PyProject, routes: list) -> list:
    out = []
    for s, mod in _live_calls(project):
        name, sub = _gql_target(project, s)
        if not name:
            continue

        def arg(key, name_=sub, site=s):
            node = _kw(site.call, key)
            if node is not None:
                return site.module, node
            got = _class_attr(project, name_, key) if name_ is not None else None
            return (got[0].module, got[1]) if got else None

        ide: Optional[bool] = _GQL[name]
        if name in _ARIADNE:
            got = arg("explorer")
            if got:
                off = isinstance(got[1], ast.Call) and _dotted(got[1].func).endswith("ExplorerHttp405")
                ide = False if off else True
        else:
            flags = []
            for key in ("graphiql", "graphql_ide"):
                got = arg(key)
                if got:
                    flags.append(_switch(project, *got))
            if flags:
                ide = False if False in flags else (None if None in flags else True)
        rel = mod.pf.rel
        if ide is not False:
            out.append(_make("PY-INV-003", "low" if ide is None else "medium", "GraphQL IDE is served",
                             "This GraphQL view serves an in-browser IDE (GraphiQL or an explorer). Turn it off "
                             "in production.", rel, s.call.lineno, review=ide is None, api=any_api(routes),
                             shared=True))
        got = arg("introspection") if name in _ARIADNE else None
        off = got is not None and _switch(project, *got) is False
        for key in ("validation_rules", "middleware"):
            got = arg(key)
            off = off or bool(got and _disables(project, *got))
        if name in _STRAWBERRY:
            got = arg("schema") or ((s.module, s.call.args[0]) if s.call.args else None)
            sym = project.resolve(got[0], _dotted(got[1])) if got and _dotted(got[1]) else None
            value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
            if isinstance(value, ast.Call):
                off = off or _disables(project, sym.module, _kw(value, "extensions"))
        if not off:
            out.append(_make("PY-INV-003", "low", "GraphQL introspection is not disabled",
                             "A GraphQL view is mounted and nothing seen disables introspection, so the whole "
                             "schema can be read. Disable it in production or require authentication.",
                             rel, s.call.lineno, review=True, api=any_api(routes), shared=True))
    return out


# -- PY-INV-003: toolbars, routes, metrics, health ----------------------------------------------

_TOOLBARS = ("debug_toolbar.urls", "silk.urls")
_DEBUG_SEGMENTS = frozenset({"debug", "_debug", "console", "__debug__"})
_HEALTH_SEGMENTS = frozenset({"health", "healthz", "healthcheck", "health_check", "health-check", "livez",
                              "readyz", "liveness", "readiness", "status"})
_DETAIL_KEYS = frozenset({"version", "environment", "env", "debug", "settings", "config"})


def _mounts(project: PyProject, routes: list) -> list:
    out = []
    for s, mod in _live_calls(project):
        f, call = s.call.func, s.call
        if s.qualified.rsplit(".", 1)[-1] == "include" and call.args:
            node = call.args[0].elts[0] if isinstance(call.args[0], ast.Tuple) and call.args[0].elts else call.args[0]
            target = node.value if isinstance(node, ast.Constant) else _qual(project, s.module, node)
            if target in _TOOLBARS:
                out.append(_make("PY-INV-003", "medium", "Debug toolbar or profiler is mounted outside DEBUG",
                                 f"`{target}` is in the URL configuration without an `if settings.DEBUG:` guard, "
                                 "so requests, queries and settings may be visible in production.",
                                 mod.pf.rel, call.lineno, api=any_api(routes), shared=True))
            elif target == "django_prometheus.urls":
                out.append(_metrics(mod.pf.rel, call.lineno, routes))
        elif (isinstance(f, ast.Attribute) and f.attr == "expose" and _instrumentator(project, s.module, f.value)) \
                or s.qualified.startswith("prometheus_flask_exporter.") and s.qualified.endswith("Metrics") \
                or s.qualified in ("prometheus_client.make_asgi_app", "prometheus_client.make_wsgi_app"):
            out.append(_metrics(mod.pf.rel, call.lineno, routes))
    return out


def _instrumentator(project: PyProject, module: str, node) -> bool:
    """`node` is (a chain on, or a name bound to) a prometheus Instrumentator."""
    if isinstance(node, ast.Name):
        sym = project.resolve(module, node.id)
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if value is None:
            return False
        module, node = sym.module, value
    return any(isinstance(n, ast.Call)
               and _qual(project, module, n.func).startswith("prometheus_fastapi_instrumentator.")
               for n in ast.walk(node))


def _metrics(file, line: int, routes: list):
    return _make("PY-INV-003", "low", "Metrics endpoint may be reachable without authentication",
                 "A metrics exporter is mounted and nothing seen limits who can read it.", file, line,
                 review=True, api=any_api(routes), shared=True)


def _detail_expr(project: PyProject, module: str, node, names: set) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in names:
            return True
        if isinstance(n, (ast.Name, ast.Attribute)):
            q = _qual(project, module, n)
            if q in ("os.environ", "sys.version", "sys.version_info") or q.startswith("django.conf.settings.") \
                    or q.rsplit(".", 1)[-1] == "__version__" or (isinstance(n, ast.Attribute) and n.attr == "config"
                                                                 and _dotted(n.value).endswith(("app", "current_app"))):
                return True
        if isinstance(n, ast.Call):
            q = _qual(project, module, n.func)
            if q == "os.getenv" or q.startswith("platform."):
                return True
            if any(k.arg in _DETAIL_KEYS for k in n.keywords) and _dotted(n.func).rsplit(".", 1)[-1] in (
                    "jsonify", "dict", "JsonResponse", "JSONResponse"):
                return True
        if isinstance(n, ast.Dict) and any(isinstance(k, ast.Constant) and k.value in _DETAIL_KEYS for k in n.keys):
            return True
    return False


def _returns_details(project: PyProject, route) -> bool:
    for fn in pyentry.handler_functions(project, route):
        names: set = set()
        assigns = sorted((n for n in ast.walk(fn.node) if isinstance(n, ast.Assign)), key=lambda n: n.lineno)
        for n in assigns:
            if _detail_expr(project, fn.module, n.value, names):
                for t in n.targets:
                    names |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
        if any(isinstance(n, ast.Return) and n.value is not None
               and _detail_expr(project, fn.module, n.value, names) for n in ast.walk(fn.node)):
            return True
    return False


def _debug_routes(project: PyProject, routes: list) -> list:
    out = []
    for r in routes:
        state = _auth(r)
        if state == pyauth.PROTECTED or r.meta.get("kind") == "static" or dev_route(project, r):
            continue
        segs = [s.lower() for s in _segments(r.path)]
        if set(segs) & _DEBUG_SEGMENTS:
            severity, title, what = "medium", "Debug endpoint without authentication", "looks like a debug endpoint"
        elif segs and segs[-1] == "metrics":
            severity, title, what = "low", "Metrics endpoint without authentication", "exposes metrics"
        elif set(segs) & _HEALTH_SEGMENTS and _returns_details(project, r):
            severity, title, what = ("low", "Health endpoint returns internal details",
                                     "is a health check that returns environment, settings or version details")
        else:
            continue
        review = state == pyauth.UNKNOWN
        out.append(_make("PY-INV-003", "low" if review else severity, title,
                         f"Route {r.path} {what} and "
                         + ("authentication could not be confirmed." if review else "needs no authentication.")
                         + " Remove it, require authentication, or restrict it to internal networks.",
                         r.file, r.line, review=review, route=r, api=r.meta.get("api_surface")))
    return out


def debug_endpoints(project: PyProject, routes: list, framework: str) -> list:
    if framework not in _WEB:
        return []
    return _debug_routes(project, routes) + _mounts(project, routes) + _graphql(project, routes)


# -- PY-INV-004 ---------------------------------------------------------------------------------

_OTP_SITES = frozenset({"django_otp.admin.OTPAdminSite", "two_factor.admin.AdminSiteOTPRequired"})
_DEFAULT_CHECKS = frozenset({"is_active", "is_staff", "has_permission"})


def _site_class(project: PyProject, module: str, node) -> tuple:
    """(is an admin site, [(module, class expression)] that define what it is)."""
    q = _qual(project, module, node)
    if q in ("django.contrib.admin.site", "django.contrib.admin.sites.site"):
        classes = []
        for mod in app_modules(project):
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.Assign):
                    for t in n.targets:
                        if isinstance(t, ast.Attribute) and t.attr == "__class__" \
                                and _qual(project, mod.name, t.value) == q:
                            classes.append((mod.name, n.value))
                elif isinstance(n, ast.ClassDef) and any(
                        _qual(project, mod.name, b).endswith("AdminConfig") for b in n.bases):
                    for st in n.body:
                        if isinstance(st, ast.Assign) and any(_dotted(t) == "default_site" for t in st.targets) \
                                and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                            owner, _, leaf = st.value.value.rpartition(".")
                            if project.module(owner) is not None:
                                classes.append((project.module(owner).name, ast.Name(id=leaf)))
        return True, classes
    sym = project.resolve(module, _dotted(node)) if _dotted(node) else None
    value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
    if isinstance(value, ast.Call):
        cq = _qual(project, sym.module, value.func)
        cls = project.resolve(sym.module, _dotted(value.func)) if _dotted(value.func) else None
        if cq in _OTP_SITES or cq.endswith("AdminSite") or (cls is not None and cls.kind == "class" and any(
                _qual(project, c.module, b).endswith("AdminSite") for c in _chain(project, cls) for b in c.node.bases)):
            return True, [(sym.module, value.func)]
    return False, []


def _stricter(expr) -> bool:
    """A conjunction with at least one check beyond Django's own staff test."""
    if isinstance(expr, ast.Constant):
        return expr.value is False
    if not isinstance(expr, ast.BoolOp) or not isinstance(expr.op, ast.And):
        return False

    def default(v) -> bool:
        node = v.func if isinstance(v, ast.Call) else v
        return isinstance(node, ast.Attribute) and node.attr in _DEFAULT_CHECKS

    return any(default(v) for v in expr.values) and any(
        not default(v) and not isinstance(v, ast.Constant) for v in expr.values)


def _site_protected(project: PyProject, classes: list) -> bool:
    flags = []
    for module, node in classes:
        if _qual(project, module, node) in _OTP_SITES:
            flags.append(True)
            continue
        cls = project.resolve(module, _dotted(node))
        got = _method(project, cls, "has_permission") if cls is not None and cls.kind == "class" else None
        returns = [n.value for n in ast.walk(got[1]) if isinstance(n, ast.Return)] if got else []
        flags.append(any(_qual(project, c.module, b) in _OTP_SITES
                         for c in (_chain(project, cls) if cls is not None and cls.kind == "class" else [])
                         for b in c.node.bases)
                     or bool(returns) and all(v is not None and _stricter(v) for v in returns))
    return bool(flags) and all(flags)


def _ip_middleware(project: PyProject, path: str) -> Optional[bool]:
    """True: the middleware denies admin requests by client address. None: maybe."""
    if path.startswith("admin_ip_restrictor."):
        return None
    owner, _, leaf = path.rpartition(".")
    mod = project.module(owner)
    sym = project.symbols(mod.name).get(leaf) if mod is not None else None
    if sym is None:
        return None if re.search(r"(?i)ip_?(allow|white|restrict|filter)", path) else False
    nodes = [n for c in (_chain(project, sym) if sym.kind == "class" else [sym]) for n in ast.walk(c.node)]
    strings = [n.value for n in nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    if "REMOTE_ADDR" not in strings:  # X-Forwarded-For alone is chosen by the client
        return False
    denies = any(isinstance(n, ast.Name) and n.id in ("PermissionDenied", "Http404", "HttpResponseForbidden",
                                                      "HttpResponseNotFound") for n in nodes) \
        or any(isinstance(n, ast.keyword) and n.arg == "status" and isinstance(n.value, ast.Constant)
               and n.value.value in (403, 404) for n in nodes)
    if not denies:
        return False
    if not any(isinstance(n, ast.Attribute) and n.attr in ("path", "path_info") for n in nodes):
        return True
    if any("admin" in s.lower().split("/") for s in strings):
        return True
    return False if any(s.startswith("/") for s in strings) else None


def _admin_status(project: PyProject) -> int:
    """0: nothing extra; 1: something that may protect it; 2: protected for every settings module."""
    flags = []
    for view in cm.django_settings(project):
        mw = view.get("MIDDLEWARE")
        apps = view.get("INSTALLED_APPS")
        best = 0
        for item in mw.value if isinstance(mw.value, (list, tuple)) else []:
            got = _ip_middleware(project, item) if isinstance(item, str) else None
            best = max(best, 2 if got else (1 if got is None else 0))
        installed = [x.split(".")[0] for x in (apps.value if isinstance(apps.value, (list, tuple)) else [])
                     if isinstance(x, str)]
        if set(installed) & {"django_otp", "admin_honeypot"} or mw.state == "unknown" or apps.state == "unknown":
            best = max(best, 1)
        flags.append(best)
    return min(flags, default=0)


def django_admin(project: PyProject, routes: list, framework: str) -> list:
    if framework != "django":
        return []
    out = []
    for s, mod in _live_calls(project):
        call = s.call
        if _dotted(call.func).rsplit(".", 1)[-1] not in ("path", "re_path", "url") or len(call.args) < 2:
            continue
        view = call.args[1]
        if isinstance(view, ast.Call) and _dotted(view.func).rsplit(".", 1)[-1] == "include" and view.args:
            view = view.args[0]
        if not (isinstance(view, ast.Attribute) and view.attr == "urls"):
            continue
        is_site, classes = _site_class(project, s.module, view.value)
        if not is_site:
            continue
        v = cm.read_value(project, s.module, call.args[0])
        if v.state == "env" or (v.state == "const" and str(v.value).lstrip("^/").rstrip("$") != "admin/"):
            continue
        status = _admin_status(project)
        if status == 2 or _site_protected(project, classes):
            continue
        review = v.state != "const" or status == 1
        out.append(_make("PY-INV-004", "low", "Django admin on the default path without extra protection",
                         "The admin is mounted at `admin/` "
                         + ("and whether something else protects it could not be confirmed. " if review else
                            "with only Django's staff password check. ")
                         + "Add a second factor, restrict it by network, or tighten AdminSite.has_permission.",
                         mod.pf.rel, call.lineno, review=review, api=any_api(routes)))
    return out
