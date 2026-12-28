"""CSRF (AUTH-003) for Django, DRF and Flask: framework rules `django_csrf` and `flask_csrf`.

A route is cleared only on evidence that covers it: every effective authentication class is a
header-token class, the app of the route has CSRF protection, or the handler itself gates on a
CSRF-validating call. What cannot be read is REVIEW (severity low).
"""
from __future__ import annotations

import ast
import re
from typing import Iterator, Optional

from checks.py import auth as pyauth
from checks.py import config_model as cm
from checks.py import env as pyenv
from checks.py import templates
from checks.py.callgraph import callees, class_bases, enclosing_class, resolve_call
from checks.py.entry import handler_functions, handler_symbol
from checks.py.registrars import scan as scan_registrars
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import any_api, app_modules, call_sites, py_finding
from checks.py.parse import quiet_parse
from core.fsutil import read_text_safe

_ID = "AUTH-003"
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _dotted(node) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def _mutating(route) -> bool:
    return bool(route.meta.get("methods_unknown")) or bool(_MUTATING & {m.upper() for m in route.methods})


def _anchor(route) -> tuple:
    if route.source_file and route.source_start_line:
        return route.source_file, route.source_start_line
    return route.file, route.line


def _finding(review: bool, title: str, desc: str, file, line: int, route=None, api=None,
             severity: str = "medium", review_severity: str = "low"):
    if route is not None:
        api = any_api([route])
    return py_finding(_ID, review_severity if review else severity, title, desc, file, line, route=route,
                      confidence="REVIEW" if review else None, api_surface=api)


def _test_route(route) -> bool:
    return pyenv.is_test_file(str(route.file).replace("\\", "/"))


# == Django ============================================================================================

_EXEMPT = "django.views.decorators.csrf.csrf_exempt"
_CSRF_MW = "django.middleware.csrf.CsrfViewMiddleware"
_DRF_AUTH = "rest_framework.authentication."
# header-token classes of the libraries that define them
_TOKEN = frozenset({"TokenAuthentication", "JWTAuthentication", "JWTStatelessUserAuthentication",
                    "OAuth2Authentication"})
_TOKEN_PKGS = ("rest_framework.", "rest_framework_simplejwt.", "oauth2_provider.", "knox.")
_COOKIE = frozenset({"SessionAuthentication", "BasicAuthentication", "RemoteUserAuthentication"})
_HEADER_HOOKS = frozenset({"authenticate", "get_header", "get_raw_token", "get_authorization_header"})


def _is_exempt_name(project: PyProject, module: str, dotted: str, depth: int = 0) -> bool:
    """True when `dotted` (a decorator or wrapper of `module`) exempts a view from CSRF."""
    q = project.qualify(module, dotted)
    sym = project.resolve(module, dotted)
    if sym is None or sym.kind not in ("function", "method"):
        return q == _EXEMPT or _last(q) == "csrf_exempt"
    if depth > 2:
        return False
    for n in ast.walk(sym.node):
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = _dotted(n)
            if d and project.qualify(sym.module, d) == _EXEMPT:
                return True
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Attribute) and t.attr == "csrf_exempt"
                                             for t in n.targets):
            return True
    return False


def _exempt_expr(project: PyProject, module: str, node) -> bool:
    """A decorator or wrapping expression: `csrf_exempt`, `[csrf_exempt, ...]`,
    `method_decorator(csrf_exempt)`, or a call chain that contains it."""
    if isinstance(node, (ast.List, ast.Tuple)):
        return any(_exempt_expr(project, module, e) for e in node.elts)
    if isinstance(node, ast.Call):
        if _last(_dotted(node.func)) == "method_decorator":
            return bool(node.args) and _exempt_expr(project, module, node.args[0])
        return _exempt_expr(project, module, node.func) or any(_exempt_expr(project, module, a) for a in node.args)
    d = _dotted(node)
    return bool(d) and _is_exempt_name(project, module, d)


def _wraps_exempt(project: PyProject, module: str, value) -> bool:
    """`csrf_exempt(view)` and nestings such as `never_cache(csrf_exempt(View.as_view()))`."""
    while isinstance(value, ast.Call):
        d = _dotted(value.func)
        if d and value.args and _is_exempt_name(project, module, d):
            return True
        if isinstance(value.func, ast.Call) and _exempt_expr(project, module, value.func):
            return True
        value = value.args[0] if len(value.args) == 1 else None
    return False


def _rebound_exempt(project: PyProject, module: str, name: str) -> bool:
    """A module-level `name = csrf_exempt(...)` or `name.csrf_exempt = True`."""
    mod = project.module(module)
    if mod is None:
        return False
    for n in ast.walk(mod.pf.tree):
        if not isinstance(n, ast.Assign):
            continue
        for t in n.targets:
            if isinstance(t, ast.Name) and t.id == name and _wraps_exempt(project, module, n.value):
                return True
            if isinstance(t, ast.Attribute) and t.attr == "csrf_exempt" and _dotted(t.value) == name \
                    and not (isinstance(n.value, ast.Constant) and not n.value.value):
                return True
    return False


def _view_class(project: PyProject, route) -> Optional[Symbol]:
    ref = route.meta.get("view_class")
    if ref:
        sym = project.symbols(ref[0]).get(ref[1])
        if sym is not None and sym.kind == "class":
            return sym
    sym = handler_symbol(project, route)
    if sym is None:
        return None
    if sym.kind == "class":
        return sym
    return enclosing_class(project, sym) if sym.kind == "method" else None


def _class_exempt(project: PyProject, cls: Symbol) -> bool:
    """csrf_exempt on the class or its `dispatch`, up to the first class that defines `dispatch`;
    a library CsrfExemptMixin (django-braces) anywhere in the bases."""
    if any(n[0] == "e" and _last(n[1]) == "CsrfExemptMixin" for n in _mro(project, cls)):
        return True
    for c in [cls, *class_bases(project, cls)]:
        if not isinstance(c.node, ast.ClassDef):
            continue
        for d in c.node.decorator_list:
            if isinstance(d, ast.Call) and _last(_dotted(d.func)) == "method_decorator":
                name = next((k.value for k in d.keywords if k.arg == "name"), d.args[1] if len(d.args) > 1 else None)
                if not (isinstance(name, ast.Constant) and name.value != "dispatch") and _exempt_expr(project, c.module, d):
                    return True
            elif _exempt_expr(project, c.module, d):
                return True
        for st in c.node.body:
            if isinstance(st, _FUNCS) and st.name == "dispatch":
                return any(_exempt_expr(project, c.module, d) for d in st.decorator_list)
    return False


def _exemption(project: PyProject, route) -> Optional[tuple]:
    """(file, line) of the exemption of this route's view, or None."""
    wrappers = route.meta.get("url_wrappers") or []
    for q, module in zip(wrappers, route.meta.get("url_wrapper_modules") or []):
        if q == _EXEMPT or _is_exempt_name(project, module, q):
            return route.file, route.line
    sym = handler_symbol(project, route)
    cls = _view_class(project, route)
    if sym is not None and sym.kind in ("function", "method"):
        if any(_exempt_expr(project, sym.module, d) for d in sym.node.decorator_list) \
                or (sym.kind == "function" and _rebound_exempt(project, sym.module, sym.node.name)):
            return _anchor(route)
    if cls is not None and (_class_exempt(project, cls) or _rebound_exempt(project, cls.module, cls.node.name)):
        return _anchor(route)
    if sym is None:  # `f = csrf_exempt(g)`, or a wrapping deeper than the URLconf walk unwraps
        mod = project.module_for_rel(str(route.file).replace("\\", "/"))
        if mod is not None and any(
                s.module == mod.name and s.call.lineno == route.line and len(s.call.args) > 1
                and _last(s.qualified) in ("path", "re_path", "url") and _exempt_expr(project, mod.name, s.call.args[1])
                for s in call_sites(project)):
            return route.file, route.line
        target = project.resolve(mod.name, route.handler_name) if mod is not None else None
        if target is not None and target.kind == "assign" \
                and _rebound_exempt(project, target.module, target.qualname):
            return route.file, route.line
    return None


# -- effective DRF authentication -----------------------------------------------------------


def _mro(project: PyProject, cls: Symbol) -> list:
    from languages.python._django_auth import _mro as django_mro
    return django_mro(project, cls)


def _cookie_jwt(q: str) -> bool:
    return q.startswith("dj_rest_auth.") and _last(q) == "JWTCookieAuthentication"


class _Auth:
    """Classifies authentication classes as "cookie" (the browser sends the credential and nothing
    checks CSRF), "session" (cookie login that DRF checks itself), "jwtcookie" (the library's cookie
    JWT class), "token" or "unknown"."""

    def __init__(self, project: PyProject):
        self.project = project
        self.used: set = set()  # project classes named as a route's or the default authentication class
        self.cookie_jwt_default: Optional[tuple] = None  # (file, line) of the setting that names it

    def classify_class(self, cls: Symbol) -> str:
        self.used.add((cls.module, cls.qualname))
        nodes = _mro(self.project, cls)
        external = [n[1] for n in nodes if n[0] == "e"]
        if any(_cookie_jwt(q) for q in external):
            return "jwtcookie"
        cookie = {_last(q) for q in external} & _COOKIE
        if cookie:
            checked = cookie == {"SessionAuthentication"} and _effective_enforce(self.project, cls)[1] != "no"
            return "session" if checked else "cookie"
        if any(_last(q) in _TOKEN and q.startswith(_TOKEN_PKGS) for q in external):
            for n in nodes:
                if n[0] == "p" and any(isinstance(s, _FUNCS) and s.name in _HEADER_HOOKS for s in n[1].node.body):
                    return "unknown"
            return "token"
        return "unknown"

    def classify(self, module: str, node) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return self.by_string(node.value)
        d = _dotted(node)
        if not d:
            return "unknown"
        sym = self.project.resolve(module, d)
        if sym is not None and sym.kind == "class":
            return self.classify_class(sym)
        return self.external(self.project.qualify(module, d)) if sym is None else "unknown"

    def by_string(self, path: str) -> str:
        mod_name, _, name = path.rpartition(".")
        if mod_name and self.project.module(mod_name) is not None:
            sym = self.project.resolve(mod_name, name)
            return self.classify_class(sym) if sym is not None and sym.kind == "class" else "unknown"
        return self.external(path)

    def external(self, q: str) -> str:
        if _cookie_jwt(q):
            return "jwtcookie"
        if _last(q) in _COOKIE and q.startswith(_DRF_AUTH):
            return "session" if _last(q) == "SessionAuthentication" else "cookie"
        return "token" if _last(q) in _TOKEN and q.startswith(_TOKEN_PKGS) else "unknown"

    def listed(self, module: str, node, depth: int = 0) -> list:
        """Verdicts for an `authentication_classes` expression."""
        if depth > 3:
            return ["unknown"]
        if isinstance(node, (ast.List, ast.Tuple)):
            return [v for e in node.elts
                    for v in (self.listed(module, e.value, depth + 1) if isinstance(e, ast.Starred)
                              else [self.classify(module, e)])]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.listed(module, node.left, depth + 1) + self.listed(module, node.right, depth + 1)
        d = _dotted(node)
        sym = self.project.resolve(module, d) if d else None
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        return self.listed(sym.module, value, depth + 1) if value is not None else ["unknown"]

    def defaults(self) -> list:
        """REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"] of every settings module."""
        out: list = []
        views = cm.django_settings(self.project)
        for view in views:
            v = view.get("REST_FRAMEWORK")
            if v.state == "absent" and view.complete:
                out += ["session", "cookie"]  # DRF's default is session and basic authentication
                continue
            if v.state != "const" or not isinstance(v.value, dict):
                out.append("unknown")
                continue
            if "DEFAULT_AUTHENTICATION_CLASSES" not in v.value:
                out += ["session", "cookie"] if view.complete else ["unknown"]
                continue
            items = v.value["DEFAULT_AUTHENTICATION_CLASSES"]
            if not isinstance(items, (list, tuple)) or not items:
                out.append("unknown")
                continue
            got = [self.by_string(i) if isinstance(i, str) else "unknown" for i in items]
            if "jwtcookie" in got:
                self.cookie_jwt_default = (v.file or view.file, v.line or 1)
            out += got
        return out if views else ["unknown"]

    def _decorator_kw(self, sym: Symbol, leaf: str, kw: Optional[str]) -> Optional[ast.AST]:
        for d in getattr(sym.node, "decorator_list", []):
            if isinstance(d, ast.Call) and _last(_dotted(d.func)) == leaf:
                if kw is None:
                    return d.args[0] if d.args else None
                return next((k.value for k in d.keywords if k.arg == kw), None)
        return None

    def for_route(self, route) -> Optional[list]:
        """Verdicts of a DRF view's effective authentication classes; None for a plain Django view."""
        project = self.project
        sym = handler_symbol(project, route)
        cls = _view_class(project, route)
        if cls is None:
            if sym is None or sym.kind != "function":
                return None
            if not any(_last(_dotted(d.func if isinstance(d, ast.Call) else d)) == "api_view"
                       for d in sym.node.decorator_list):
                return None
            node = self._decorator_kw(sym, "authentication_classes", None)
            return self.listed(sym.module, node) if node is not None else self.defaults()
        mro = _mro(project, cls)
        if not any(n[0] == "e" and (n[1].startswith("rest_framework") or _last(n[1]).endswith(("APIView", "ViewSet")))
                   for n in mro):
            return None
        own = [n[1] for n in mro if n[0] == "p"]
        if any(isinstance(s, _FUNCS) and s.name == "get_authenticators" for c in own for s in c.node.body):
            return ["unknown"]
        if sym is not None and sym.kind == "method":
            node = self._decorator_kw(sym, "action", "authentication_classes")
            if node is not None:
                return self.listed(sym.module, node)
        kw = route.meta.get("as_view_authentication")
        if kw:
            return self.listed(kw[0], quiet_parse(kw[1], mode="eval").body)
        for n in mro:
            if n[0] == "p":
                for st in n[1].node.body:
                    targets = st.targets if isinstance(st, ast.Assign) else [st.target] if isinstance(st, ast.AnnAssign) else []
                    if any(isinstance(t, ast.Name) and t.id == "authentication_classes" for t in targets):
                        return self.listed(n[1].module, st.value) if st.value is not None else ["unknown"]
            elif not (n[1] == "object" or n[1].startswith(("rest_framework", "django."))
                      or _last(n[1]) == "CsrfExemptMixin"):
                return ["unknown"]  # an outside base may set it
        return self.defaults()


# -- enforce_csrf ---------------------------------------------------------------------------


def _enforces(fn) -> str:
    """"yes" when `enforce_csrf` can reject, "maybe" when the call to the real check is
    conditional, "no" when it cannot raise."""
    def scan(stmts, conditional: bool, returned: list) -> str:
        best = "no"
        for st in stmts:
            got = "no"
            if isinstance(st, ast.Raise):
                return "yes"
            if isinstance(st, ast.Try):
                swallows = any(not any(isinstance(n, ast.Raise) for n in ast.walk(h)) for h in st.handlers)
                if not swallows:
                    got = scan(st.body + st.orelse, conditional, returned)
                got = _best(got, scan(st.finalbody, conditional, returned))
            elif isinstance(st, ast.If):
                got = _best(scan(st.body, True, returned), scan(st.orelse, True, returned))
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                got = scan(st.body + st.orelse, True, returned)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                got = scan(st.body, conditional, returned)
            elif isinstance(st, ast.Return) and st.value is None:
                returned.append(True)
            if got == "no" and not isinstance(st, (ast.If, ast.Try, ast.For, ast.While, ast.With, *_FUNCS)):
                for n in ast.walk(st):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "enforce_csrf" \
                            and isinstance(n.func.value, ast.Call) and _dotted(n.func.value.func) == "super":
                        got = "maybe" if conditional or returned else "yes"
            best = _best(best, got)
        return best

    return scan(fn.body, False, [])


def _best(a: str, b: str) -> str:
    order = ("no", "maybe", "yes")
    return order[max(order.index(a), order.index(b))]


def _own_enforce(cls: Symbol) -> Optional[str]:
    """The verdict on `enforce_csrf` as this class body defines it, else None."""
    got = None
    for st in getattr(cls.node, "body", []):
        if isinstance(st, _FUNCS) and st.name == "enforce_csrf":
            got = _enforces(st)
        elif isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "enforce_csrf"
                                                for t in st.targets):
            got = "no"
    return got


def _effective_enforce(project: PyProject, cls: Symbol) -> tuple:
    """(defining class, verdict) of the `enforce_csrf` this class takes, or (None, None)."""
    for c in [cls, *class_bases(project, cls)]:
        got = _own_enforce(c)
        if got is not None:
            return c, got
    return None, None


def _enforce_findings(project: PyProject, auth: _Auth, api) -> Iterator:
    """One finding per `enforce_csrf` definition that a SessionAuthentication subclass takes."""
    found: dict = {}  # defining class -> (module, verdict, used)
    for mod in app_modules(project):
        for sym in project.symbols(mod.name).values():
            if sym.kind != "class":
                continue
            definer, verdict = _effective_enforce(project, sym)
            if definer is None or verdict == "yes":
                continue
            if not any(n[0] == "e" and _last(n[1]) == "SessionAuthentication" for n in _mro(project, sym)):
                continue
            key = (definer.module, definer.qualname)
            used = (sym.module, sym.qualname) in auth.used or key in found and found[key][2]
            found[key] = (definer, verdict, used)
    for definer, verdict, used in found.values():
        review = verdict == "maybe"
        where = " It is used as a route's or the default authentication class." if used else ""
        text = ("calls the real CSRF check only under a condition" if review
                else "cannot raise, so session-authenticated requests are never checked for CSRF")
        yield _finding(review, "DRF session authentication with CSRF checking disabled",
                       f"{definer.qualname}.enforce_csrf {text}.{where}", project.module(definer.module).pf.rel,
                       definer.node.lineno, api=api, severity="high" if used else "medium")


# -- project authentication classes that trust a cookie -----------------------------


def _request_names(fn) -> tuple:
    """(names bound to the request in `fn`, names bound to the Django request it wraps).

    `fn`'s first parameter after self is taken for the request, so a helper may call it anything."""
    params = [p.arg for p in [*fn.args.posonlyargs, *fn.args.args] if p.arg not in ("self", "cls")]
    names = {"request", *params[:1]}
    wrapped: set = set()
    for n in ast.walk(fn):
        if not isinstance(n, ast.Assign):
            continue
        targets = {t.id for t in n.targets if isinstance(t, ast.Name)}
        if isinstance(n.value, ast.Attribute) and n.value.attr == "_request" \
                or isinstance(n.value, ast.Name) and n.value.id in wrapped:
            wrapped |= targets
        elif isinstance(n.value, ast.Name) and n.value.id in names:
            names |= targets
    return names | wrapped, wrapped


def _cookie_read(node, names: set, wrapped: set) -> bool:
    """`request.COOKIES`, a signed cookie, the Cookie header, the session, or the session user of
    the wrapped Django request."""

    def django(base) -> bool:
        return (isinstance(base, ast.Attribute) and base.attr == "_request"
                or isinstance(base, ast.Name) and base.id in wrapped)

    def held(base, attr: str) -> bool:
        if attr == "user":  # `request.user` itself is DRF's, not the cookie's
            return django(base)
        return attr == "session" and (django(base) or isinstance(base, ast.Name) and base.id in names)

    def cookie_header(base, key) -> bool:
        return (isinstance(base, ast.Attribute) and base.attr == "headers"
                and isinstance(key, ast.Constant) and str(key.value).lower() == "cookie")

    if isinstance(node, ast.Attribute):
        return node.attr in ("COOKIES", "get_signed_cookie") or held(node.value, node.attr)
    if isinstance(node, ast.Subscript):
        return cookie_header(node.value, node.slice)
    if isinstance(node, ast.Constant):
        return node.value == "HTTP_COOKIE"
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        return cookie_header(node.func.value, node.args[0])
    return (_dotted(node.func) == "getattr" and len(node.args) > 1
            and isinstance(node.args[1], ast.Constant) and held(node.args[0], str(node.args[1].value)))


def _reads_cookie(fn: Symbol) -> bool:
    names, wrapped = _request_names(fn.node)
    return any(_cookie_read(n, names, wrapped) for n in ast.walk(fn.node))


class _CookiePaths:
    """Walks the paths of one authentication method. A state is (cookie read, CSRF checked)."""

    def __init__(self, project: PyProject, cls: Symbol):
        self.project = project
        self.cls = cls

    def _check(self, fn: Symbol, call: ast.Call, depth: int) -> bool:
        """`call` rejects a request without a valid CSRF token."""
        func = call.func
        name = _last(_dotted(func)) if _dotted(func) else getattr(func, "attr", "")
        target = resolve_call(self.project, fn, call)
        base = getattr(func, "value", None)
        is_super = isinstance(base, ast.Call) and _dotted(base.func) == "super"
        if name == "enforce_csrf":
            if isinstance(base, ast.Name) and base.id == "self":
                return _effective_enforce(self.project, self.cls)[1] != "no"
            if target is None:
                return True
            return _enforces(target.node) != "no" or any(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "enforce_csrf"
                for n in ast.walk(target.node))
        if target is None:  # SessionAuthentication.authenticate runs the check itself
            return name == "authenticate" and is_super and any(
                n[0] == "e" and _last(n[1]) == "SessionAuthentication" for n in _mro(self.project, self.cls))
        if target.kind not in ("function", "method") or depth >= 2:
            return False
        _, states = self.run(target, False, depth + 1)
        return bool(states) and all(checked for _, checked in states)

    def _reads(self, fn: Symbol, call: ast.Call) -> bool:
        target = resolve_call(self.project, fn, call)
        return target is not None and target.kind in ("function", "method") and any(
            _reads_cookie(f) for f in _reach(self.project, target))

    def _apply(self, fn: Symbol, node, states: set, depth: int) -> set:
        if node is None:
            return states
        read = checked = False
        names, wrapped = _request_names(fn.node)
        for n in ast.walk(node):
            read = read or _cookie_read(n, names, wrapped)
            if isinstance(n, ast.Call):
                checked = checked or self._check(fn, n, depth)
                read = read or self._reads(fn, n)
        return {(r or read, c or checked) for r, c in states}

    def run(self, fn: Symbol, read: bool, depth: int = 0) -> tuple:
        """(a path returns a user from an unchecked cookie, the states of all paths that leave)."""
        bad: list = []
        exits: set = set()

        def walk(stmts: list, states: set) -> set:
            for st in stmts:
                if not states:
                    break
                if isinstance(st, ast.If):
                    states = self._apply(fn, st.test, states, depth)
                    states = walk(st.body, states) | walk(st.orelse, states)
                elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                    states = self._apply(fn, getattr(st, "iter", getattr(st, "test", None)), states, depth)
                    states = walk(st.orelse, states | walk(st.body, states))
                elif isinstance(st, ast.Try):
                    done = walk(st.body, states)
                    # a handler may start with the cookie read and the check not yet passed
                    caught = states | {(r, c) for r, _ in done for _, c in states}
                    out = walk(st.orelse, done)
                    for h in st.handlers:
                        out = out | walk(h.body, caught)
                    states = walk(st.finalbody, out)
                elif isinstance(st, (ast.With, ast.AsyncWith)):
                    for item in st.items:
                        states = self._apply(fn, item.context_expr, states, depth)
                    states = walk(st.body, states)
                elif isinstance(st, ast.Match):
                    states = self._apply(fn, st.subject, states, depth)
                    states = states.union(*[walk(case.body, states) for case in st.cases])
                elif isinstance(st, ast.Return):
                    states = self._apply(fn, st.value, states, depth)
                    exits.update(states)
                    user = not (st.value is None or (isinstance(st.value, ast.Constant) and st.value.value is None))
                    if user and any(r and not c for r, c in states):
                        bad.append(st)
                    states = set()
                elif isinstance(st, ast.Raise):
                    states = set()
                elif not isinstance(st, (*_FUNCS, ast.ClassDef)):
                    states = self._apply(fn, st, states, depth)
            return states

        exits.update(walk(fn.node.body, {(read, False)}))
        return bool(bad), exits


def _trusting_method(project: PyProject, cls: Symbol) -> Optional[Symbol]:
    """The project method through which `cls` accepts a cookie without a CSRF check, else None."""
    nodes = _mro(project, cls)
    own = [n[1] for n in nodes if n[0] == "p"]

    def method(name: str) -> Optional[tuple]:
        for c in own:
            sym = project.symbols(c.module).get(f"{c.qualname}.{name}")
            if sym is not None and sym.kind == "method":
                return c, sym
        return None

    paths = _CookiePaths(project, cls)
    found = method("authenticate")
    if found is not None and len(found[1].node.args.args) > 1:
        session = any(n[0] == "e" and _last(n[1]) == "SessionAuthentication" for n in nodes)
        if paths.run(found[1], session)[0]:
            return found[1]
    for name in sorted(_HEADER_HOOKS - {"authenticate"}):  # called by an inherited authenticate
        hook = method(name)
        if hook is None:
            continue
        reached = _reach(project, hook[1])
        if any(_reads_cookie(f) for f in reached) and not any(
                isinstance(n, ast.Call) and paths._check(f, n, 0) for f in reached for n in ast.walk(f.node)):
            return hook[1]
    return None


def _cookie_auth_findings(project: PyProject, auth: _Auth, api) -> Iterator:
    seen: set = set()
    for module, qualname in sorted(auth.used):
        method = _trusting_method(project, project.symbols(module)[qualname])
        if method is None or (method.module, method.qualname) in seen:
            continue
        seen.add((method.module, method.qualname))
        owner = enclosing_class(project, method)
        yield _finding(True, "DRF authentication trusts a cookie without a CSRF check",
                       f"{method.qualname} authenticates from a cookie or the session user and no CSRF check was "
                       "seen on that path. DRF views are exempt from the CSRF middleware, so confirm that a "
                       "cross-site request is rejected.", project.module(method.module).pf.rel,
                       owner.node.lineno if owner is not None else method.node.lineno, api=api,
                       review_severity="medium")


# -- CSRF switched off on the request ----------------------------------------

_OFF_FLAGS = frozenset({"_dont_enforce_csrf_checks", "csrf_processing_done"})


def _flag_stores(stmts: list, conditional: bool) -> Iterator:
    """(node, value, conditional) for every store that may tell Django to skip the CSRF check.
    `conditional`: under a branch, a loop or a handler, or after a statement that may leave."""
    for st in stmts:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            if any(isinstance(t, ast.Attribute) and t.attr in _OFF_FLAGS for t in targets):
                yield st, st.value, conditional
        elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _dotted(st.value.func) == "setattr":
            args = st.value.args
            if len(args) == 3 and isinstance(args[1], ast.Constant) and args[1].value in _OFF_FLAGS:
                yield st, args[2], conditional
        branch = conditional or isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While))
        for name in ("body", "orelse", "finalbody"):
            inner = getattr(st, name, None)
            if isinstance(inner, list):
                yield from _flag_stores(inner, branch)
        for h in getattr(st, "handlers", []):
            yield from _flag_stores(h.body, True)
        for case in getattr(st, "cases", []):
            yield from _flag_stores(case.body, True)
        if not isinstance(st, (*_FUNCS, ast.ClassDef)) and any(
                isinstance(n, (ast.Return, ast.Raise)) for n in ast.walk(st)):
            conditional = True


def _switched_off_findings(project: PyProject, api) -> Iterator:
    for mod in app_modules(project):
        for node, value, conditional in _flag_stores(mod.pf.tree.body, False):
            v = cm.read_value(project, mod.name, value)
            if v.state == "const" and not v.value:
                continue
            review = conditional or v.state != "const"
            yield _finding(review, "Django CSRF check switched off on the request",
                           "This store tells CsrfViewMiddleware to skip the request"
                           + (" under some condition or with a value that could not be read." if review else
                              ", so a cross-site request is accepted with the user's cookies."),
                           mod.pf.rel, node.lineno, api=api)


# -- MIDDLEWARE -----------------------------------------------------------------------------


def _middleware_finding(project: PyProject, api) -> Optional[object]:
    """One project finding when a settings module's MIDDLEWARE is not seen to include CSRF."""
    bad: list = []  # (review, file, line, module)
    for view in cm.django_settings(project):
        v = view.get("MIDDLEWARE")
        if v.state == "env":
            continue
        if v.state == "absent":
            bad.append((not view.complete, view.file, 1, view.module))
            continue
        full = v.full if v.full is not None else v.value
        items = list(full) if isinstance(full, (list, tuple)) else None
        readable = v.state == "const" or v.full is not None
        if items is None or not readable:
            bad.append((True, v.file or view.file, v.line or 1, view.module))
            continue
        if _CSRF_MW in items and v.state == "const":
            continue
        names = [i for i in items if isinstance(i, str)]
        review = v.state != "const" or len(names) != len(items) or any(_stands_in(project, n) for n in names)
        bad.append((review, v.file or view.file, v.line or 1, view.module))
    if not bad:
        return None
    bad.sort(key=lambda b: b[0])
    review, file, line, _ = bad[0]
    mods = ", ".join(sorted({b[3] for b in bad}))
    return _finding(review, "Django CSRF middleware is not enabled",
                    f"MIDDLEWARE {'could not be confirmed to include' if review else 'does not include'} "
                    f"{_CSRF_MW} (settings module(s): {mods}), so views that change state accept cross-site "
                    "requests unless each one applies csrf_protect.", file, line, api=api)


def _stands_in(project: PyProject, path: str) -> bool:
    """A listed middleware that may do the CSRF check itself: same class name, or a project subclass."""
    mod_name, _, name = path.rpartition(".")
    if path != _CSRF_MW and name == "CsrfViewMiddleware":
        return True
    if not mod_name or project.module(mod_name) is None:
        return False
    sym = project.resolve(mod_name, name)
    return sym is not None and sym.kind == "class" and any(
        n[0] == "e" and _last(n[1]) == "CsrfViewMiddleware" for n in _mro(project, sym))


def django_csrf(project: PyProject, routes: list, framework: str) -> list:
    if framework != "django":
        return []
    api = any_api(routes)
    auth = _Auth(project)
    out: list = []
    seen: set = set()
    cookie_jwt: Optional[tuple] = None
    for route in routes:
        if _test_route(route):
            continue
        verdicts = auth.for_route(route)  # also records the classes in use
        if cookie_jwt is None and verdicts and "jwtcookie" in verdicts:
            cookie_jwt = _anchor(route)
        if not _mutating(route):
            continue
        where = _exemption(project, route)
        if where is None:
            continue
        review = False
        if verdicts is not None:
            if "cookie" not in verdicts:
                if verdicts and all(v == "token" for v in verdicts):
                    continue
                review = True
        session = review and "session" in verdicts
        if (where, review) in seen:
            continue
        seen.add((where, review))
        text = ("a cross-site request is accepted with the user's cookies" if not review else
                "DRF session authentication still checks CSRF for logged-in users; confirm that nothing else "
                "here trusts a cookie" if session else
                "its authentication classes could not be resolved; confirm that it does not accept cookies")
        out.append(_finding(review, "Django view exempt from CSRF protection",
                            f"'{route.handler_name}' ({route.path}) is marked csrf_exempt and changes state; {text}.",
                            where[0], where[1], route=route))
    if cm.django_settings(project):
        auth.defaults()
        mw = _middleware_finding(project, api)
        if mw is not None:
            out.append(mw)
    out.extend(_enforce_findings(project, auth, api))
    out.extend(_cookie_auth_findings(project, auth, api))
    cookie_jwt = auth.cookie_jwt_default or cookie_jwt
    if cookie_jwt is not None:
        out.append(_finding(True, "Cookie JWT authentication relies on library CSRF settings",
                            "JWTCookieAuthentication checks CSRF only when the library's settings enable it; "
                            "confirm that they do.", cookie_jwt[0], cookie_jwt[1], api=api, review_severity="medium"))
    out.extend(_switched_off_findings(project, api))
    return out


# == Flask =============================================================================================

_PROTECT = frozenset({"flask_wtf.CSRFProtect", "flask_wtf.csrf.CSRFProtect", "flask_wtf.CsrfProtect",
                      "flask_wtf.csrf.CsrfProtect"})
_SEASURF = frozenset({"flask_seasurf.SeaSurf"})
_LOGIN_PKGS = ("flask_login.", "flask_security.", "flask_user.")
_FLASK_FORMS = frozenset({"flask_wtf.FlaskForm", "flask_wtf.Form", "flask_wtf.form.FlaskForm"})
_VALIDATE = frozenset({"flask_wtf.csrf.validate_csrf"})
_FORM_TAG = re.compile(r"<form[\s>/]", re.I)
_FORM_ATTRS = frozenset({"form", "values", "files"})
_JSON_ATTRS = frozenset({"json", "data", "stream", "get_json", "get_data"})


def _module_apps(project: PyProject, routes: list) -> dict:
    """module -> the app keys its code belongs to (the apps it constructs or has routes on)."""
    out: dict = {}
    for a in cm.flask_apps(project):
        out.setdefault(a.module, set()).add((a.module, a.name))
    for r in routes:
        keys = {tuple(k) for k in r.meta.get("flask_apps") or ()}
        sym = handler_symbol(project, r)
        mods = [sym.module] if sym is not None else []
        mod = project.module_for_rel(str(r.file).replace("\\", "/"))
        if mod is not None:
            mods.append(mod.name)
        for m in mods:
            out.setdefault(m, set()).update(keys)
    return out


def _cookie_modules(project: PyProject) -> set:
    """Modules that use a cookie-borne login: flask.session, Flask-Login or an auth-named cookie."""
    out: set = set()
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, (ast.Load, ast.Store, ast.Del)):
                d = _dotted(n)
                if not d:
                    continue
                q = project.qualify(mod.name, d)
                if q == "flask.session" or q.startswith("flask.session.") or q.startswith(_LOGIN_PKGS):
                    out.add(mod.name)
                    break
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "set_cookie":
                key = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg == "key"), None)
                if key is None:
                    continue
                v = cm.read_value(project, mod.name, key)  # a name that cannot be read may be the login cookie
                if v.state != "const" or _auth_cookie(str(v.value)):
                    out.add(mod.name)
                    break
    return out


def _auth_cookie(name: str) -> bool:
    segs = {s for s in re.split(r"[^a-z]+", name.lower()) if s}
    return pyauth._is_strict_auth_name(name) or bool(segs & {"session", "sessionid", "sess", "sid", "remember"})


def _wtf_value(app, key: str):
    v = app.values.get(key)
    return None if v is None or v.state == "absent" else v


def _protection(app, has_protect_call: bool) -> str:
    """"yes", "maybe" or "no": does CSRF protection run on every request of this app?"""
    if app.extensions & _SEASURF:
        return "yes"
    if not app.extensions & _PROTECT:
        return "no" if app.complete else "maybe"
    check = _wtf_value(app, "WTF_CSRF_CHECK_DEFAULT")
    if check is not None and cm.truthy(check) is not True:
        return "no" if cm.truthy(check) is False and not has_protect_call else "maybe"
    methods = _wtf_value(app, "WTF_CSRF_METHODS")
    if methods is not None:
        got = methods.value
        if methods.state != "const" or not isinstance(got, (list, tuple, set, frozenset)):
            return "maybe"
        if not _MUTATING <= {str(m).upper() for m in got}:
            return "maybe"
    return "yes"


def _csrf_off(app) -> bool:
    v = _wtf_value(app, "WTF_CSRF_ENABLED")
    return v is not None and cm.truthy(v) is False


def _config_findings(apps: list, api) -> Iterator:
    seen: set = set()
    for app in apps:
        v = _wtf_value(app, "WTF_CSRF_ENABLED")
        if v is None or v.state == "env" or cm.truthy(v) is True:
            continue
        review = v.state != "const"
        file, line = (v.file, v.line) if v.file and v.line else (app.file, app.line)
        if (file, line) in seen:
            continue
        seen.add((file, line))
        yield _finding(review, "Flask-WTF CSRF protection disabled",
                       "WTF_CSRF_ENABLED " + ("could not be read" if review else "is off")
                       + ", which turns off CSRF checks for this app's forms and CSRFProtect.", file, line, api=api)


# -- exemptions -------------------------------------------------------------------------------


def _key(project: PyProject, module: str, dotted: str) -> tuple:
    sym = project.resolve(module, dotted)
    return (sym.module, sym.qualname) if sym is not None and sym.kind == "assign" else (module, dotted)


def _csrf_object(project: PyProject, module: str, node) -> Optional[bool]:
    """Is `node` a CSRFProtect/SeaSurf instance? True, False, or None when it may be one."""
    d = _dotted(node)
    if d:
        sym = project.resolve(module, d)
        if sym is not None and sym.kind == "assign":
            value = getattr(sym.node, "value", None)
            if isinstance(value, ast.Call):
                return project.qualify(sym.module, _dotted(value.func)) in _PROTECT | _SEASURF
    try:
        text = ast.unparse(node).lower()
    except RecursionError:
        return None  # too long to read, so unknown rather than "not CSRF protection"
    return None if "csrf" in text or "seasurf" in text else False


class _Exemptions:
    """Targets of `csrf.exempt(...)` and `@csrf.exempt`: handler symbols, blueprints, strings."""

    def __init__(self, project: PyProject):
        self.project = project
        self.views: dict = {}  # (module, node line) -> certain
        self.owners: dict = {}  # owner key -> certain
        self.strings: dict = {}
        self.unread: list = []  # (module, line, owner key or None) of exempt() calls with an unread target
        self.inline: dict = {}  # (file, line) of `add_url_rule(view_func=csrf.exempt(f))`
        wrapped: dict = {}  # exempt() call inside add_url_rule -> (file, line) of the outer call
        followed = self._registrars(project)
        for site in call_sites(project):
            call = site.call
            if isinstance(call.func, ast.Attribute) and call.func.attr in ("add_url_rule", "add_resource"):
                for n in ast.walk(call):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "exempt":
                        got = _csrf_object(project, site.module, n.func.value)
                        if got is not False:
                            rel = project.module(site.module).pf.rel.replace("\\", "/")
                            self.inline[(rel, call.lineno)] = got is True
                            wrapped[id(n)] = (rel, call.lineno)
            if not (isinstance(call.func, ast.Attribute) and call.func.attr == "exempt" and call.args):
                continue
            got = _csrf_object(project, site.module, call.func.value)
            if got is False or id(call) in followed:
                continue
            self._target(site.module, call, got is True, wrapped.get(id(call)))

    def _registrars(self, project: PyProject) -> set:
        """Exemptions a registrar applies, at the line of each call of it. Returns the ids of the
        calls inside followed registrars that are accounted for here."""
        scan = scan_registrars(project)
        for module, registrations in scan.registrations.items():
            rel = project.module(module).pf.rel.replace("\\", "/")
            for r in registrations:
                found = []
                for n in ast.walk(r.call):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "exempt":
                        got = _csrf_object(project, module, n.func.value)
                        if got is not False:
                            found.append(got is True)
                for where, name, always in r.exempts:
                    head = (name or "").rpartition(".")[0]
                    if head:
                        got = _csrf_object(project, where, ast.parse(head, mode="eval").body)
                        if got is not False:
                            found.append(got is True and always)
                if found:
                    at = (rel, r.site.lineno)
                    self.inline[at] = self.inline.get(at, False) or any(found)
        return scan.exempts

    def _target(self, module: str, call: ast.Call, certain: bool, outer: Optional[tuple]) -> None:
        project = self.project
        arg = call.args[0]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            self.strings[arg.value] = certain
            return
        while isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "as_view":
            arg = arg.func.value
        d = _dotted(arg)
        if not d:
            self.unread.append((module, call.lineno, None, outer))
            return
        sym = project.resolve(module, d)
        if sym is not None and sym.kind in ("function", "class"):
            self.views[(sym.module, sym.node.lineno)] = certain
            return
        key = _key(project, module, d)
        self.owners[key] = certain
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if not (isinstance(value, ast.Call) and _last(_dotted(value.func)) in ("Blueprint", "Api", "Namespace")):
            self.unread.append((module, call.lineno, key, outer))

    def unread_calls(self, routes: list) -> Iterator:
        """(file, line) of every exempt() call whose target matches no route that can be read."""
        owners = {tuple(k) for r in routes for k in r.meta.get("flask_owners") or ()}
        at = {(str(r.file).replace("\\", "/"), r.line) for r in routes}
        seen: set = set()
        for module, line, key, outer in self.unread:
            where = (self.project.module(module).pf.rel, line)
            if key not in owners and outer not in at and where not in seen:
                seen.add(where)
                yield where

    def of(self, route) -> Optional[bool]:
        """True: certainly exempt; False: possibly; None: not exempt."""
        project = self.project
        found: list = []
        sym = handler_symbol(project, route)
        if sym is not None:
            for d in getattr(sym.node, "decorator_list", []):
                if isinstance(d, ast.Attribute) and d.attr == "exempt":
                    got = _csrf_object(project, sym.module, d.value)
                    if got is not False:
                        found.append(got is True)
            if (sym.module, sym.node.lineno) in self.views:
                found.append(self.views[(sym.module, sym.node.lineno)])
            found += [c for s, c in self.strings.items() if s in (f"{sym.module}.{sym.qualname}",
                                                                  f"{sym.module}.{sym.node.name}")]
        at = (str(route.file).replace("\\", "/"), route.line)
        if at in self.inline:
            found.append(self.inline[at])
        owners = [tuple(k) for k in route.meta.get("flask_owners") or ()]
        found += [self.owners[k] for k in owners if k in self.owners]
        if route.meta.get("path_unknown") and not found and self.owners:
            found.append(False)  # the object a wrapper registered it on may be an exempted one
        return any(found) if found else None


# -- handlers ---------------------------------------------------------------------------------


def _handlers(project: PyProject, route) -> list:
    fns = handler_functions(project, route)
    sym = handler_symbol(project, route)
    if sym is not None and sym.kind == "class":
        fns = [f for f in fns if f.node.name in ("post", "put", "patch", "delete", "dispatch_request", "dispatch")]
    return fns


def _request_attr(project: PyProject, module: str, node) -> str:
    """The attribute of `flask.request` that `node` reads, else ""."""
    if isinstance(node, ast.Attribute):
        d = _dotted(node.value)
        if d and project.qualify(module, d) in ("flask.request", "flask.globals.request"):
            return node.attr
    return ""


def _form_class(project: PyProject, module: str, call) -> Optional[str]:
    """"csrf" for a FlaskForm (CSRF on), "form" for another WTForms form, else None."""
    if not isinstance(call, ast.Call):
        return None
    d = _dotted(call.func)
    sym = project.resolve(module, d) if d else None
    if sym is None:
        q = project.qualify(module, d) if d else ""
        return "csrf" if q in _FLASK_FORMS else "form" if q.startswith("wtforms.") and _last(q).endswith("Form") else None
    if sym.kind != "class":
        return None
    bases: list = []
    off = False
    for c in [sym, *class_bases(project, sym)]:
        bases += [project.qualify(c.module, _dotted(b)) for b in getattr(c.node, "bases", [])]
        for st in getattr(c.node, "body", []):
            if isinstance(st, ast.ClassDef) and st.name == "Meta" and any(
                    isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "csrf" for t in s.targets)
                    and not (isinstance(s.value, ast.Constant) and s.value.value is True) for s in st.body):
                off = True
    off = off or any(k.arg in ("meta", "csrf_enabled", "csrf", None) for k in call.keywords)
    if any(b in _FLASK_FORMS for b in bases):
        return "form" if off else "csrf"
    return "form" if any(b.startswith(("wtforms.", "flask_wtf.")) for b in bases) else None


def _stops(stmts: list) -> bool:
    """The block always leaves the handler."""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and _last(_dotted(last.value.func)) == "abort":
        return True
    return isinstance(last, ast.If) and _stops(last.body) and _stops(last.orelse)


def _gated(project: PyProject, fn: Symbol) -> bool:
    """The handler reads form data only after a CSRF check that stops or skips the rest."""
    module = fn.module
    forms: set = set()
    for n in ast.walk(fn.node):
        if isinstance(n, ast.Assign) and _form_class(project, module, n.value) == "csrf":
            forms.update(t.id for t in n.targets if isinstance(t, ast.Name))

    def is_validate(e) -> bool:
        if not (isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute)
                and e.func.attr == "validate_on_submit"):
            return False
        base = e.func.value
        return _dotted(base) in forms or _form_class(project, module, base) == "csrf"

    def is_call_check(st) -> bool:
        """`validate_csrf(token)` or `csrf.protect()` as a statement of its own: it raises on failure."""
        if not (isinstance(st, ast.Expr) and isinstance(st.value, ast.Call)):
            return False
        f = st.value.func
        if project.qualify(module, _dotted(f)) in _VALIDATE:
            return True
        return isinstance(f, ast.Attribute) and f.attr == "protect" and _csrf_object(project, module, f.value) is True

    def reads(node) -> bool:
        """Request data, or a field of a form, is read in `node`."""
        return any(_request_attr(project, module, n) in _FORM_ATTRS | _JSON_ATTRS
                   or (isinstance(n, ast.Attribute) and n.attr == "data" and isinstance(n.ctx, ast.Load)
                       and _dotted(n).split(".", 1)[0] in forms) for n in ast.walk(node))

    body = fn.node.body
    for i, st in enumerate(body):
        before = body[:i]
        if any(reads(s) for s in before):
            return False
        if is_call_check(st):
            return True
        if isinstance(st, ast.Try) and any(is_call_check(s) for s in st.body) \
                and st.handlers and all(_stops(h.body) for h in st.handlers):
            return True
        if not isinstance(st, ast.If):
            continue
        test = st.test
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and is_validate(test.operand):
            return _stops(st.body)
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and any(
                isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not) and is_validate(v.operand)
                for v in test.values):
            return _stops(st.body)
        parts = test.values if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else [test]
        if any(is_validate(p) for p in parts):
            after = st.orelse + body[i + 1:]
            return not any(reads(s) for s in after)
    return False


def _reach(project: PyProject, fn: Symbol) -> list:
    out, todo = [fn], [(fn, 0)]
    while todo:
        cur, depth = todo.pop(0)
        if depth >= 2:
            continue
        for c in callees(project, cur):
            if c.kind in ("function", "method") and c not in out:
                out.append(c)
                todo.append((c, depth + 1))
    return out


def _template_form(project: PyProject, fn: Symbol) -> Optional[bool]:
    """Does `fn` render a template containing a form? None when a template could not be read."""
    unknown = False
    for n in ast.walk(fn.node):
        if not isinstance(n, ast.Call):
            continue
        d = _dotted(n.func)
        q = project.qualify(fn.module, d) if d else ""
        if q not in ("flask.render_template", "flask.render_template_string"):
            continue
        name = n.args[0] if n.args else None
        if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
            unknown = True
        elif q.endswith("_string"):
            if _FORM_TAG.search(name.value):
                return True
        else:
            mod = project.module(fn.module)
            path = templates.find_template(project, name.value, (mod.pf.rel if mod else fn.module, n.lineno))
            if path is None:
                unknown = True
                continue
            closure = templates.template_closure(project, path)
            if any(_FORM_TAG.search(read_text_safe(p)) for p in closure):
                return True
            if templates.has_refused_folders(project) or any(
                    templates.refused_name(i) for p in closure for i in templates.scan_template(p).includes):
                unknown = True
    return None if unknown else False


def _inspect(project: PyProject, route) -> str:
    """"validated", "form" (reads or renders a form) or "review" for an unprotected mutating route."""
    fns = _handlers(project, route)
    if not fns:
        return "review"
    all_gated = True
    for fn in fns:
        if _gated(project, fn):
            continue
        all_gated = False
        for f in _reach(project, fn):
            for n in ast.walk(f.node):
                attr = _request_attr(project, f.module, n)
                if attr in _FORM_ATTRS or (isinstance(n, ast.Call) and _form_class(project, f.module, n)):
                    return "form"
            if _template_form(project, f):
                return "form"
    return "validated" if all_gated else "review"


def flask_csrf(project: PyProject, routes: list, framework: str) -> list:
    if framework != "flask":
        return []
    api = any_api(routes)
    apps = cm.flask_apps(project)
    out: list = list(_config_findings(apps, api))
    signals = _cookie_modules(project)
    module_apps = _module_apps(project, routes)
    cookie: set = set()
    everywhere = False
    for m in signals:
        keys = module_apps.get(m)
        if keys:
            cookie |= keys
        else:
            everywhere = True
    for a in apps:
        if a.extensions and any(e.startswith(_LOGIN_PKGS) for e in a.extensions):
            cookie.add((a.module, a.name))
    exempt = _Exemptions(project)
    for file, line in exempt.unread_calls(routes):
        out.append(_finding(True, "Unreadable CSRF exemption",
                            "The target of this exempt() call could not be read, so which views skip the CSRF "
                            "check is unknown; confirm them.", file, line, api=api, review_severity="medium"))
    protect_called = any(isinstance(s.call.func, ast.Attribute) and s.call.func.attr == "protect"
                         and _csrf_object(project, s.module, s.call.func.value) is not False
                         for s in call_sites(project))
    seen: set = set()
    for route in routes:
        if _test_route(route) or not _mutating(route):
            continue
        keys = {tuple(k) for k in route.meta.get("flask_apps") or ()}
        mine = [a for a in apps if (a.module, a.name) in keys] or apps
        if not (everywhere or any((a.module, a.name) in cookie for a in mine) or (not mine and cookie)):
            continue
        if mine and all(_csrf_off(a) for a in mine):
            continue  # the configuration finding covers every route of these apps
        states = [_protection(a, protect_called) for a in mine] or ["maybe"]
        state = "no" if "no" in states else "maybe" if "maybe" in states else "yes"
        how = exempt.of(route)
        if how is None and state == "yes":
            continue
        kind = _inspect(project, route)
        if kind == "validated":
            continue
        if how is not None:
            review = how is False
            title = "Flask route exempt from CSRF protection"
            text = "is exempted from CSRF protection" if how else "may be exempted from CSRF protection"
        else:
            review = kind == "review" or state == "maybe"
            title = "Flask route changes state without CSRF protection"
            text = ("relies on a cookie login and CSRF protection could not be confirmed for its app" if state == "maybe"
                    else "relies on a cookie login and its app has no CSRFProtect or SeaSurf")
            if kind == "review":
                text += "; no form read was found, so confirm that a cross-site request cannot reach it"
        file, line = _anchor(route)
        if (file, line) in seen:
            continue
        seen.add((file, line))
        out.append(_finding(review, title, f"'{route.handler_name}' ({route.path}) {text}.", file, line, route=route))
    return out
