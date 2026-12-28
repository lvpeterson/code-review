"""Business flows without anti-automation (PY-DES-001).

A route is a flow by the words of its path or handler name. It is cleared only by a control that
covers that route, on that app, for every mutating method. A control that is present but cannot
be read (or whose name only suggests one) makes the finding REVIEW low.

Statuses are ranked: NONE < REVIEW < CLEAR. Alternatives that each protect (a decorator, a
default limit, a CAPTCHA) take the best; methods of one route take the worst.
"""
from __future__ import annotations

import ast
import os
import re
from pathlib import Path, PurePosixPath
from typing import Optional

from checks.py import config_model as cm
from checks.py import entry as pyentry
from checks.py import env as pyenv
from checks.py.callgraph import _dotted, class_bases
from checks.py.localpath import in_root, refuse, root_spellings, under
from checks.py.project import PyProject, Symbol
from checks.py.restful import list_runs
from checks.py.rulebase import any_api, app_modules, call_sites, py_finding
from checks.py.rules_config_web import _dev_only

RULE = "PY-DES-001"
NONE, REVIEW, CLEAR = 0, 1, 2
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_MUTATING = ("POST", "PUT", "PATCH", "DELETE")
_ROUTE_ATTRS = frozenset({"route", "get", "post", "put", "patch", "delete", "api_route"})
_FLOW_KEY = "_flow_names"

# most specific first
FLOWS = (
    ("password reset", None),
    ("one-time code", frozenset({"otp", "2fa", "mfa", "verify"})),
    ("coupon", frozenset({"coupon", "voucher", "redeem"})),
    ("invite", frozenset({"invite"})),
    ("signup", frozenset({"signup", "register"})),
    ("payment", frozenset({"checkout", "payment", "pay", "order", "orders"})),
    ("login", frozenset({"login", "signin", "token", "authenticate"})),
    ("content", frozenset({"contact", "comment", "comments", "post", "posts"})),
)
_RESET_JOINED = frozenset({"resetpassword", "forgotpassword", "passwordreset"})
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def words(text: str) -> list:
    """Whole words of a name or path segment: split on punctuation and camel case."""
    out: list = []
    for part in re.split(r"[^A-Za-z0-9]+", text):
        out += [w.lower() for w in _CAMEL.split(part) if w]
    joined = [a + b for a, b in zip(out, out[1:]) if a in ("sign", "log", "check") and b in ("in", "up", "out")]
    return out + joined


def _path_words(path: str) -> set:
    out: set = set()
    for seg in str(path).split("/"):
        if seg[:1] in ("{", "<", ":", "(") or seg.startswith("^("):
            continue
        out.update(words(seg))
    return out


def _handler_words(name: str) -> set:
    name = str(name).split()[-1] if str(name).split() else ""
    parts = [p for p in name.split(".") if p and p not in ("as_view()", "as_view")]
    start = next((i for i, p in enumerate(parts) if p[:1].isupper()), len(parts) - 1)
    out: set = set()
    for p in parts[max(start, 0):]:
        ws = words(p)
        if not p[:1].isupper() and ws[:1] and ws[0] in ("post", "posts"):
            ws = ws[1:]  # `post_item` is the HTTP verb, not a content flow
        out.update(ws)
    return out


def flows_of(found: set) -> list:
    """Flow names matched by a set of words, the most specific first."""
    out = []
    for name, vocab in FLOWS:
        if vocab is None:
            hit = bool(found & _RESET_JOINED) or ("password" in found and bool(found & {"reset", "forgot"}))
        else:
            hit = bool(found & vocab)
        if hit:
            out.append(name)
    return out


def _control_name(name: str) -> bool:
    """A name that suggests a rate limit or CAPTCHA (only ever lowers a finding to REVIEW)."""
    return any(w.startswith(("limit", "ratelimit", "throttl")) or "captcha" in w or w == "turnstile"
               for w in words(name))


def _qual(project: PyProject, module: str, node) -> str:
    d = _dotted(node)
    return project.qualify(module, d) if d else ""


# -- dev-only routes ---------------------------------------------------------------------------


def shipped_debug(project: PyProject) -> bool:
    """A production settings module turns DEBUG on, so a DEBUG guard is no guard."""
    return any(v.get("DEBUG").state == "const" and bool(v.get("DEBUG").value)
               for v in cm.django_settings(project) + cm.unproven_settings(project))


def dev_nodes(project: PyProject, mod) -> set:
    """ids of the nodes of `mod` that only run in development."""
    def build() -> set:
        if shipped_debug(project):
            return set()
        return _dev_only(project, mod, _flask_apps(project) + _asgi_apps(project))

    return _cached(project, f"_flow_dev:{mod.name}", build)


def skip_file(rel: str) -> bool:
    return pyenv.is_test_file(rel) or pyenv.is_dev_module(rel)


def dev_route(project: PyProject, route) -> bool:
    rel = str(route.file).replace("\\", "/")
    if skip_file(rel):
        return True
    mod = project.module_for_rel(str(route.file))
    if mod is None:
        return False
    cache = project.__dict__.setdefault("_dev_lines", {})
    lines = cache.get(mod.name)
    if lines is None:
        dev = dev_nodes(project, mod)
        lines = cache[mod.name] = {n.lineno for n in ast.walk(mod.pf.tree)
                                   if id(n) in dev and isinstance(n, (ast.Call,) + _FUNC + (ast.ClassDef,))}
    return route.line in lines


# -- handler -----------------------------------------------------------------------------------


def handler(project: PyProject, route) -> Optional[Symbol]:
    sym = pyentry.handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = pyentry._unalias(project, sym)
    return sym


def _chain(project: PyProject, cls: Symbol) -> list:
    return [cls] + class_bases(project, cls)


def _class_attr(project: PyProject, cls: Symbol, name: str) -> Optional[tuple]:
    for c in _chain(project, cls):
        for st in c.node.body:
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                if any(isinstance(t, ast.Name) and t.id == name for t in targets):
                    return c, st.value
    return None


def _method(project: PyProject, cls: Symbol, name: str) -> Optional[tuple]:
    for c in _chain(project, cls):
        for st in c.node.body:
            if isinstance(st, _FUNC) and st.name == name:
                return c, st
    return None


def _units(project: PyProject, sym: Optional[Symbol], methods: list, framework: str) -> list:
    """One (function or None, module, decorators) per mutating method: each one has to be covered."""
    if sym is None:
        return [(None, "", [])] * len(methods)
    if sym.kind != "class":
        if not isinstance(sym.node, _FUNC):
            return [(None, sym.module, [])] * len(methods)
        return [(sym.node, sym.module, [(sym.module, d) for d in sym.node.decorator_list])] * len(methods)
    common: list = []
    for c in _chain(project, sym):
        common += [(c.module, d) for d in c.node.decorator_list]
    listed = None
    for attr in ("decorators", "method_decorators"):
        # A Flask list that nothing runs limits nothing.
        if listed is None and (framework != "flask" or list_runs(project, sym, attr)):
            listed = _class_attr(project, sym, attr)
    if listed and isinstance(listed[1], (ast.List, ast.Tuple)):
        common += [(listed[0].module, e) for e in listed[1].elts]
    for name in ("dispatch", "dispatch_request"):
        got = _method(project, sym, name)
        if got:
            common += [(got[0].module, d) for d in got[1].decorator_list]
    out = []
    for verb in methods:
        got = _method(project, sym, verb.lower())
        if got:
            out.append((got[1], got[0].module, common + [(got[0].module, d) for d in got[1].decorator_list]))
        else:  # inherited from a library base: only what covers the whole class
            out.append((None, sym.module, common))
    return out


# -- limiter instances -------------------------------------------------------------------------

_LIMITERS = {"flask_limiter.Limiter": "flask", "flask_limiter.extension.Limiter": "flask",
             "slowapi.Limiter": "slow", "slowapi.extension.Limiter": "slow"}


class _Limiter:
    def __init__(self, kind: str, site, name: str):
        self.kind, self.site, self.name = kind, site, name
        self.kws = {k.arg: k.value for k in site.call.keywords if k.arg}
        self.apps: set = set()  # (module, name) of the Flask apps it is attached to
        self.unknown_app = False


def _cached(project: PyProject, key: str, build):
    hit = project.__dict__.get(key)
    if hit is None:
        hit = project.__dict__[key] = build()
    return hit


def _flask_apps(project: PyProject) -> list:
    return _cached(project, "_flow_flask_apps", lambda: cm.flask_apps(project))


def _asgi_apps(project: PyProject) -> list:
    return _cached(project, "_flow_asgi_apps", lambda: cm.asgi_apps(project))


def _app_keys(project: PyProject, module: str, node, apps: list) -> Optional[set]:
    d = _dotted(node)
    q = project.qualify(module, d) if d else ""
    found = [a for a in apps if d and (q == f"{a.module}.{a.name}" or (a.module == module and a.name == d))]
    if not found and len(apps) == 1:
        found = apps
    return {(a.module, a.name) for a in found} if found else None


def _assigned(project: PyProject) -> dict:
    """id(value node) -> "module.target" for every assignment of an application module."""
    hit = project.__dict__.get("_flow_assigned")
    if hit is None:
        hit = project.__dict__["_flow_assigned"] = {}
        for mod in app_modules(project):
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                        if _dotted(t):
                            hit.setdefault(id(n.value), f"{mod.name}.{_dotted(t)}")
    return hit


def _ref(project: PyProject, module: str, node) -> str:
    """"module.name" of the object a dotted expression names."""
    d = _dotted(node)
    if not d:
        return ""
    sym = project.resolve(module, d)
    if sym is not None and sym.kind == "assign":
        return f"{sym.module}.{sym.qualname}"
    q = project.qualify(module, d)
    return q if "." in q else f"{module}.{d}"


def limiters(project: PyProject) -> dict:
    hit = project.__dict__.get("_flow_limiters")
    if hit is not None:
        return hit
    hit = project.__dict__["_flow_limiters"] = {}
    names = _assigned(project)
    apps = cm.flask_apps(project)
    for s in call_sites(project):
        kind = _LIMITERS.get(s.qualified)
        if kind is None:
            continue
        name = names.get(id(s.call), f"{s.module}:{s.call.lineno}")
        lim = hit[name] = _Limiter(kind, s, name)
        if kind == "flask":
            given = [lim.kws["app"]] if "app" in lim.kws else [
                a for a in s.call.args if any(_dotted(a) == x.name for x in apps)]
            for node in given:
                keys = _app_keys(project, s.module, node, apps)
                lim.apps |= keys or set()
                lim.unknown_app = lim.unknown_app or keys is None
    for s in call_sites(project):
        f = s.call.func
        if isinstance(f, ast.Attribute) and f.attr == "init_app" and s.call.args:
            lim = hit.get(_ref(project, s.module, f.value))
            if lim is not None:
                keys = _app_keys(project, s.module, s.call.args[0], apps)
                lim.apps |= keys or set()
                lim.unknown_app = lim.unknown_app or keys is None
    return hit


def _value_status(v: cm.Value) -> int:
    """A limit value: set (const or environment) protects, empty does not, unreadable is REVIEW."""
    if v.state == "env":
        return CLEAR
    if v.state == "const":
        return CLEAR if v.value else NONE
    if v.state == "unknown" and v.partial and v.value:
        return CLEAR
    return REVIEW


def _enabled(project: PyProject, lim: _Limiter, app=None) -> int:
    """CLEAR when the limiter is on, NONE when readably off, REVIEW when it cannot be told."""
    values = []
    if "enabled" in lim.kws:
        values.append(cm.read_value(project, lim.site.module, lim.kws["enabled"]))
    if app is not None and "RATELIMIT_ENABLED" in app.values:
        values.append(app.values["RATELIMIT_ENABLED"])
    for v in values:
        if v.state == "const" and not v.value:
            return NONE
        if v.state == "unknown":
            return REVIEW
    return CLEAR


def _filtered(project: PyProject, lim: _Limiter) -> bool:
    """A request filter that lets the client choose to skip the limit."""
    return _cached(project, f"_flow_filtered:{lim.name}", lambda: _find_filter(project, lim))


def _find_filter(project: PyProject, lim: _Limiter) -> bool:
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, _FUNC) and any(
                    isinstance(d, ast.Attribute) and d.attr == "request_filter"
                    and _ref(project, mod.name, d.value) == lim.name for d in n.decorator_list):
                if any(isinstance(x, ast.Attribute) and x.attr in ("headers", "args", "cookies", "form", "values")
                       for x in ast.walk(n)):
                    return True
    return False


# -- routes and apps ---------------------------------------------------------------------------


def _flask_route_apps(project: PyProject, route) -> tuple:
    """(apps the route is served by, certain)."""
    apps = _flask_apps(project)
    keys = {tuple(k) for k in route.meta.get("flask_apps") or []}
    found = [a for a in apps if (a.module, a.name) in keys]
    if found:
        return found, len(found) == len(keys)
    return apps, len(apps) <= 1


def _route_decorators(fn) -> list:
    return [d for d in getattr(fn, "decorator_list", [])
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_ATTRS]


def _route_owner(project: PyProject, route, sym: Optional[Symbol]) -> str:
    """"module.name" of the app or router the route's decorator is on, or ""."""
    if sym is None or not isinstance(sym.node, _FUNC):
        return ""
    decos = _route_decorators(sym.node)
    hit = [d for d in decos if d.lineno == route.line] or (decos if len(decos) == 1 else [])
    return _ref(project, sym.module, hit[0].func.value) if hit else ""


def _asgi_route_apps(project: PyProject, route, sym) -> tuple:
    apps = _asgi_apps(project)
    if len(apps) <= 1:
        return apps, True
    owner = _route_owner(project, route, sym)
    found = [a for a in apps if f"{a.module}.{a.name}" == owner]
    return (found, True) if found else (apps, False)


def _on_all(flags: list, certain: bool) -> int:
    """NONE/REVIEW/CLEAR for something that has to hold on every app that may serve the route."""
    if flags and all(f == CLEAR for f in flags):
        return CLEAR
    if certain:
        return min(flags, default=NONE)
    return REVIEW if any(flags) else NONE


# -- decorators --------------------------------------------------------------------------------


def _limit_call(project: PyProject, module: str, node) -> Optional[tuple]:
    """(limiter, "limit" | "exempt", call or None, module) for `limiter.limit(...)`, `limiter.exempt`,
    or a name bound to a `limiter.shared_limit(...)`."""
    lims = limiters(project)
    call = node if isinstance(node, ast.Call) else None
    target = call.func if call is not None else node
    if isinstance(target, ast.Attribute) and target.attr in ("limit", "shared_limit", "exempt"):
        lim = lims.get(_ref(project, module, target.value))
        if lim is not None:
            return lim, "exempt" if target.attr == "exempt" else "limit", call, module
    if isinstance(node, ast.Name):
        sym = project.resolve(module, node.id)
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if isinstance(value, ast.Call):
            return _limit_call(project, sym.module, value)
    return None


def _explicit_limit(project: PyProject, lim: _Limiter, call: ast.Call, module: str, method: str,
                    apps: list, certain: bool) -> int:
    kws = {k.arg: k.value for k in call.keywords if k.arg}
    covered = kws.get("methods")
    if covered is not None:
        v = cm.read_value(project, module, covered)
        if v.state != "const" or not isinstance(v.value, (list, tuple)):
            return REVIEW
        if method not in {str(x).upper() for x in v.value}:
            return NONE
    node = call.args[0] if call.args else kws.get("limit_value")
    status = _value_status(cm.read_value(project, module, node)) if node is not None else REVIEW
    if {"exempt_when", "deduct_when"} & set(kws) or _filtered(project, lim):
        status = min(status, REVIEW)
    if lim.kind == "slow":
        return min(status, _enabled(project, lim))
    on = []
    for a in apps:
        if (a.module, a.name) in lim.apps:
            on.append(_enabled(project, lim, a))
        else:
            on.append(REVIEW if lim.unknown_app else NONE)
    return min(status, _on_all(on, certain)) if apps else min(status, REVIEW)


def _default_limit(project: PyProject, route, framework: str, sym, served: Optional[tuple] = None) -> int:
    lims = [x for x in limiters(project).values() if x.kind == ("flask" if framework == "flask" else "slow")]
    if not lims:
        return NONE
    if served is not None:
        apps, certain = served
    elif framework == "flask":
        apps, certain = _flask_route_apps(project, route)
    else:
        apps, certain = _asgi_route_apps(project, route, sym)
    flags = []
    for app in apps:
        best = NONE
        for lim in lims:
            status = NONE
            if "default_limits" in lim.kws:
                status = _value_status(cm.read_value(project, lim.site.module, lim.kws["default_limits"]))
            if "application_limits" in lim.kws:
                status = max(status, REVIEW)
            if framework == "flask":
                if (app.module, app.name) not in lim.apps:
                    if lim.unknown_app:
                        best = max(best, REVIEW)
                    continue
                for key in ("RATELIMIT_DEFAULT", "RATELIMIT_APPLICATION"):
                    if key in app.values and app.values[key].state != "absent":
                        status = max(status, _value_status(app.values[key]))
                if not app.complete:
                    status = max(status, REVIEW)
                status = min(status, _enabled(project, lim, app))
            else:
                mws = {m.qualified.rsplit(".", 1)[-1] for m in app.middleware if m.qualified.startswith("slowapi.")}
                if not mws & {"SlowAPIMiddleware", "SlowAPIASGIMiddleware"}:
                    status = min(status, NONE if app.complete else REVIEW)
                status = min(status, _enabled(project, lim))
            if "default_limits_exempt_when" in lim.kws or _filtered(project, lim):
                status = min(status, REVIEW)
            best = max(best, status)
        flags.append(best)
    return _on_all(flags, certain)


def _applied_calls(project: PyProject) -> dict:
    """{target "module.name": [(limit call or None for exempt)]} for `limiter.limit(..)(target)` and
    `limiter.exempt(target)`."""
    def build() -> dict:
        out: dict = {}
        for s in call_sites(project):
            if len(s.call.args) != 1:
                continue
            got = _limit_call(project, s.module, s.call.func)
            if got and got[1] == "limit" and got[2] is not None:
                out.setdefault(_ref(project, s.module, s.call.args[0]), []).append(got)
                continue
            f = s.call.func
            if isinstance(f, ast.Attribute) and f.attr == "exempt" \
                    and _ref(project, s.module, f.value) in limiters(project):
                out.setdefault(_ref(project, s.module, s.call.args[0]), []).append(None)
        return out

    return _cached(project, "_flow_applied", build)


def _mounted_limits(project: PyProject, route, sym, method: str) -> tuple:
    """(status, exempt) from limits applied to one of the route's blueprints or to its handler."""
    mine = {f"{m}.{n}" for m, n in (tuple(k) for k in route.meta.get("flask_owners") or [])}
    if sym is not None:
        mine.add(f"{sym.module}.{sym.qualname}")
    applied = _applied_calls(project)
    status, exempt = NONE, False
    for target in mine:
        for got in applied.get(target, []):
            if got is None:
                exempt = True
                continue
            apps, certain = _flask_route_apps(project, route)
            status = max(status, _explicit_limit(project, got[0], got[2], got[3], method, apps, certain))
    return status, exempt


# -- django-ratelimit --------------------------------------------------------------------------

_RATELIMIT = {"django_ratelimit.decorators.ratelimit": True, "django_ratelimit.ratelimit": True,
              "ratelimit.decorators.ratelimit": False}


def _is_limited_read(node) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr == "limited" and _dotted(node.value).rsplit(".", 1)[-1] == "request"
    return (isinstance(node, ast.Call) and _dotted(node.func) == "getattr" and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant) and node.args[1].value == "limited")


def _denies_when_limited(fn) -> bool:
    if fn is None:
        return False
    names = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and _is_limited_read(n.value)
             for t in n.targets if isinstance(t, ast.Name)}
    return any(isinstance(st, ast.If) and (_is_limited_read(st.test)
                                           or (isinstance(st.test, ast.Name) and st.test.id in names))
               and _denies(st.body) for st in fn.body)


def _ratelimit_status(project: PyProject, module: str, call: ast.Call, method: str, fn) -> int:
    new_package = _RATELIMIT[_qual(project, module, call.func)]
    kws = {k.arg: k.value for k in call.keywords if k.arg}

    def read(name):
        return cm.read_value(project, module, kws[name])

    status = CLEAR
    if "rate" in kws:
        v = read("rate")
        if v.state == "const" and v.value is None:
            return NONE
        if v.state == "unknown":
            status = REVIEW
    if "method" in kws:
        node = kws["method"]
        if _dotted(node).rsplit(".", 1)[-1] not in ("ALL", "UNSAFE"):
            v = read("method")
            got = v.value if isinstance(v.value, (list, tuple)) else [v.value]
            if v.state != "const":
                status = REVIEW
            elif method not in {str(x).upper() for x in got}:
                return NONE
    if "key" in kws:
        v = read("key")
        if v.state != "const" or str(v.value).startswith(("header:", "get:")):
            status = REVIEW  # an unreadable key, or one the client chooses freely
    for view in cm.django_settings(project):
        v = view.get("RATELIMIT_ENABLE")
        if v.state == "const" and not v.value:
            return NONE
        if v.state == "unknown":
            status = REVIEW
    for view in cm.unproven_settings(project):
        v = view.get("RATELIMIT_ENABLE")
        if v.state == "unknown" or (v.state == "const" and not v.value):
            status = REVIEW  # nothing shows it ships, so it neither removes the limit nor is ignored
    block = read("block") if "block" in kws else None
    if block is None:
        if not new_package and not _denies_when_limited(fn):
            return REVIEW
    elif block.state != "const":
        status = REVIEW
    elif not block.value and not _denies_when_limited(fn):
        return NONE
    return status


def _decorator_status(project: PyProject, module: str, node, method: str, fn, route, framework: str) -> tuple:
    """(status, exempts) of one decorator."""
    got = _limit_call(project, module, node)
    if got is not None:
        lim, what, call, mod = got
        if what == "exempt":
            return NONE, True
        if call is None:
            return REVIEW, False
        if framework == "flask":
            apps, certain = _flask_route_apps(project, route)
        else:
            apps, certain = [], True
        status = _explicit_limit(project, lim, call, mod, method, apps, certain)
        if isinstance(fn, _FUNC) and node in fn.decorator_list:
            routed = _route_decorators(fn)
            if routed and fn.decorator_list.index(node) < max(fn.decorator_list.index(r) for r in routed):
                status = min(status, REVIEW)  # above the route: the registered view is not the limited one
        return status, False
    target = node.func if isinstance(node, ast.Call) else node
    q = _qual(project, module, target)
    if q in _RATELIMIT:
        return (_ratelimit_status(project, module, node, method, fn) if isinstance(node, ast.Call) else REVIEW), False
    if q.rsplit(".", 1)[-1] == "method_decorator" and isinstance(node, ast.Call) and node.args:
        name = next((k.value.value for k in node.keywords
                     if k.arg == "name" and isinstance(k.value, ast.Constant)), None)
        if name not in (None, "dispatch", method.lower()):
            return NONE, False
        inner = node.args[0].elts if isinstance(node.args[0], (ast.List, ast.Tuple)) else [node.args[0]]
        return max((_decorator_status(project, module, i, method, fn, route, framework)[0] for i in inner),
                   default=NONE), False
    if q.startswith("rest_framework.") or (isinstance(target, ast.Attribute) and target.attr in _ROUTE_ATTRS):
        return NONE, False
    sym = project.resolve(module, _dotted(target)) if _dotted(target) else None
    if sym is not None and sym.kind == "function":
        if _gates(project, sym.module, sym.node, method, nested=True):
            return CLEAR, False
    name = _dotted(target)
    return (REVIEW if _control_name(name) else NONE), False


# -- fastapi-limiter and other dependencies ----------------------------------------------------

_RATE_DEPS = frozenset({"fastapi_limiter.depends.RateLimiter", "fastapi_limiter.depends.WebSocketRateLimiter"})


def _dep_status(project: PyProject, module: str, node, depth: int = 0) -> int:
    """The status a `dependencies=` value or a parameter default gives."""
    if node is None or depth > 3:
        return NONE
    best = NONE
    if isinstance(node, (ast.Name, ast.Attribute)):
        sym = project.resolve(module, _dotted(node))
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if value is not None:
            return _dep_status(project, sym.module, value, depth + 1)
        return REVIEW if _control_name(_dotted(node)) else NONE
    if isinstance(node, (ast.List, ast.Tuple)):
        return max((_dep_status(project, module, e, depth + 1) for e in node.elts), default=NONE)
    if not isinstance(node, ast.Call):
        return NONE
    q = _qual(project, module, node.func)
    if q in _RATE_DEPS:
        times = [k.value for k in node.keywords if k.arg == "times"]
        unread = any(cm.read_value(project, module, t).state == "unknown" for t in times)
        return REVIEW if unread else CLEAR
    if q.rsplit(".", 1)[-1] in ("Depends", "Security"):
        return max((_dep_status(project, module, a, depth + 1) for a in node.args), default=NONE)
    if _control_name(_dotted(node.func)):
        return REVIEW
    return best


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _routers(project: PyProject) -> tuple:
    """({"module.name": FastAPI/APIRouter constructor site}, {router: [include_router sites]})."""
    def build() -> tuple:
        names = _assigned(project)
        ctors: dict = {}
        mounts: dict = {}
        for s in call_sites(project):
            if s.qualified.rsplit(".", 1)[-1] in ("FastAPI", "APIRouter") and id(s.call) in names:
                ctors[names[id(s.call)]] = s
            f = s.call.func
            if isinstance(f, ast.Attribute) and f.attr == "include_router" and s.call.args:
                mounts.setdefault(_ref(project, s.module, s.call.args[0]), []).append(s)
        return ctors, mounts

    return _cached(project, "_flow_routers", build)


def _fastapi_deps(project: PyProject, route, sym) -> int:
    if sym is None or not isinstance(sym.node, _FUNC):
        return NONE
    fn, module = sym.node, sym.module
    best = NONE
    for d in _route_decorators(fn):
        if d.lineno == route.line or len(_route_decorators(fn)) == 1:
            best = max(best, _dep_status(project, module, _kw(d, "dependencies")))
    a = fn.args
    for node in list(a.defaults) + [x for x in a.kw_defaults if x is not None]:
        best = max(best, _dep_status(project, module, node))
    for p in a.posonlyargs + a.args + a.kwonlyargs:
        if isinstance(p.annotation, ast.Subscript) and _dotted(p.annotation.value).endswith("Annotated") \
                and isinstance(p.annotation.slice, ast.Tuple):
            for node in p.annotation.slice.elts[1:]:
                best = max(best, _dep_status(project, module, node))
    owner = _route_owner(project, route, sym)
    ctors, mounts = _routers(project)
    if owner in ctors:
        best = max(best, _ctor_deps(project, owner))
    best = max(best, _mount_deps(project, mounts.get(owner, []) if owner else []))
    return max(best, _app_deps(project, *_asgi_route_apps(project, route, sym)))


def _ctor_deps(project: PyProject, ref: str) -> int:
    ctor = _routers(project)[0].get(ref)
    return _dep_status(project, ctor.module, _kw(ctor.call, "dependencies")) if ctor else NONE


def _mount_deps(project: PyProject, includes: list) -> int:
    """Every mount of a router has to carry the limit, itself or from its parent."""
    if not includes:
        return NONE
    flags = [max(_dep_status(project, s.module, _kw(s.call, "dependencies")),
                 _ctor_deps(project, _ref(project, s.module, s.call.func.value))) for s in includes]
    return CLEAR if all(f == CLEAR for f in flags) else (REVIEW if any(flags) else NONE)


def _app_deps(project: PyProject, apps: list, certain: bool) -> int:
    return _on_all([_ctor_deps(project, f"{a.module}.{a.name}") for a in apps], certain)


# -- DRF throttles -----------------------------------------------------------------------------

_DRF_PACKAGES = ("rest_framework.", "rest_framework_simplejwt.", "dj_rest_auth.", "djoser.", "knox.")
_NO_DEFAULT = frozenset({"rest_framework.authtoken.views.obtain_auth_token",
                         "rest_framework.authtoken.views.ObtainAuthToken"})
_THROTTLE_BASES = {"AnonRateThrottle": "anon", "UserRateThrottle": "user", "SimpleRateThrottle": "",
                   "ScopedRateThrottle": "scoped"}


def drf_rates(project: PyProject) -> list:
    """(REST_FRAMEWORK dict or None, readable) of every settings module."""
    out = []
    for view in cm.django_settings(project):
        v = view.get("REST_FRAMEWORK")
        if v.state == "absent":
            out.append(({}, view.complete))
            continue
        value = v.value if v.state == "const" else v.full
        out.append((value, True) if isinstance(value, dict) else (None, False))
    return out


def _throttle(project: PyProject, module: str, node, scope: bool) -> int:
    """One throttle class (a name node or a dotted-path string)."""
    if isinstance(node, str):
        name = node
        owner, _, leaf = name.rpartition(".")
        mod = project.module(owner)
        sym = project.symbols(mod.name).get(leaf) if mod is not None else None
    else:
        sym = project.resolve(module, _dotted(node)) if _dotted(node) else None
        name = _qual(project, module, node)
    if sym is not None and sym.kind == "class":
        chain = _chain(project, sym)
        leaves = {_qual(project, c.module, b).rsplit(".", 1)[-1] for c in chain for b in c.node.bases
                  if _qual(project, c.module, b).startswith("rest_framework.")}
        kinds = [_THROTTLE_BASES[x] for x in leaves if x in _THROTTLE_BASES]
        if not kinds or _method(project, sym, "allow_request") or _class_attr(project, sym, "rate"):
            return REVIEW
        return NONE if "scoped" in kinds and not scope else CLEAR
    leaf = name.rsplit(".", 1)[-1]
    if not name.startswith("rest_framework.throttling.") or leaf not in _THROTTLE_BASES:
        return REVIEW
    kind = _THROTTLE_BASES[leaf]
    if kind == "scoped":
        return CLEAR if scope else NONE
    for conf, _readable in drf_rates(project):
        rates = (conf or {}).get("DEFAULT_THROTTLE_RATES")
        if isinstance(rates, dict) and kind in rates and rates[kind] is None:
            return NONE
    return CLEAR if kind else REVIEW


def _default_throttle(project: PyProject, scope: bool) -> int:
    flags = []
    for conf, readable in drf_rates(project):
        if conf is None:
            flags.append(REVIEW)
            continue
        classes = conf.get("DEFAULT_THROTTLE_CLASSES")
        if classes is None:
            flags.append(NONE if readable else REVIEW)
            continue
        if not isinstance(classes, (list, tuple)):
            flags.append(REVIEW)
            continue
        rates = conf.get("DEFAULT_THROTTLE_RATES")
        if rates is None or (isinstance(rates, dict) and not any(v is not None for v in rates.values())):
            flags.append(NONE if readable else REVIEW)
            continue
        got = max((_throttle(project, "", c, scope) if isinstance(c, str) else REVIEW for c in classes),
                  default=NONE)
        flags.append(min(got, CLEAR if isinstance(rates, dict) else REVIEW))
    if flags and all(f == CLEAR for f in flags):
        return CLEAR
    return REVIEW if any(flags) else NONE


def _line_calls(project: PyProject, route) -> list:
    """(module, call) for the calls on the route's registration line."""
    mod = project.module_for_rel(str(route.file))
    if mod is None:
        return []

    def build() -> dict:
        out: dict = {}
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, ast.Call):
                out.setdefault(n.lineno, []).append((mod.name, n))
        return out

    return _cached(project, f"_flow_lines:{mod.name}", build).get(route.line, [])


def _drf_status(project: PyProject, route, sym: Optional[Symbol], fn) -> int:
    cls = sym if sym is not None and sym.kind == "class" else None
    q = ""
    if sym is None:
        calls = _line_calls(project, route)
        mod = project.module_for_rel(str(route.file))
        q = project.qualify(mod.name, str(route.handler_name)) if mod is not None and calls else ""
        if not q.startswith(_DRF_PACKAGES):
            return NONE
        listed, scope = None, False
    elif cls is not None:
        chain = _chain(project, cls)
        external = [_qual(project, c.module, b) for c in chain for b in c.node.bases]
        if not any(x.startswith(_DRF_PACKAGES) for x in external):
            return NONE
        if _method(project, cls, "get_throttles") or _method(project, cls, "check_throttles"):
            return REVIEW
        own = _class_attr(project, cls, "throttle_classes")
        listed = (own[0].module, own[1]) if own else None
        got = _class_attr(project, cls, "throttle_scope")
        scope = got is not None and not (isinstance(got[1], ast.Constant) and not got[1].value)
        kind = str(route.meta.get("view_kind", ""))
        if kind.startswith("action:"):
            action = _method(project, cls, kind.partition(":")[2])
            for d in action[1].decorator_list if action else []:
                if isinstance(d, ast.Call) and _kw(d, "throttle_classes") is not None:
                    listed = (action[0].module, _kw(d, "throttle_classes"))
                if isinstance(d, ast.Call) and _kw(d, "throttle_scope") is not None:
                    scope = True
        if listed is None and any(x in _NO_DEFAULT for x in external):
            return NONE
    else:
        if fn is None:
            return NONE
        decos = {_qual(project, sym.module, d.func if isinstance(d, ast.Call) else d): d for d in fn.decorator_list}
        if not any(k.rsplit(".", 1)[-1] == "api_view" for k in decos):
            return NONE
        d = next((v for k, v in decos.items() if k.rsplit(".", 1)[-1] == "throttle_classes"), None)
        listed = (sym.module, d.args[0]) if isinstance(d, ast.Call) and d.args else None
        scope = False
    for mod, call in _line_calls(project, route):
        if _kw(call, "throttle_classes") is not None:
            listed = (mod, _kw(call, "throttle_classes"))
    if q in _NO_DEFAULT:
        return NONE
    if listed is None:
        return _default_throttle(project, scope)
    module, node = listed
    if not isinstance(node, (ast.List, ast.Tuple)):
        return REVIEW
    return max((_throttle(project, module, e, scope) for e in node.elts), default=NONE)


def _axes(project: PyProject) -> int:
    flags = []
    for view in cm.django_settings(project):
        v = view.get("INSTALLED_APPS")
        items = v.value if isinstance(v.value, (list, tuple)) else []
        on = view.get("AXES_ENABLED")
        if any(isinstance(x, str) and x.split(".")[0] == "axes" for x in items):
            flags.append(NONE if on.state == "const" and not on.value else (REVIEW if on.state == "unknown" else CLEAR))
        else:
            flags.append(REVIEW if v.state == "unknown" else NONE)
    if flags and all(f == CLEAR for f in flags):
        return CLEAR
    return REVIEW if any(flags) else NONE


# -- CAPTCHA -----------------------------------------------------------------------------------

_CAPTCHA_URL = re.compile(r"(?i)recaptcha|hcaptcha|turnstile|captcha")
_CAPTCHA_FIELDS = re.compile(r"(?i)^((re|h)?captcha|turnstile)(v[23])?field$")
_VERIFY = frozenset({"verify", "validate", "check", "siteverify"})
_NOT_A_CHECK = frozenset({"enabled", "disabled", "required", "needed"})
_VALIDATE = frozenset({"is_valid", "validate_on_submit", "validate"})
_STOP_CALLS = frozenset({"abort", "exit"})
_EFFECTS = frozenset({"login", "login_user", "create_user", "save", "commit", "send_mail", "create"})
_BENIGN = frozenset({"render", "render_template", "redirect", "jsonify", "flash", "url_for", "JsonResponse",
                     "HttpResponse", "TemplateResponse", "render_to_string", "make_response", "messages"})


def _stops(st) -> bool:
    if isinstance(st, (ast.Return, ast.Raise, ast.Continue)):
        return True
    if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
        return _dotted(st.value.func).rsplit(".", 1)[-1] in _STOP_CALLS
    if isinstance(st, ast.If):
        return _denies(st.body) and _denies(st.orelse)
    return False


def _denies(body: list) -> bool:
    return any(_stops(st) for st in body)


def _benign(stmts: list) -> bool:
    for st in stmts:
        for n in ast.walk(st):
            if isinstance(n, ast.Call) and not set(_dotted(n.func).split(".")) & _BENIGN:
                return False
    return True


class _Gate:
    """Whether `fn` denies when a CAPTCHA (or captcha-form) check fails."""

    def __init__(self, project: PyProject, module: str, fn, method: str, forms: bool = True, depth: int = 0):
        self.project, self.module, self.fn, self.forms, self.depth = project, module, fn, forms, depth
        self.method = method
        self.tainted: set = set()
        self.form_vars: set = set()
        assigns = [n for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.NamedExpr))]
        assigns.sort(key=lambda n: n.lineno)
        for n in assigns:
            names = {x.id for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
                     for x in ast.walk(t) if isinstance(x, ast.Name)}
            if forms and isinstance(n.value, ast.Call) and self._captcha_form(n.value.func) \
                    and _kw(n.value, "partial") is None:
                self.form_vars |= names
            elif self.derived(n.value):
                self.tainted |= names

    def _captcha_form(self, func) -> bool:
        sym = self.project.resolve(self.module, _dotted(func)) if _dotted(func) else None
        return sym is not None and sym.kind == "class" and captcha_form(self.project, sym)

    def source(self, call: ast.Call) -> bool:
        name = _qual(self.project, self.module, call.func) or _dotted(call.func)
        if isinstance(call.func, ast.Attribute) and call.func.attr in _VALIDATE:
            base = call.func.value
            if isinstance(base, ast.Name) and base.id in self.form_vars:
                return True
            if self.forms and isinstance(base, ast.Call) and self._captcha_form(base.func) \
                    and _kw(base, "partial") is None:
                return True
        if _verifier_name(name) and not (_dotted(call.func) and self._is_class(call.func)):
            return True
        for node in list(call.args) + [k.value for k in call.keywords]:
            if isinstance(node, (ast.Constant, ast.Name, ast.Attribute)):
                v = cm.read_value(self.project, self.module, node)
                if isinstance(v.value, str) and v.value.startswith("http") and _CAPTCHA_URL.search(v.value):
                    return True
        if self.depth < 2 and _dotted(call.func):
            sym = self.project.resolve(self.module, _dotted(call.func))
            if sym is not None and sym.kind == "function":
                return self._returns_check(sym)
        return False

    def _returns_check(self, sym: Symbol) -> bool:
        """The callee returns something derived from a CAPTCHA check (computed once per depth)."""
        memo = _cached(self.project, "_flow_returns", dict)
        key = (id(sym.node), self.depth)
        if key not in memo:
            memo[key] = False  # a recursive call is no evidence
            inner = _Gate(self.project, sym.module, sym.node, self.method, self.forms, self.depth + 1)
            memo[key] = any(isinstance(n, ast.Return) and n.value is not None and inner.derived(n.value)
                            for n in ast.walk(sym.node))
        return memo[key]

    def _is_class(self, func) -> bool:
        sym = self.project.resolve(self.module, _dotted(func))
        return sym is not None and sym.kind == "class"

    def derived(self, expr) -> bool:
        return any((isinstance(n, ast.Name) and n.id in self.tainted)
                   or (isinstance(n, ast.Call) and self.source(n)) for n in ast.walk(expr))

    def polarity(self, test) -> Optional[bool]:
        """False: the test is true when the check FAILED. True: true when it passed. None: unrelated."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            r = self.polarity(test.operand)
            return None if r is None else not r
        if isinstance(test, ast.BoolOp):
            rs = [self.polarity(v) for v in test.values]
            if isinstance(test.op, ast.Or):
                return False if False in rs else None  # any failing operand is enough to deny
            return True if True in rs else None  # passing needs the check among others
        if not self.derived(test):
            return None
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, right = test.ops[0], test.comparators[0]
            if isinstance(op, (ast.Lt, ast.LtE)):
                return False
            if isinstance(right, ast.Constant) and right.value in (True, False, None):
                same = isinstance(op, (ast.Is, ast.Eq))
                return same if right.value else not same
        return True

    def gated(self, body: list, nested: bool = False) -> bool:
        for i, st in enumerate(body):
            if any(isinstance(n, ast.Call) and _dotted(n.func).rsplit(".", 1)[-1] in _EFFECTS
                   for earlier in body[:i] for n in ast.walk(earlier)):
                return False  # the account or data is changed before the check
            if isinstance(st, ast.If):
                passed = self.polarity(st.test)
                rest = body[i + 1:]
                if passed is False and _denies(st.body):
                    return True
                if passed is True and (_denies(st.orelse)
                                       or (_benign(rest) and (not nested or bool(rest)))
                                       or (_denies(st.body) and _denies(rest) and rest and isinstance(rest[-1], ast.Raise))):
                    return True
                if passed is None and self._always(st.test) and self.gated(st.body, True):
                    return True
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                if self.gated(st.body, True):
                    return True
            elif isinstance(st, ast.Try):
                if all(_denies(h.body) for h in st.handlers) and self.gated(st.body, True):
                    return True
            elif isinstance(st, ast.Expr) and isinstance(st.value, (ast.Call, ast.Await)):
                call = st.value.value if isinstance(st.value, ast.Await) else st.value
                if not isinstance(call, ast.Call):
                    continue
                if isinstance(call.func, ast.Attribute) and call.func.attr == "is_valid" and self.source(call) \
                        and isinstance(_kw(call, "raise_exception"), ast.Constant) \
                        and _kw(call, "raise_exception").value is True:
                    return True
                sym = self.project.resolve(self.module, _dotted(call.func)) if _dotted(call.func) else None
                if self.depth < 2 and sym is not None and sym.kind == "function" and \
                        _Gate(self.project, sym.module, sym.node, self.method, self.forms,
                              self.depth + 1).raises_on_failure():
                    return True
        return False

    def raises_on_failure(self) -> bool:
        return any(isinstance(st, ast.If) and self.polarity(st.test) is False
                   and any(isinstance(x, ast.Raise) or (isinstance(x, ast.Expr) and _stops(x)) for x in st.body)
                   for st in self.fn.body)

    def _always(self, test) -> bool:
        """A method check that every request with the method being judged passes."""
        if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Attribute) and test.left.attr == "method"
                and isinstance(test.ops[0], (ast.Eq, ast.In))):
            return False
        right = test.comparators[0]
        named = right.elts if isinstance(right, (ast.Tuple, ast.List, ast.Set)) else [right]
        return any(isinstance(x, ast.Constant) and str(x.value).upper() == self.method for x in named)


def _verifier_name(name: str) -> bool:
    """A CAPTCHA name whose last part says it verifies something (not `captcha_enabled`, `new_captcha`)."""
    if not any("captcha" in w or w == "turnstile" for w in words(name)):
        return False
    leaf = name.rsplit(".", 1)[-1]
    found = set(words(leaf))
    return leaf == "create_assessment" or bool(found & _VERIFY and not found & _NOT_A_CHECK)


def _mentions_captcha(project: PyProject) -> bool:
    """No module names a CAPTCHA at all: there is no check to look for."""
    return _cached(project, "_flow_captcha", lambda: any(
        re.search(r"(?i)captcha|turnstile", m.pf.text) for m in app_modules(project)))


def _gates(project: PyProject, module: str, fn, method: str, nested: bool = False) -> bool:
    if fn is None or not _mentions_captcha(project):
        return False
    if not nested:
        return _Gate(project, module, fn, method).gated(fn.body)
    # a decorator: the gate is in the wrapper it builds
    return any(_Gate(project, module, f, method).gated(f.body) for f in ast.walk(fn) if isinstance(f, _FUNC))


def captcha_form(project: PyProject, cls: Symbol) -> bool:
    for c in _chain(project, cls):
        for st in c.node.body:
            value = getattr(st, "value", None) if isinstance(st, (ast.Assign, ast.AnnAssign)) else None
            if isinstance(value, ast.Call) and _CAPTCHA_FIELDS.match(_dotted(value.func).rsplit(".", 1)[-1]) \
                    and getattr(_kw(value, "required"), "value", True) is not False:
                return True
    return False


_LOGIN_VIEW = "django.contrib.auth.views.LoginView"


def _form_view(project: PyProject, route, sym: Optional[Symbol], method: str) -> bool:
    """A generic form view validates its form itself: `authentication_form` (LoginView) or
    `form_class`, from `as_view(...)` or else from the class."""
    if method != "POST" or (sym is not None and sym.kind != "class"):
        return False
    calls = []
    # The route line's calls and the calls nested in them, so a path() split over lines is read too.
    nested = {id(c): (m, c) for m, o in _line_calls(project, route) for c in ast.walk(o) if isinstance(c, ast.Call)}
    for mod, call in nested.values():
        f = call.func
        if not (isinstance(f, ast.Attribute) and f.attr == "as_view"):
            continue
        if sym is None:
            same = _dotted(f.value).rsplit(".", 1)[-1] in str(route.handler_name)
        else:
            got = project.resolve(mod, _dotted(f.value)) if _dotted(f.value) else None
            same = got is not None and got.node is sym.node
        if same:
            calls.append((mod, call))
    if sym is None:
        if not calls or any(_qual(project, m, c.func.value) != _LOGIN_VIEW for m, c in calls):
            return False
        login = True
    else:
        if any(_method(project, sym, n) for n in ("post", "dispatch", "get_form_class", "get_form")):
            return False
        bases = {_qual(project, c.module, b) for c in _chain(project, sym) for b in c.node.bases}
        if not any(b.startswith("django.") and b.endswith(("FormView", "CreateView", "LoginView")) for b in bases):
            return False
        login = any(b.endswith("LoginView") for b in bases)
    names = ("authentication_form", "form_class") if login else ("form_class",)

    def chosen(mod, call) -> Optional[tuple]:
        for name in names:
            node = _kw(call, name) if call is not None else None
            if node is not None:
                got = (mod, node)
            else:
                attr = _class_attr(project, sym, name) if sym is not None else None
                got = (attr[0].module, attr[1]) if attr else None
            if got and not (isinstance(got[1], ast.Constant) and got[1].value is None):
                return got
        return None

    def captcha(got: Optional[tuple]) -> bool:
        form = project.resolve(got[0], _dotted(got[1])) if got and _dotted(got[1]) else None
        return form is not None and form.kind == "class" and captcha_form(project, form)

    return all(captcha(chosen(m, c)) for m, c in calls or [(None, None)])


# -- global controls known only by name ----------------------------------------------------------


def _global_hint(project: PyProject, route, framework: str) -> bool:
    """A middleware or before-request hook whose name suggests a limit."""
    if framework == "django":
        for view in cm.django_settings(project):
            v = view.get("MIDDLEWARE")
            for item in v.value if isinstance(v.value, (list, tuple)) else []:
                if isinstance(item, str) and not item.startswith(("django_ratelimit.", "axes.")) \
                        and _control_name(item.rsplit(".", 1)[-1]):
                    return True
        return False
    if framework == "fastapi":
        return any(_control_name(m.qualified.rsplit(".", 1)[-1]) and not m.qualified.startswith("slowapi.")
                   for a in cm.asgi_apps(project) for m in a.middleware)
    hit = project.__dict__.get("_flow_hooks")
    if hit is None:
        hit = project.__dict__["_flow_hooks"] = any(
            isinstance(n, _FUNC) and _control_name(n.name) and any(
                isinstance(d, ast.Attribute) and d.attr in ("before_request", "before_app_request")
                for d in n.decorator_list)
            for mod in app_modules(project) for n in ast.walk(mod.pf.tree))
    return hit


# -- the rule ----------------------------------------------------------------------------------


def _route_status(project: PyProject, route, framework: str, flow: str, methods: list) -> int:
    sym = handler(project, route)
    units = _units(project, sym, methods, framework)
    results = []
    for i, (fn, module, decos) in enumerate(units):
        method = methods[i]
        status, exempt = (_mounted_limits(project, route, sym, method) if framework == "flask"
                          else (NONE, False))
        for mod, d in decos:
            got, ex = _decorator_status(project, mod, d, method, fn, route, framework)
            status, exempt = max(status, got), exempt or ex
        if framework in ("flask", "fastapi"):
            default = _default_limit(project, route, framework, sym)
            status = max(status, min(default, REVIEW) if exempt and status else (NONE if exempt else default))
        if framework == "fastapi":
            status = max(status, _fastapi_deps(project, route, sym))
        if framework == "django":
            status = max(status, _drf_status(project, route, sym, fn))
            for mod, call in _line_calls(project, route):
                if isinstance(call.func, ast.Call) and _qual(project, mod, call.func.func) in _RATELIMIT:
                    status = max(status, _ratelimit_status(project, mod, call.func, method, fn))
            if flow == "login":
                status = max(status, _axes(project))
            if _form_view(project, route, sym, method):
                status = CLEAR
        if status < CLEAR and fn is not None:
            if _gates(project, module, fn, method):
                status = CLEAR
            elif any(isinstance(n, ast.Call) and _control_name(_dotted(n.func)) for st in fn.body for n in ast.walk(st)
                     if "captcha" not in _dotted(getattr(n, "func", n)).lower()):
                status = max(status, REVIEW)
        results.append(status)
    result = min(results)
    if result == NONE and (_global_hint(project, route, framework)
                           or any(_control_name(g) for g in route.auth_decorators)):
        result = REVIEW
    return result


def _finding(uncovered: list, where: str, file, line: int, route=None, api=None):
    """One finding for `[(flow, status)]`: medium when any flow has no control at all."""
    flows = ", ".join(f for f, _ in uncovered)
    review = all(status == REVIEW for _, status in uncovered)
    text = (f"{where} looks like a {' / '.join(f for f, _ in uncovered)} flow, which is worth automating against "
            "(guessing, stuffing, spam or abuse), and ")
    text += ("a rate limit or anti-automation control could not be confirmed to cover it." if review
             else "no rate limit or anti-automation control covering it was found.")
    text += " Add a per-route limit, a throttle, or a CAPTCHA whose failure denies the request."
    title = f"Anti-automation not confirmed on {flows} flow" if review else f"No anti-automation on {flows} flow"
    return py_finding(RULE, "low" if review else "medium", title,
                      text, str(file), line, route=route, confidence="REVIEW" if review else None, api_surface=api)


def business_flows(project: PyProject, routes: list, framework: str) -> list:
    if framework not in ("flask", "fastapi", "django"):
        return []
    out: list = []
    for route in routes:
        if route.meta.get("kind") in ("ws", "static"):
            continue
        verbs = [m.upper() for m in route.methods if m.upper() in _MUTATING]
        if route.meta.get("methods_unknown"):
            verbs = [v.upper() for v in route.meta.get("methods_seen", []) if v.upper() in _MUTATING] or ["POST"]
        flows = flows_of(_path_words(route.path) | _handler_words(route.handler_name))
        if not verbs or not flows or dev_route(project, route):
            continue
        project.__dict__.setdefault(_FLOW_KEY, set()).update(flows)
        uncovered = []
        for f in flows:
            st = _route_status(project, route, framework, f, verbs)
            # a flask wrapper hides the methods: a control for named methods only may miss the one in use
            if st == CLEAR and framework == "flask" and route.meta.get("methods_unknown") \
                    and _route_status(project, route, framework, f, [*verbs, "OTHER"]) != CLEAR:
                st = REVIEW
            if st != CLEAR:
                uncovered.append((f, st))
        if uncovered:
            out.append(_finding(uncovered, f"Route {'/'.join(verbs)} {route.path}", route.file, route.line, route,
                                route.meta.get("api_surface")))
    return out + _library_flows(project, routes, framework)


# -- auth routes a library mounts ----------------------------------------------------------------

# include() target -> (flows, the throttle scope its views set, or None when they are not DRF views)
_DJANGO_MOUNTS = {
    "django.contrib.auth.urls": (("password reset", "login"), None),
    "djoser.urls": (("password reset", "signup"), False),
    "djoser.urls.jwt": (("login",), False),
    "djoser.urls.authtoken": (("login",), False),
    "dj_rest_auth.urls": (("password reset", "login"), True),
    "dj_rest_auth.registration.urls": (("signup",), True),
}
# fastapi-users router factories
_FASTAPI_MOUNTS = {"get_auth_router": "login", "get_register_router": "signup",
                   "get_reset_password_router": "password reset", "get_verify_router": "one-time code"}


def _live(project: PyProject, site) -> bool:
    mod = project.module(site.module)
    return mod is not None and not skip_file(mod.pf.rel.replace("\\", "/")) \
        and id(site.call) not in dev_nodes(project, mod)


def _django_mounts(project: PyProject) -> list:
    """(file, line, mounted name, flow, status)"""
    out = []
    for s in call_sites(project):
        call = s.call
        if s.qualified.rsplit(".", 1)[-1] != "include" or not call.args or not _live(project, s):
            continue
        node = call.args[0].elts[0] if isinstance(call.args[0], ast.Tuple) and call.args[0].elts else call.args[0]
        target = node.value if isinstance(node, ast.Constant) else _qual(project, s.module, node)
        if not isinstance(target, str) or target not in _DJANGO_MOUNTS:
            continue
        flows, scope = _DJANGO_MOUNTS[target]
        for flow in flows:
            status = NONE if scope is None else _default_throttle(project, scope)
            if flow == "login":
                status = max(status, _axes(project))
            if status == NONE and _global_hint(project, None, "django"):
                status = REVIEW
            out.append((project.module(s.module).pf.rel, call.lineno, target, flow, status))
    return out


def _uses_fastapi_users(project: PyProject) -> bool:
    return any((isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "fastapi_users")
               or (isinstance(n, ast.Import) and any(a.name.split(".")[0] == "fastapi_users" for a in n.names))
               for mod in app_modules(project) for n in ast.walk(mod.pf.tree))


def _fastapi_mounts(project: PyProject) -> list:
    """(file, line, mounted name, flow, status)"""
    sites = [s for s in call_sites(project) if isinstance(s.call.func, ast.Attribute)
             and s.call.func.attr in _FASTAPI_MOUNTS and _live(project, s)]
    if not sites or not _uses_fastapi_users(project):
        return []
    _ctors, mounts = _routers(project)
    names = _assigned(project)
    apps = _asgi_apps(project)
    out = []
    for s in sites:
        flow = _FASTAPI_MOUNTS[s.call.func.attr]
        includes = [i for group in mounts.values() for i in group if i.call.args[0] is s.call]
        if id(s.call) in names:  # `router = users.get_auth_router(..)`, included by name
            includes += mounts.get(names[id(s.call)], [])
        for inc in includes or [None]:
            status, served = NONE, (apps, len(apps) <= 1)
            if inc is not None:
                owner = _ref(project, inc.module, inc.call.func.value)
                status = _mount_deps(project, [inc])
                mine = [a for a in apps if f"{a.module}.{a.name}" == owner]
                if mine:
                    served = (mine, True)
                else:  # mounted on a router: its own mounts may carry the limit
                    status = max(status, _mount_deps(project, mounts.get(owner, [])))
            status = max(status, _app_deps(project, *served),
                         _default_limit(project, None, "fastapi", None, served))
            if status == NONE and _global_hint(project, None, "fastapi"):
                status = REVIEW
            site = inc or s
            out.append((project.module(site.module).pf.rel, site.call.lineno, s.call.func.attr, flow, status))
    return out


def _library_flows(project: PyProject, routes: list, framework: str) -> list:
    finder = {"django": _django_mounts, "fastapi": _fastapi_mounts}.get(framework)
    lines: dict = {}
    for file, line, name, flow, status in finder(project) if finder else []:
        project.__dict__.setdefault(_FLOW_KEY, set()).add(flow)
        names, flows = lines.setdefault((file, line), ([], {}))
        if name not in names:
            names.append(name)
        flows[flow] = min(status, flows.get(flow, CLEAR))
    out = []
    for (file, line), (names, flows) in lines.items():
        uncovered = [(f, st) for f, st in flows.items() if st != CLEAR]
        if uncovered:
            out.append(_finding(uncovered, f"The library routes mounted by {', '.join(names)}", file, line,
                                api=any_api(routes)))
    return out


# -- note ---------------------------------------------------------------------------------------

_LIBRARIES = ("flask_limiter", "slowapi", "fastapi_limiter", "django_ratelimit", "ratelimit", "axes",
              "django_recaptcha", "captcha", "hcaptcha", "django_hcaptcha", "turnstile",
              "flask_wtf.recaptcha", "flask_wtf.RecaptchaField", "rest_framework.throttling")


def _uses_library(project: PyProject) -> bool:
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            names: list = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names = [n.module] + [f"{n.module}.{a.name}" for a in n.names]
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith("http") \
                    and _CAPTCHA_URL.search(n.value):
                return True
            if any(x == lib or x.startswith(lib + ".") for x in names for lib in _LIBRARIES):
                return True
    for view in cm.django_settings(project):
        v = view.get("INSTALLED_APPS")
        if any(isinstance(x, str) and x.split(".")[0] in _LIBRARIES
               for x in (v.value if isinstance(v.value, (list, tuple)) else [])):
            return True
    return any((conf or {}).get("DEFAULT_THROTTLE_CLASSES") for conf, _ in drf_rates(project))


def flow_note(project: PyProject) -> Optional[str]:
    flows = project.__dict__.get(_FLOW_KEY)
    if not flows or _uses_library(project):
        return None
    listed = ", ".join(n for n, _ in FLOWS if n in flows)
    return f"No rate-limiting or anti-automation library was found for: {listed}."


# -- Lambda -------------------------------------------------------------------------------------


def _refuse_code(project: PyProject, written: tuple, block, code: str) -> None:
    """A Lambda code file outside the project: noted at the Terraform block that names it."""
    file = str(getattr(block, "file", "") or "Terraform")
    rel = under({os.path.normcase(s) for s in written}, file)
    refuse(project, rel or file, getattr(block, "line", 0) or 0, code)


def _terraform_paths(project: PyProject) -> dict:
    """{code file (posix, relative): API Gateway route paths that integrate its function}."""
    try:
        from checks import tf_graph
        root = Path(project.root)
        if not any(True for _ in tf_graph.iter_tf_files(root)):
            return {}
        tf = tf_graph.load(root)
    except Exception:
        return {}

    def attr(b, name) -> str:
        a = b.attr(name)
        return a.value if a else ""

    out: dict = {}
    for lam in tf.lambdas:
        if len(lam.block.labels) < 2:
            continue
        ref = re.compile(rf"\baws_lambda_function\.{re.escape(lam.block.labels[1])}\.")
        paths: list = []
        for b in tf.by_type.get("aws_apigatewayv2_integration", []):
            if ref.search(attr(b, "integration_uri")):
                use = re.compile(rf"\baws_apigatewayv2_integration\.{re.escape(b.labels[1])}\.")
                paths += [attr(r, "route_key").strip('"').split(" ", 1)[-1]
                          for r in tf.by_type.get("aws_apigatewayv2_route", []) if use.search(attr(r, "target"))]
        for b in tf.by_type.get("aws_api_gateway_integration", []):
            if ref.search(attr(b, "uri")):
                m = re.search(r"aws_api_gateway_resource\.([\w-]+)\.", attr(b, "resource_id"))
                paths += [attr(r, "path_part").strip('"') for r in tf.by_type.get("aws_api_gateway_resource", [])
                          if m and len(r.labels) > 1 and r.labels[1] == m.group(1)]
        for code in lam.code_files:
            # absolute and finished, but named by scanned Terraform: compared with the root on its text
            written = root_spellings(project)
            path = in_root(written, os.path.normpath(str(code)))
            if path is None:
                _refuse_code(project, written, lam.block, str(code))
                continue
            try:
                rel = path.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
            out.setdefault(rel, []).extend(paths)
    return out


def lambda_flows(project: PyProject, entry_points: list) -> list:
    from checks.py.rules_object import _trigger
    from languages.python.lambda_analyzer import _is_api_trigger
    out: list = []
    paths = _terraform_paths(project) if entry_points else {}
    for ep in entry_points:
        if _trigger(project, ep) == "event":
            continue
        rel = str(ep.file).replace("\\", "/")
        if skip_file(rel):
            continue
        p = PurePosixPath(rel)
        found = _handler_words(ep.handler_name.rpartition(".")[2]) | set(words(p.stem)) | set(words(p.parent.name))
        for route_path in paths.get(rel, []):
            found |= _path_words(route_path)
        flows = flows_of(found)
        if flows:
            project.__dict__.setdefault(_FLOW_KEY, set()).update(flows)
            f = _finding([(flow, REVIEW) for flow in flows], f"Lambda handler {ep.handler_name}", ep.file, ep.line,
                         api=_is_api_trigger(ep))
            f.description += " API Gateway throttling and WAF rules are not visible in code."
            out.append(f)
    return out
