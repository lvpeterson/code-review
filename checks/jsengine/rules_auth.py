"""Auth rules on the three-state resolution: JS-AUTHZ-001 (route without
authentication, or authentication that could not be resolved) and JS-AUTHZ-002
(auth-looking middleware that never denies a request)."""
from __future__ import annotations

from checks.jsengine import auth, project
from checks.jsengine.findings import js_finding
from checks.jsengine.routes_express import RouterEvent
from core.models import Finding, Route


_GAPS_NOTE = (
    "Some routes were counted as protected, so they have no finding. That can be wrong, for example: "
    "(1) the login check is added on a path that comes from a "
    "package under a name the scanner does not know (`app.use(require('my-settings').prefix, auth)`), so "
    "it covers only that path; (2) a function assigns another router to its own parameter before it adds "
    "the login check, so the router it was called with has none; (3) a test file replaces the login check "
    "and is loaded through a renamed `module.require` or `import.meta`; (4) the client address is "
    "written indirectly, or a validation schema is changed by a hidden getter or `eval`; (5) a Next.js "
    "handler gives better-auth `getSession` headers that the code built itself; (6) an Express error "
    "handler that calls `next()` after a refused login is added inside `require('./errors')(app)` or by a "
    "package that is given the app. "
    "Other cases: languages/javascript/README.md, "
    "\"Known gaps with both switches off\".")


def _route_findings(model, route: Route, context, resolve) -> list[Finding]:
    state = resolve(model, route, context)
    api = bool(route.meta.get("api_surface"))
    # A finding is REVIEW when any file whose code was considered is approximate or degraded.
    review = "REVIEW" if any(project.is_review(model, f) for f in state.files) else None
    where = f"{'/'.join(route.methods)} {route.path}"
    if state.state == "protected":
        if _GAPS_NOTE not in model.notes:
            model.notes.append(_GAPS_NOTE)
        return []
    if route.explicit_access == "PermitAll":  # declared public
        return []
    severity = route.meta.get("auth_severity", "medium")
    if state.state == "unprotected":
        return [js_finding(
            "JS-AUTHZ-001", severity, "Route has no authentication",
            f"{where} has no authentication middleware before its handler.",
            route.file, route.line, model=model, route=route, api_surface=api, confidence=review)]
    why = "\n".join(f"- {r}" for r in state.reasons)
    return [js_finding(
        "JS-AUTHZ-001", severity, "Route authentication could not be resolved",
        f"{where}: the engine could not prove whether authentication runs before this "
        f"handler. Verify manually. Considered:\n{why}",
        route.file, route.line, model=model, route=route, api_surface=api, confidence="REVIEW")]


def event_never_denies(model, events: dict[str, list[RouterEvent]]) -> list[tuple[str, int, str, str]]:
    """(file, line, name, fid) of the middleware of the events that looks like auth and never denies."""
    seen: dict[tuple, str] = {}
    for evs in events.values():
        for ev in evs:
            args = ev.args if ev.kind == "use" else ev.args[:-1]
            for a in args:
                try:
                    c = auth.classify_full(model, ev.file, a, ev.fn, koa=ev.koa)
                except RecursionError:
                    auth.too_deep(model, ev.file, ev.line)
                    continue
                for rel, line, name, fid in c.never:
                    seen.setdefault((rel, fid), (line, name))
    return [(rel, line, name, fid) for (rel, fid), (line, name) in seen.items()]


def _never_findings(model, found) -> list[Finding]:
    out = []
    for rel, line, name, _ in sorted(found, key=lambda x: (x[0], x[1])):
        out.append(js_finding(
            "JS-AUTHZ-002", "high", "Auth middleware never denies a request",
            f"{name} looks like authentication middleware but no path denies the request "
            f"(no 401/403 response, no thrown auth error, no redirect to login, no next(error)); "
            f"routes behind it are not protected.",
            rel, line, model=model))
    return out


def check(model, routes: list[Route], context, *, resolve=None, never=event_never_denies) -> list[Finding]:
    """`resolve(model, route, context) -> AuthState` (default `auth.resolve`) and
    `never(model, context)` are the framework's; `context` is whatever they read, router events here."""
    resolve = resolve or auth.resolve
    findings: list[Finding] = []
    for route in routes:
        findings += _route_findings(model, route, context, resolve)
    findings += _never_findings(model, never(model, context))
    return findings
