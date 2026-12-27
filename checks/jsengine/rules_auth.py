"""Auth rules on the three-state resolution: JS-AUTHZ-001 (route without
authentication, or authentication that could not be resolved) and JS-AUTHZ-002
(auth-looking middleware that never denies a request)."""
from __future__ import annotations

from checks.jsengine import auth, project
from checks.jsengine.findings import js_finding
from checks.jsengine.routes_express import RouterEvent
from core.models import Finding, Route


_GAPS_NOTE = (
    "Some routes were counted as protected, so they have no finding. That can be wrong: for example, "
    "when an async setup function awaits something before it adds the login check, routes registered "
    "outside that function are live without it. Other cases: languages/javascript/README.md, "
    "\"Known gaps with both switches off\".")


def _route_findings(model, route: Route, events) -> list[Finding]:
    state = auth.resolve(model, route, events)
    api = bool(route.meta.get("api_surface"))
    # A finding is REVIEW when any file whose code was considered is approximate or degraded.
    review = "REVIEW" if any(project.is_review(model, f) for f in state.files) else None
    where = f"{'/'.join(route.methods)} {route.path}"
    if state.state == "unprotected":
        return [js_finding(
            "JS-AUTHZ-001", "medium", "Route has no authentication",
            f"{where} has no authentication middleware before its handler.",
            route.file, route.line, model=model, route=route, api_surface=api, confidence=review)]
    if state.state == "unknown":
        why = "\n".join(f"- {r}" for r in state.reasons)
        return [js_finding(
            "JS-AUTHZ-001", "medium", "Route authentication could not be resolved",
            f"{where}: the engine could not prove whether authentication runs before this "
            f"handler. Verify manually. Considered:\n{why}",
            route.file, route.line, model=model, route=route, api_surface=api, confidence="REVIEW")]
    if _GAPS_NOTE not in model.notes:
        model.notes.append(_GAPS_NOTE)
    return []


def _never_denies(model, events: dict[str, list[RouterEvent]]) -> list[Finding]:
    seen: dict[tuple, str] = {}
    for evs in events.values():
        for ev in evs:
            args = ev.args if ev.kind == "use" else ev.args[:-1]
            for a in args:
                try:
                    c = auth.classify_full(model, ev.file, a, ev.fn)
                except RecursionError:
                    auth.too_deep(model, ev.file, ev.line)
                    continue
                for rel, line, name, fid in c.never:
                    seen.setdefault((rel, fid), (line, name))
    out = []
    for (rel, _), (line, name) in sorted(seen.items(), key=lambda kv: (kv[0][0], kv[1][0])):
        out.append(js_finding(
            "JS-AUTHZ-002", "high", "Auth middleware never denies a request",
            f"{name} looks like authentication middleware but no path denies the request "
            f"(no 401/403 response, no thrown auth error, no redirect to login, no next(error)); "
            f"routes behind it are not protected.",
            rel, line, model=model))
    return out


def check(model, routes: list[Route], events: dict[str, list[RouterEvent]]) -> list[Finding]:
    findings: list[Finding] = []
    for route in routes:
        findings += _route_findings(model, route, events)
    findings += _never_denies(model, events)
    return findings
