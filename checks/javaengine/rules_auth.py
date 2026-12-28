"""Auth findings: JAVA-AUTHZ-001 (route without effective auth), JAVA-AUTHZ-003 (method
security annotation that is not enabled), JAVA-AUTHZ-008 (route excluded from Spring Security), JAVA-AUTHZ-005 (proxy self-invocation).
"""
from __future__ import annotations

from checks.javaengine import auth, security_spring, units
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_methods, iter_types

_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_GROUPS = (
    ("pre_post", ("PreAuthorize", "PostAuthorize"), "@EnableMethodSecurity (prePostEnabled is true by default)"),
    ("secured", ("Secured",), "@EnableMethodSecurity(securedEnabled = true)"),
    ("jsr250", ("RolesAllowed",), "@EnableMethodSecurity(jsr250Enabled = true)"),
)


def _failed(model, what: str, exc: Exception) -> None:
    """Record a crashed step: a scan note plus a degradation reason (the findings it would
    have produced are missing, which the report must say)."""
    note = f"{what} failed ({type(exc).__name__}: {exc}); its findings are missing"
    if note not in model.notes:
        model.notes.append(note)
    reason = f"{what} failed ({type(exc).__name__})"
    failures = model.cache.setdefault("failures", [])
    if reason not in failures:
        failures.append(reason)


def _unknown_route(route, why: str):
    v = auth.AuthVerdict("unknown", "", why)
    route.meta["auth"] = {"state": "unknown", "source": "", "reason": why, "ignored": False}
    route.auth_matcher_verdict = None
    return v


def check(model, routes) -> list:
    out = []
    sec = None
    try:
        sec = security_spring.build(model)
    except Exception as exc:  # noqa: BLE001
        _failed(model, "security model", exc)
        why = f"auth resolution failed: {type(exc).__name__}"
    for route in routes:
        # One route that cannot be resolved must not hide the verdicts of the others, and it
        # is never presented as protected or clean: it becomes an unknown (REVIEW) finding.
        try:
            if sec is None:
                raise RuntimeError(why)
            v = auth.resolve(model, sec, route)
        except Exception as exc:  # noqa: BLE001
            if sec is not None:
                _failed(model, f"auth resolution of {route.handler_name} ({route.file}:{route.line})",
                        exc)
                why = f"auth resolution failed: {type(exc).__name__}"
            v = _unknown_route(route, why)
        out.extend(_route_findings(route, v))
    if sec is not None:
        try:
            out.extend(_method_security_findings(model, sec))
        except Exception as exc:  # noqa: BLE001
            _failed(model, "JAVA-AUTHZ-003 method security check", exc)
    try:
        out.extend(check_self_invocation(model))
    except Exception as exc:  # noqa: BLE001
        _failed(model, "JAVA-AUTHZ-005 self-invocation check", exc)
    return out


def _route_findings(route, v) -> list:
    out = []
    methods = {m.upper() for m in route.methods}
    sev = "medium" if methods & _MUTATING or route.meta.get("methods_unresolved") else "low"
    verbs = "/".join(route.methods) or "any method"
    title = "Route has no effective authentication"
    if v.state == "unprotected" and not v.ignored:
        out.append(java_finding(
            "JAVA-AUTHZ-001", sev, title,
            f"{verbs} {route.path} ({route.handler_name}) has no effective authentication: {v.reason}.",
            route.file, route.line, route=route))
    elif v.state == "unknown":
        out.append(java_finding(
            "JAVA-AUTHZ-001", sev, title,
            f"{verbs} {route.path} ({route.handler_name}): authentication could not be determined "
            f"({v.reason}). Review manually.",
            route.file, route.line, route=route, confidence="REVIEW"))
    elif v.state == "public" and v.source.startswith("SecurityFilterChain "):
        out.append(java_finding(
            "JAVA-AUTHZ-001", "info", title,
            f"{verbs} {route.path} ({route.handler_name}) is explicitly public per {v.source}.",
            route.file, route.line, route=route))
    if v.ignored and v.state != "protected":
        where = v.source if v.source.startswith("WebSecurity ignoring") else "a WebSecurity ignoring rule"
        out.append(java_finding(
            "JAVA-AUTHZ-008", "medium", "Route excluded from Spring Security entirely",
            f"{verbs} {route.path} ({route.handler_name}) is excluded from the whole filter chain "
            f"by {where}; no Spring Security filter (CSRF, headers, authentication) runs for it.",
            route.file, route.line, route=route))
    return out


def _method_security_findings(model, sec) -> list:
    # Enabling is per deployment unit (a unit sees the @Enable* of what reaches it), so the
    # first use, the annotation names and the units with the flag off are kept per (module, flag).
    first: dict[tuple[str, str], tuple[str, int]] = {}
    seen: dict[tuple[str, str], list[str]] = {}
    off: dict[tuple[str, str], tuple[list, list]] = {}  # (units where off, units where unreadable)
    for f in model.files:
        mod = model.module_of(f.path).dir
        scopes = None
        for t in iter_types(f):
            if t.kind == "annotation":
                continue  # a meta-annotation declaration counts where it is used
            sites = [(a, t) for a in t.annotations]
            for m in t.methods:
                sites += [(a, t) for a in m.annotations]
            for a, _ in sites:
                names = {n.rsplit(".", 1)[-1] for n in model.index.annotation_names(a, f)}
                for flag, anns, _ in _GROUPS:
                    for name in anns:
                        if name not in names:
                            continue
                        if scopes is None:
                            scopes = security_spring.views(model, sec, f.path)
                            maybe = security_spring.possible_views(model, sec, f.path)
                        bad, unread = [], []
                        for u, view in scopes:
                            ms = view.method_security
                            if not getattr(ms, flag):
                                (unread if flag in ms.unresolved_flags else bad).append(u)
                        unread += [u for u, _, view in maybe if not getattr(view.method_security, flag)]
                        if bad or unread:
                            off[(mod, flag)] = (bad, unread)
                            first.setdefault((mod, flag), (f.path, a.line))
                            if name not in seen.setdefault((mod, flag), []):
                                seen[(mod, flag)].append(name)
    out = []
    for mod in dict.fromkeys(m for m, _ in first):
        for flag, anns, enable in _GROUPS:
            if (mod, flag) not in first:
                continue
            file, line = first[(mod, flag)]
            listed = ", ".join(f"@{n}" for n in seen[(mod, flag)])
            bad, unread = off[(mod, flag)]
            where = ""
            if len(units.units_for(model, file)) > 1 or (bad or unread) != units.units_for(model, file):
                where = " in " + ", ".join(units.label(u) for u in dict.fromkeys(bad or unread))
            if not bad:  # the flag could not be read: possibly not enforced
                out.append(java_finding(
                    "JAVA-AUTHZ-003", "high", "Method security annotation may not be enabled",
                    f"{listed} is used but its enabling flag could not be read{where}, so the annotation "
                    f"may be silently not enforced. Verify {enable}.",
                    file, line, confidence="REVIEW"))
                continue
            out.append(java_finding(
                "JAVA-AUTHZ-003", "high", "Method security annotation is not enabled",
                f"{listed} is used but its enabling flag is off{where}, so the annotation is silently not "
                f"enforced. Add {enable}.",
                file, line))
    return out


_PROXY_AUTH = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed"}
_PROXY_OTHER = {"Transactional", "Cacheable", "Async", "Retryable"}


def _calls(node):
    """Calls in a method's own body; a lambda body belongs to its synthetic method."""
    todo = [node]
    while todo:
        n = todo.pop()
        if isinstance(n, list):
            todo.extend(n)
        elif isinstance(n, dict):
            if n.get("k") == "lambda":
                continue
            if n.get("k") == "call":
                yield n
            todo.extend(v for key, v in n.items() if key != "anon" and isinstance(v, (dict, list)))


def check_self_invocation(model) -> list:
    """JAVA-AUTHZ-005: a bare or `this.` call to a method of the same class (or an inherited
    one) that relies on a Spring proxy; the call bypasses the proxy so the advice never runs."""
    idx = model.index
    out = []
    for f in model.files:
        for t in iter_types(f):
            if t.kind == "annotation":
                continue
            chain = [t] + list(idx.supertypes(t))
            for m in iter_methods(t):
                for call in _calls(m.body or []):
                    obj = call.get("obj")
                    if obj is not None and not (isinstance(obj, dict) and obj.get("k") == "this"):
                        continue  # through a reference: an injected self reference is proxied
                    found: set[str] = set()
                    targets = idx.resolve_call(f, t, m, call)
                    # Spring also reads the annotations of the declarations an inherited body implements
                    if targets:
                        # for the class's own body only interface declarations count: an
                        # overridden superclass method passes no annotation on
                        own = any(owner is t for owner, _ in targets)
                        targets = targets + [(s, d) for s in chain[1:] for d in s.methods
                                             if (not own or s.kind == "interface")
                                             and d.name == call["name"] and d.synthetic != "element"
                                             and len(d.params) == len(targets[0][1].params)
                                             and not any(d is x for _, x in targets)]
                    for owner, target in targets:
                        if not any(owner is c for c in chain) or "static" in target.modifiers:
                            continue
                        of = idx.file_of(owner) or f
                        for a in target.annotations:
                            found |= {n.rsplit(".", 1)[-1] for n in idx.annotation_names(a, of)}
                    auth_hit = sorted(found & _PROXY_AUTH)
                    hit = auth_hit or sorted(found & _PROXY_OTHER)
                    if not hit:
                        continue
                    listed = ", ".join(f"@{n}" for n in hit)
                    out.append(java_finding(
                        "JAVA-AUTHZ-005", "high" if auth_hit else "medium",
                        "Proxy self-invocation bypasses method advice",
                        f"{t.name}.{m.name} calls {call['name']}() on the same instance; {listed} on "
                        f"the target is applied by a Spring proxy, which a direct call bypasses, so "
                        f"it does not run. Call through an injected bean or move the method.",
                        f.path, call.get("line") or m.line))
    return out
