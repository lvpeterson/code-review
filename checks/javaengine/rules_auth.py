"""Auth findings: JAVA-AUTHZ-001 (route without effective auth), JAVA-AUTHZ-003 (method
security annotation that is not enabled), JAVA-AUTHZ-008 (route excluded from Spring Security).
"""
from __future__ import annotations

from checks.javaengine import auth, security_spring
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types

_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_GROUPS = (
    ("pre_post", ("PreAuthorize", "PostAuthorize"), "@EnableMethodSecurity (prePostEnabled is true by default)"),
    ("secured", ("Secured",), "@EnableMethodSecurity(securedEnabled = true)"),
    ("jsr250", ("RolesAllowed",), "@EnableMethodSecurity(jsr250Enabled = true)"),
)


def check(model, routes) -> list:
    sec = security_spring.build(model)
    out = []
    for route in routes:
        v = auth.resolve(model, sec, route)
        out.extend(_route_findings(route, v))
    out.extend(_method_security_findings(model, sec))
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
    ms = sec.method_security
    enabled = {"pre_post": ms.pre_post, "secured": ms.secured, "jsr250": ms.jsr250}
    first: dict[str, tuple[str, int]] = {}
    seen: dict[str, list[str]] = {}
    for f in model.files:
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
                        if name in names and not enabled[flag]:
                            first.setdefault(flag, (f.path, a.line))
                            if name not in seen.setdefault(flag, []):
                                seen[flag].append(name)
    out = []
    for flag, anns, enable in _GROUPS:
        if flag not in first:
            continue
        file, line = first[flag]
        listed = ", ".join(f"@{n}" for n in seen[flag])
        if flag in ms.unresolved_flags:  # the flag could not be read: possibly not enforced
            out.append(java_finding(
                "JAVA-AUTHZ-003", "high", "Method security annotation may not be enabled",
                f"{listed} is used but its enabling flag could not be read, so the annotation may "
                f"be silently not enforced. Verify {enable}.",
                file, line, confidence="REVIEW"))
            continue
        out.append(java_finding(
            "JAVA-AUTHZ-003", "high", "Method security annotation is not enabled",
            f"{listed} is used but its enabling flag is off, so the annotation is silently not "
            f"enforced. Add {enable}.",
            file, line))
    return out
