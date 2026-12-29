"""Auth findings: JAVA-AUTHZ-001 (route without effective auth), JAVA-AUTHZ-003 (method
security annotation that is not enabled), JAVA-AUTHZ-008 (route excluded from Spring Security), JAVA-AUTHZ-005 (proxy self-invocation),
JAVA-AUTHZ-002 (authorization check that never denies), JAVA-AUTHZ-007 (security constraint that leaves
HTTP methods uncovered).
"""
from __future__ import annotations

from checks.javaengine import auth, auth_jaxrs, auth_servlet, guards, routes_jaxrs, security_spring, units
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_methods, iter_types

_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_RESTRICTING = {"RolesAllowed", "DenyAll", "Authenticated", "PermissionsAllowed"}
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
    try:
        auth_servlet.mark_own_head(model, routes)
    except Exception as exc:  # noqa: BLE001
        _failed(model, "HEAD handler check", exc)   # every GET route is then judged for HEAD too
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
    try:
        out.extend(_unenforced_findings(model, routes))
    except Exception as exc:  # noqa: BLE001
        _failed(model, "JAVA-AUTHZ-003 JAX-RS annotation check", exc)
    if sec is not None:
        try:
            out.extend(_method_security_findings(model, sec))
        except Exception as exc:  # noqa: BLE001
            _failed(model, "JAVA-AUTHZ-003 method security check", exc)
    try:
        out.extend(java_finding("JAVA-AUTHZ-007", severity, title, description, file, line,
                                confidence=confidence)
                   for severity, title, description, file, line, confidence in auth_servlet.verb_findings(model))
    except Exception as exc:  # noqa: BLE001
        _failed(model, "JAVA-AUTHZ-007 security constraint check", exc)
    try:
        out.extend(check_self_invocation(model))
    except Exception as exc:  # noqa: BLE001
        _failed(model, "JAVA-AUTHZ-005 self-invocation check", exc)
    try:
        out.extend(_never_deny_findings(model, sec))
    except Exception as exc:  # noqa: BLE001
        _failed(model, "JAVA-AUTHZ-002 guard check", exc)
    for exc in model.cache.get("guard_errors", [])[:1]:
        _failed(model, "guard analysis", exc)
    try:
        _untrusted_note(model)
    except Exception as exc:  # noqa: BLE001
        _failed(model, "guard analysis", exc)
    return out


_NOTE = ("custom authorization managers, voters, bean checks and permission evaluators are not "
         "trusted yet (the trust switch is off, by user decision): what rests on them reads unknown "
         "(see the Java README). @PostAuthorize alone does not protect a route that changes state, and "
         "a test that custom anonymous authorities pass is no evidence of identity. In judging whether one can "
         "deny, an ownership check against a request parameter or path value counts; it is only real if "
         "the handler acts on that same value")
_CHECK_KINDS = ("authorization_manager", "voter", "permission_evaluator")


def _untrusted_note(model) -> None:
    if auth.TRUST_AUTHZ_MAY_DENY or _NOTE in model.notes:
        return
    if model.cache.get("untrusted_check") or any(g.kind in _CHECK_KINDS for g in guards.discover(model)):
        model.notes.append(_NOTE)


def _bean_check_uses(model):
    """Every `@bean.method(...)` written in a method-security annotation or an access() string."""
    texts = list(model.cache.get("access_expressions", []))
    for f in model.files:
        for t in iter_types(f):
            sites = [(a, t, None) for a in t.annotations] if t.kind != "annotation" else []
            sites += [(a, t, m) for m in t.methods for a in m.annotations]
            for a, owner, m in sites:
                for name, inner, inner_f in auth._effective(model, a, f):
                    if name not in ("PreAuthorize", "PostAuthorize") or "value" not in inner.args:
                        continue
                    values = model.index.string_values(inner.args["value"], inner_f, owner, m)
                    texts += [(v, f.path, a.line) for v in values or []]
    for text, path, line in texts:
        for call in auth._BEAN_CALL.findall(text):
            yield call, path, line


def _never_deny_findings(model, sec) -> list:
    """JAVA-AUTHZ-002, once per check that is in use and can never deny."""
    found: dict[tuple[str, int], tuple[str, str]] = {}

    def add(file: str, line: int, label: str, how: str) -> None:
        found.setdefault((file, line), (label, how))

    for r in guards.registrations(model):
        g = r.guard
        if g.verdict == guards.NEVER and g.auth_related and not g.populates_context:
            where = "every path" if r.patterns is None else ", ".join(r.patterns)
            add(g.file, g.line, f"{g.kind} {g.name}", f"registered by {r.reason} for {where}")
    types = {t.qualified: t for f in model.files for t in iter_types(f)}
    for g in guards.discover(model):
        t = types.get(g.qualified)
        if g.kind in _CHECK_KINDS and g.verdict == guards.NEVER and not g.populates_context \
                and t is not None and guards.referenced(model, t):
            add(g.file, g.line, f"{g.kind} {g.name}", "declared as a bean or created in the project")
    for file, line, label, how in model.cache.get("never_denies", []):
        add(file, line, f"authorization manager {label}", how)
    for call, path, line in _bean_check_uses(model):
        bean, method = call[1:call.index("(")].split(".")
        # a bean name means what it means to each unit that deploys the file using it
        for dirs in [view.dirs for _, view in security_spring.views(model, sec, path)] if sec else [None]:
            got = guards.bean_check(model, bean, method, auth._arguments(call), dirs)
            if not isinstance(got, str) and all(c.verdict == guards.NEVER and not c.populates for c in got):
                for c in got:
                    add(c.file, c.line, f"bean check {c.label}", f"referenced as {call} ({path}:{line})")
    return [java_finding(
        "JAVA-AUTHZ-002", "high", "Authorization check never denies",
        f"The {label} can never deny a request; it is {how}. What relies on it is not protected.",
        file, line) for (file, line), (label, how) in sorted(found.items())]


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
    elif v.state == "public" and v.source and not v.source.startswith("@"):   # public by configuration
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


def _unenforced_findings(model, routes) -> list:
    """JAVA-AUTHZ-003 for JAX-RS: once per unit whose runtime does not apply the annotations."""
    first: dict[str, object] = {}
    for r in sorted((r for r in routes if r.meta.get("kind") == "jaxrs"
                     and _RESTRICTING.intersection(r.auth_decorators)),
                    key=lambda r: (r.file, r.line, r.path)):
        for unit in units.units_for(model, r.meta.get("controller_file") or r.file):
            if auth_jaxrs.resource_enforcement(model, unit, r)[0] == "off":
                first.setdefault(unit, r)
    out = []
    for unit, r in sorted(first.items()):
        listed = ", ".join(f"@{n}" for n in r.auth_decorators if n in _RESTRICTING)
        out.append(java_finding(
            "JAVA-AUTHZ-003", "high", "Method security annotation is not enabled",
            f"{listed} on {r.handler_name} and other JAX-RS resources of {units.label(unit)} is not enforced: "
            f"{auth_jaxrs.enforcement(model, unit)[1]}.", r.file, r.line))
    return out


def _resource_types(model) -> set[tuple[str, str]]:
    """(file, type) of the JAX-RS resources, whose @RolesAllowed is not Spring's to enable."""
    out = {(x[0], x[1]) for r in routes_jaxrs.discover(model) for x in r.meta.get("declarations") or ()}
    disc = routes_jaxrs._Discovery(model)
    for f in model.files:
        out |= {(f.path, t.qualified) for t in iter_types(f) if disc.ann(t.annotations, f, "Path")}
    return out


def _method_security_findings(model, sec) -> list:
    # Enabling is per deployment unit (a unit sees the @Enable* of what reaches it), so the
    # first use, the annotation names and the units with the flag off are kept per (module, flag).
    first: dict[tuple[str, str], tuple[str, int]] = {}
    seen: dict[tuple[str, str], list[str]] = {}
    off: dict[tuple[str, str], tuple[list, list]] = {}  # (units where off, units where unreadable)
    resources = _resource_types(model)
    for f in model.files:
        mod = model.module_of(f.path).dir
        scopes = None
        for t in iter_types(f):
            if t.kind == "annotation":
                continue  # a meta-annotation declaration counts where it is used
            sites = [(a, t) for a in t.annotations]
            for m in t.methods:
                sites += [(a, t) for a in m.annotations]
            for a, owner in sites:
                names = {n.rsplit(".", 1)[-1] for n in model.index.annotation_names(a, f)}
                for flag, anns, _enable in _GROUPS:
                    if flag == "jsr250" and (f.path, owner.qualified) in resources:
                        continue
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
