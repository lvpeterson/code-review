"""GO-AUTHZ rules over the Go fact model.

GO-AUTHZ-001  route with no auth found (unprotected) or not decidable (unknown)
GO-AUTHZ-004  auth-looking middleware that never denies a request
GO-AUTHZ-007  gRPC server whose interceptor chain denies nothing
GO-ERR-004    auth middleware that reaches next when its token parse or session lookup fails

Unknown is never clean: unknown auth is reported at confidence "REVIEW", and
so is every finding produced from degraded or name-matched facts.
"""

from __future__ import annotations

from core.models import Finding, Route
from languages.go.auth import NON_DENYING, AuthVerdict, classify
from languages.go.facts import ONE_ERROR_REASON, MiddlewareRef, RouteFact
from languages.go.model import GoModel
from languages.go.tables import load_tables

_SENSITIVE = {"POST", "PUT", "PATCH", "DELETE"}


def _severity(rf: RouteFact) -> str:
    if rf.methods is None or _SENSITIVE & {m.upper() for m in rf.methods}:
        return "medium"
    return "low"


def _review(model: GoModel, *flags: bool) -> str | None:
    return "REVIEW" if model.degraded or any(flags) else None


def _route_findings(model: GoModel,
                    routes: list[tuple[RouteFact, Route, AuthVerdict]]) -> list[Finding]:
    out: list[Finding] = []
    for rf, route, verdict in routes:
        if verdict.state == "protected":
            continue
        unknown = verdict.state == "unknown"
        confidence = _review(model, unknown, rf.resolution == "name",
                             bool(route.meta.get("degraded")))
        if unknown:
            why = "; ".join(verdict.reasons) or "auth could not be determined"
            title = "Auth on route could not be determined"
            description = (
                "The auth middleware chain for this route could not be fully resolved, so "
                "it is not known whether the route is protected. Verify by hand. "
                f"Reasons: {why}."
            )
        else:
            title = "No auth middleware found on route"
            description = (
                "No middleware, wrapper or handler check that rejects unauthenticated "
                "requests was found on this route. Confirm whether it is intentionally "
                "public; if not, check for auth enforced elsewhere (gateway, reverse proxy)."
            )
            if confidence == "REVIEW":
                description += (
                    " The facts behind this result are degraded or name-matched; "
                    + (f"{model.degraded} " if model.degraded else "")
                    + "verify the route's middleware."
                )
        out.append(Finding(
            check_id="GO-AUTHZ-001", severity=_severity(rf), title=title,
            description=description, file=route.file, line=route.line, route=route,
            confidence=confidence,
        ))
    return out


def _mw_refs(model: GoModel):
    """(framework, ref) for every middleware reference in the facts."""
    f = model.facts
    for r in f.routers.values():
        for m in r.middleware:
            yield r.framework, m
    for u in f.middleware_uses:
        rt = f.routers.get(u.router)
        yield (rt.framework if rt else None), u.middleware
    for w in f.root_wrappers:
        rt = f.routers.get(w.router)
        for m in w.middleware:
            yield (rt.framework if rt else None), m
    for rf in f.routes:
        for m in rf.middleware:
            yield rf.framework, m


def _allowed(fw, frameworks: set | None, own_unknown: bool) -> bool:
    if frameworks is None:
        return True
    return fw in frameworks or (fw is None and own_unknown)


def _middleware_findings(model: GoModel, frameworks: set | None,
                         own_unknown: bool) -> list[Finding]:
    tables = load_tables()
    seen: set = set()
    out: list[Finding] = []
    for fw, ref in _mw_refs(model):
        if not _allowed(fw, frameworks, own_unknown):
            continue
        if ref.function is None and ref.import_path is not None:
            continue  # catalog middleware: no definition of ours to point at
        if classify(ref, tables) != "never_denies":
            continue
        if not (tables.looks_like_auth(ref.name) or ref.reads_credentials):
            continue
        fn = model.facts.functions.get(ref.function) if ref.function else None
        file, line = (fn.file, fn.start_line) if fn else (ref.file, ref.line)
        key = ("f", ref.function) if ref.function else ("n", ref.name, file, line)
        if key in seen:
            continue
        seen.add(key)
        out.append(Finding(
            check_id="GO-AUTHZ-004", severity="medium",
            title=f"Auth-looking middleware {ref.name} never rejects a request",
            description=(
                f"{ref.name} looks like an authentication or authorization middleware"
                + (" (it reads request credentials)" if ref.reads_credentials else "")
                + ", but no path through it rejects the request: it always passes control "
                "on. Routes that rely on it are not protected."
                + (f" Analysis note: {ref.reason}." if ref.reason else "")
            ),
            file=file, line=line,
            confidence=_review(model, ref.resolution == "name"),
        ))
    return out


def _fail_open_findings(model: GoModel, frameworks: set | None, own_unknown: bool) -> list[Finding]:
    """GO-ERR-004, one per middleware definition. ``fail_open`` true is proven (a token parse or session
    lookup row): high, definite from the helper's types. Behaviour fail_open without that proof is medium and
    REVIEW with what to check. Every other behaviour has no finding here: unknown auth is already reported
    on the route (GO-AUTHZ-001), and a middleware with no deny path belongs to GO-AUTHZ-004."""
    tables = load_tables()
    seen: set = set()
    out: list[Finding] = []
    for fw, ref in _mw_refs(model):
        if not _allowed(fw, frameworks, own_unknown):
            continue
        if ref.function is None and ref.import_path is not None:
            continue  # catalog middleware: no definition of ours to point at
        if classify(ref, tables) != "fail_open":
            continue
        fn = model.facts.functions.get(ref.function) if ref.function else None
        file, line = (fn.file, fn.start_line) if fn else (ref.file, ref.line)
        key = ("f", ref.function) if ref.function else ("n", ref.name, file, line)
        if key in seen:
            continue
        seen.add(key)
        proven = ref.fail_open is True
        if ref.reason == ONE_ERROR_REASON:
            out.append(Finding(
                check_id="GO-ERR-004", severity="low",
                title=f"Auth middleware {ref.name} rejects only one kind of credential error",
                description=(
                    f"{ref.name} rejects one specific error (an errors.Is or errors.As test, or a comparison with a "
                    "named error such as ErrNotFound) and goes on to next on every other error of the same call, such "
                    "as a database that is down or a failure added later. Check what else that call can return, and "
                    "reject every error that is not expected."
                ),
                file=file, line=line, confidence="REVIEW",
            ))
            continue
        if proven:
            severity, confidence = "high", _review(model, ref.resolution == "name")
            detail = (
                f"{ref.name} parses or verifies a token, or looks up a session, and when that call returns an error it "
                "calls next instead of rejecting the request, so a request with a bad or missing credential "
                "is let through. Reject on the error branch (deny and return)."
            )
        else:
            severity, confidence = "medium", "REVIEW"
            detail = (
                f"{ref.name} rejects some requests but also calls next on an error branch, or after a deny "
                "call with no return. The failing call was not proven to be a token parse or session lookup "
                "(it may be a project helper, a cookie or Basic auth presence read, or a deny with no return "
                "outside an error branch), or the error branch calls something that may stop the request itself "
                "(a function of another module that gets the context, a function field, a panic or exit), so "
                "check what it verifies and whether that call stops the chain. A cookie or header that is only read "
                "to set an optional login is often deliberate; if the call does verify a credential, the "
                "request is let through when it fails."
            )
        out.append(Finding(
            check_id="GO-ERR-004", severity=severity,
            title=f"Auth middleware {ref.name} lets a request through when its credential check fails",
            description=detail + (f" Analysis note: {ref.reason}." if ref.reason else ""),
            file=file, line=line, confidence=confidence,
        ))
    return out


def _grpc_findings(model: GoModel, frameworks: set | None) -> list[Finding]:
    if frameworks is not None and "grpc" not in frameworks:
        return []
    tables = load_tables()
    f = model.facts
    out: list[Finding] = []
    for r in f.routers.values():
        if r.framework != "grpc" or r.kind != "grpc_server":
            continue
        if not any(rt.router == r.id for rt in f.routes):
            continue
        wrappers = [w for w in f.root_wrappers if w.router == r.id]
        refs = [(m, w.conditional) for w in wrappers for m in w.middleware]
        if any(not cond and classify(m, tables) == "denies" for m, cond in refs):
            continue
        known = r.complete and all(
            not cond and classify(m, tables) in NON_DENYING for m, cond in refs)
        confidence = _review(model, not known, r.resolution == "name")
        if known:
            detail = ("The interceptor chain is fully known and none of its interceptors "
                      "rejects a request." if refs else "No interceptor is registered.")
        else:
            detail = ("The interceptor chain could not be fully resolved, or an interceptor "
                      "is conditional or not analysed; verify by hand.")
        out.append(Finding(
            check_id="GO-AUTHZ-007", severity="high",
            title="gRPC server has no interceptor that rejects unauthenticated calls",
            description=(
                "Every method on this gRPC server is reachable without credentials unless "
                f"each handler checks them itself. {detail}"
            ),
            file=r.file, line=r.line, confidence=confidence,
        ))
    return out


def check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]],
          framework: str | None = None, extra_frameworks: tuple | set = (),
          own_unknown: bool = False) -> list[Finding]:
    """Findings for ``routes`` plus the model-level middleware and gRPC
    findings of ``framework`` and ``extra_frameworks`` (every framework when
    ``framework`` is None). ``own_unknown`` also takes middleware whose router
    is missing from the facts (framework unknown)."""
    frameworks = None if framework is None else {framework, *extra_frameworks}
    return (_route_findings(model, routes)
            + _middleware_findings(model, frameworks, own_unknown)
            + _fail_open_findings(model, frameworks, own_unknown)
            + _grpc_findings(model, frameworks))
