"""Three-state auth resolution for Go routes: protected, unprotected, unknown.

Unknown is never clean: any middleware that cannot be classified, any
incomplete router, any conditional or order-unknown registration makes the
route "unknown" unless something in the chain unconditionally denies.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from languages.go.facts import Facts, MiddlewareRef, RouteFact
from languages.go.routes import full_path, router_chain, router_prefix
from languages.go.tables import Tables

NON_DENYING = ("benign", "never_denies")


@dataclass
class AuthVerdict:
    state: str  # "protected" | "unprotected" | "unknown"
    source: str | None
    middleware: list[MiddlewareRef]
    reasons: list[str] = field(default_factory=list)


@dataclass
class _Entry:
    ref: MiddlewareRef
    where: str
    conditional: bool = False


def _classify_reason(mw: MiddlewareRef, tables: Tables) -> tuple[str, str | None]:
    """Behaviour plus the reason a non-clean result needs."""
    entry = tables.catalog_entry(mw.import_path, mw.symbol)
    if entry is not None:
        if entry.get("delegates_to_arg") is not None:
            if mw.behaviour is not None:
                return mw.behaviour, mw.reason
            return "unknown", f"auth function not analysed: {mw.name}"
        return entry["behaviour"], None
    if mw.behaviour is not None:
        return mw.behaviour, mw.reason
    if tables.looks_like_auth(mw.name):
        return "unknown", f"name-only match {mw.name}"
    return "unknown", f"middleware not analysed: {mw.name}"


def classify(mw: MiddlewareRef, tables: Tables) -> str:
    """denies | never_denies | benign | fail_open | unknown: catalog first,
    then the producer's behaviour, then name heuristics."""
    return _classify_reason(mw, tables)[0]


def _caveat(mw: MiddlewareRef, tables: Tables) -> str | None:
    entry = tables.catalog_entry(mw.import_path, mw.symbol)
    return entry.get("caveat") if entry else None


def _chain(route: RouteFact, facts: Facts) -> tuple[list[_Entry], list[str]]:
    reasons: list[str] = []
    entries: list[_Entry] = []
    fw = route.framework

    if route.router is None:
        reasons.append("route router unknown")
        chain = []
    else:
        chain, complete = router_chain(route.router, facts)
        if not complete:
            reasons.append(f"router chain of {route.router} not fully resolved")
    ids = {r.id for r in chain}
    for r in chain:
        if not r.complete:
            reasons.append(f"router {r.id} is incomplete (parent or prefix not fully known)")

    for r in chain:
        for m in r.middleware:
            entries.append(_Entry(m, "group"))

    path = full_path(route, facts)
    for u in facts.middleware_uses:
        if u.router not in ids:
            continue
        if fw == "echo":
            pass
        elif fw in ("chi", "gorilla_mux"):
            if u.kind != "use":
                continue
        elif fw in ("gin", "fiber"):
            if u.kind != "use":
                continue
            if route.seq is None or u.seq is None:
                reasons.append(f"order unknown for middleware {u.middleware.name}")
                continue
            if u.seq >= route.seq:
                continue
            if fw == "fiber":
                base = router_prefix(u.router, facts)
                pre = "/".join(p for p in (base.strip("/"), u.prefix.strip("/")) if p)
                pre = "/" + pre if pre else ""
                if pre and not (path == pre or path.startswith(pre + "/")):
                    continue
        else:
            continue
        entries.append(_Entry(u.middleware, "global use", u.conditional))

    for w in facts.root_wrappers:
        if w.router in ids:
            kind = "interceptor" if fw == "grpc" else "wrapper"
            for m in w.middleware:
                entries.append(_Entry(m, kind, w.conditional))

    for m in route.middleware:
        entries.append(_Entry(m, "route"))

    for e in entries:
        if e.conditional:
            reasons.append(f"middleware {e.ref.name} is applied conditionally")
    return entries, reasons


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def effective_chain(route: RouteFact, facts: Facts) -> tuple[list[MiddlewareRef], list[str]]:
    entries, reasons = _chain(route, facts)
    return [e.ref for e in entries], _dedupe(reasons)


def resolve(route: RouteFact, facts: Facts, tables: Tables) -> AuthVerdict:
    entries, reasons = _chain(route, facts)
    refs = [e.ref for e in entries]
    unsure: list[str] = []
    denier: _Entry | None = None
    for e in entries:
        beh, why = _classify_reason(e.ref, tables)
        if beh == "denies":
            if not e.conditional and denier is None:
                denier = e
        elif beh == "fail_open":
            unsure.append(f"middleware {e.ref.name} fails open")
        elif beh in NON_DENYING:
            pass
        elif why is None:
            unsure.append(f"middleware {e.ref.name} not analysed")
        elif why.startswith(("name-only", "middleware", "auth function")):
            unsure.append(why)
        else:
            unsure.append(f"middleware {e.ref.name}: {why}")

    if denier is not None:
        cav = _caveat(denier.ref, tables)
        out = [f"{denier.ref.name}: {cav}"] if cav else []
        return AuthVerdict("protected", f"{denier.where}: {denier.ref.name}", refs, out)
    if route.handler_auth == "denies":
        return AuthVerdict("protected", f"handler: {route.handler_name}", refs, [])

    if route.handler_auth == "unknown":
        unsure.append(f"handler {route.handler_name} auth not analysed")
    all_reasons = _dedupe(reasons + unsure)
    if all_reasons:
        return AuthVerdict("unknown", None, refs, all_reasons)
    return AuthVerdict("unprotected", None, refs, [])
