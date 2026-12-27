"""Three-state auth resolution for Go routes: protected, unprotected, unknown.

Unknown is never clean: any middleware that cannot be classified, any
incomplete router, any conditional or order-unknown registration makes the
route "unknown" unless something in the chain unconditionally denies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from languages.go.facts import Facts, MiddlewareRef, RouteFact
from languages.go.routes import full_path, router_chain, router_prefix
from languages.go.tables import Tables, load_tables

NON_DENYING = ("benign", "never_denies")  # "benign" only ever comes from the catalog
ALSO_SERVED = "also served without the wrapper at "
ROOT_KINDS = ("wrapper", "interceptor")
PRODUCER_BEHAVIOURS = ("denies", "never_denies", "fail_open", "unknown")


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
            if mw.behaviour in PRODUCER_BEHAVIOURS:
                return mw.behaviour, mw.reason
            return "unknown", f"auth function not analysed: {mw.name}"
        return entry["behaviour"], None
    if mw.behaviour is not None:
        if mw.behaviour in PRODUCER_BEHAVIOURS:
            return mw.behaviour, mw.reason
        return "unknown", f"middleware {mw.name}: unrecognised behaviour {mw.behaviour!r}"
    if tables.looks_like_auth(mw.name):
        return "unknown", f"name-only match {mw.name}"
    return "unknown", f"middleware not analysed: {mw.name}"


def classify(mw: MiddlewareRef, tables: Tables) -> str:
    """denies | never_denies | benign | fail_open | unknown: catalog first,
    then the producer's behaviour, then name heuristics."""
    return _classify_reason(mw, tables)[0]


def _root_kinds(framework: str) -> set[str]:
    """Router kinds the framework's constructors yield (the instance-level routers)."""
    spec = load_tables().frameworks.get(framework, {})
    return set(spec.get("constructors", {}).values())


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
    index = {r.id: i for i, r in enumerate(chain)}
    for u in facts.middleware_uses:
        if u.router not in index:
            continue
        name = u.middleware.name
        i = index[u.router]
        if fw in ("chi", "gorilla_mux"):
            if u.kind != "use":
                continue
        elif fw == "echo":
            # instance-level (root app) Use/Pre always apply; Group.Use only
            # covers routes registered after it
            if chain[i].kind not in _root_kinds(fw):
                if route.seq is None or u.seq is None:
                    reasons.append(f"order unknown for middleware {name}")
                    continue
                if u.seq >= route.seq:
                    continue
        elif fw in ("gin", "fiber"):
            if u.kind != "use":
                continue
            # gin copies handlers when a group is created: an ancestor's Use
            # only reaches a child group created after it
            if fw == "gin" and i < len(chain) - 1:
                limit = chain[i + 1].seq
            else:
                limit = route.seq
            if limit is None or u.seq is None:
                reasons.append(f"order unknown for middleware {name}")
                continue
            if u.seq >= limit:
                continue
            if fw == "fiber" and u.prefix.strip("/"):
                pre = "/" + u.prefix.strip("/")
                if any(ch in pre for ch in ":*(+"):
                    reasons.append(f"unmatched dynamic prefix {pre}")
                    continue
                base = router_prefix(u.router, facts)
                rel = path[len(base):] if base != "/" and path.lower().startswith(base.lower()) else path
                rel, pl = rel.lower(), pre.lower()
                if not (rel == pl or rel.startswith(pl + "/")):
                    continue
        else:
            continue
        entries.append(_Entry(u.middleware, "global use", u.conditional))

    tables = load_tables()
    served = [w for w in facts.root_wrappers if w.router in ids]
    for w in served:
        kind = "interceptor" if fw == "grpc" else "wrapper"
        for m in w.middleware:
            entries.append(_Entry(m, kind, w.conditional))
    # one serve call wraps the router and another does not: the wrapper alone does not
    # protect what the bare server also serves
    bare = [w for w in served if not any(_classify_reason(m, tables)[0] == "denies" for m in w.middleware)]
    if bare and len(bare) < len(served):
        reasons.append(f"{ALSO_SERVED}{bare[0].file}:{bare[0].line}")

    for m in route.middleware:
        entries.append(_Entry(m, "route"))

    for e in entries:
        if e.conditional:
            reasons.append(f"middleware {e.ref.name} is applied conditionally")
    if not any(not e.conditional and _classify_reason(e.ref, tables)[0] == "denies" for e in entries):
        reasons.extend(_unlinked_router_reasons(route, facts, ids, tables))
    return entries, reasons


def _unlinked_router_reasons(route: RouteFact, facts: Facts, chain_ids: set[str],
                             tables: Tables) -> list[str]:
    """Middleware on a router that is not linked into any tree (parent unknown,
    incomplete) may or may not reach this route: the state cannot be clean."""
    out: list[str] = []
    for r in facts.routers.values():
        if r.framework != route.framework or r.parent is not None or r.complete or r.id in chain_ids:
            continue
        refs = [(m, r.file, r.line) for m in r.middleware]
        refs += [(u.middleware, u.file, u.line) for u in facts.middleware_uses if u.router == r.id]
        refs += [(m, rt.file, rt.line) for rt in facts.routes if rt.router == r.id
                 for m in rt.middleware]
        for m, file, line in refs:
            if _classify_reason(m, tables)[0] not in NON_DENYING:
                out.append(f"middleware registered on an unlinked router at {file}:{line}")
                break
    return out


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def effective_chain(route: RouteFact, facts: Facts) -> tuple[list[MiddlewareRef], list[str]]:
    entries, reasons = _chain(route, facts)
    return [e.ref for e in entries], _dedupe(reasons)


def chain_detail(route: RouteFact, facts: Facts) -> tuple[list[tuple[MiddlewareRef, str, bool]], list[str]]:
    """The route's middleware chain as (reference, where it is applied, applied conditionally) plus the reasons the chain
    is not fully known. ``where`` is group, global use, wrapper, interceptor or route; the wrapper and interceptor of a
    router that is also served bare (``ALSO_SERVED`` in the reasons) do not cover the route."""
    entries, reasons = _chain(route, facts)
    return [(e.ref, e.where, e.conditional) for e in entries], _dedupe(reasons)


def resolve(route: RouteFact, facts: Facts, tables: Tables) -> AuthVerdict:
    entries, reasons = _chain(route, facts)
    refs = [e.ref for e in entries]
    unsure: list[str] = []
    denying: list[_Entry] = []
    for e in entries:
        beh, why = _classify_reason(e.ref, tables)
        if beh == "denies":
            if not e.conditional:
                denying.append(e)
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

    if any(r.startswith(ALSO_SERVED) for r in reasons):
        denying = [e for e in denying if e.where not in ROOT_KINDS]
    denier = denying[0] if denying else None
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


_ADMIN_WORDS = {"admin", "administrator", "superuser", "sysadmin", "superadmin"}
_NOT_A_GATE_WORDS = {"optional", "maybe", "not", "non", "no", "try", "set", "log", "is", "logger", "logging",
                     "session", "context", "load", "cors", "header", "audit"}


def _name_words(name: str) -> set[str]:
    """Words of a name, split at ``_``, ``-``, ``.`` and a lower-to-upper camel boundary, lower case."""
    out: set[str] = set()
    for part in re.split(r"[_\-.\s]+", name):
        cur = ""
        for i, ch in enumerate(part):
            if i and ch.isupper() and (part[i - 1].islower() or part[i - 1].isdigit()):
                out.add(cur.lower())
                cur = ""
            cur += ch
        if cur:
            out.add(cur.lower())
    return out


def _admin_named(ref: MiddlewareRef) -> bool:
    """The name (or symbol, or function) has an administrator word and none that says the check is not
    a gate (optional, maybe, not, ...). Only the last part of a dotted name counts."""
    words: set[str] = set()
    for text in (ref.name, ref.symbol, ref.function):
        if text:
            words |= _name_words(text.rsplit(".", 1)[-1])
    return bool(words & _ADMIN_WORDS) and not words & _NOT_A_GATE_WORDS


def admin_gate(route: RouteFact, facts: Facts, tables: Tables | None = None) -> str | None:
    """The name of a middleware that appears to limit a route to administrators, or None. It is a match by
    name: the middleware must be applied unconditionally, must not be classed never_denies, benign or
    fail_open, and the router chain must be fully known and served only through its wrappers. Anything else
    that makes the route's auth state uncertain (an incomplete router, a bare server next to a wrapped
    one, an unknown order) gives None."""
    tables = tables or load_tables()
    entries, reasons = _chain(route, facts)
    if any(not r.endswith(" is applied conditionally") for r in reasons):
        return None
    for e in entries:
        if _admin_entry(e, tables):
            if e.where in ROOT_KINDS and not _every_server_gated(route, facts, tables):
                return None
            return e.ref.name
    return None


def _admin_entry(e: _Entry, tables: Tables) -> bool:
    return (not e.conditional and _classify_reason(e.ref, tables)[0] not in ("never_denies", "benign", "fail_open")
            and _admin_named(e.ref))


def _every_server_gated(route: RouteFact, facts: Facts, tables: Tables) -> bool:
    """The router is served through several wrappers (one per serve call): each of them must carry an
    unconditional administrator entry, else a bare server (or one with another wrapper) is open to everyone."""
    if route.router is None:
        return False
    chain, _ = router_chain(route.router, facts)
    ids = {r.id for r in chain}
    for w in facts.root_wrappers:
        if w.router in ids and not (not w.conditional and any(
                _admin_entry(_Entry(m, "wrapper"), tables) for m in w.middleware)):
            return False
    return True
