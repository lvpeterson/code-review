"""Three-state auth resolver for Spring routes.

Every route resolves to `protected | public | unprotected | unknown`. Anything the engine
cannot decide is `unknown` (reported at confidence REVIEW), never `protected` or clean.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from checks.javaengine import security_spring
from checks.javaengine.ir import Annotation, FileIR, Method, TypeDecl, iter_types
from checks.javaengine.security_spring import _spel_verdict

_PRE_POST = ("PreAuthorize", "PostAuthorize")
_FLAG_OF = {"PreAuthorize": "pre_post", "PostAuthorize": "pre_post",
            "Secured": "secured", "RolesAllowed": "jsr250"}
_FILTER_BASES = {"OncePerRequestFilter", "GenericFilterBean", "Filter", "HandlerInterceptor",
                 "WebFilter"}
_PUBLIC_VERDICTS = {"permitAll", "anonymous", "access_permit"}
_PROTECTED_VERDICTS = {"denyAll", "authenticated", "role"}
_FALLBACK_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_PERMITISH = re.compile(r"permitAll|isAnonymous|\banonymous\b|\btrue\b|IS_AUTHENTICATED_ANONYMOUSLY")
_RANK = {"unprotected": 0, "unknown": 1, "public": 2, "protected": 3}


@dataclass
class AuthVerdict:
    state: str  # protected | public | unprotected | unknown
    source: str
    reason: str = ""
    ignored: bool = False


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _simple(name: str) -> str:
    out, depth = [], 0
    for ch in name or "":
        depth += (ch == "<") - (ch == ">")
        if depth == 0 and ch != ">":
            out.append(ch)
    return "".join(out).strip().rsplit(".", 1)[-1]


# -- method-level verdict ------------------------------------------------------

def _types(model) -> dict[str, tuple[TypeDecl, FileIR]]:
    out = model.cache.get("auth_types")
    if out is None:
        out = {}
        for f in model.files:
            for t in iter_types(f):
                out.setdefault(t.qualified, (t, f))
        model.cache["auth_types"] = out
    return out


def _effective(model, a: Annotation, f: FileIR, depth: int = 0):
    """Yield (short name, annotation carrying the args, its file) for `a` and any
    meta-annotations it is composed of."""
    yield _short(a.name), a, f
    if depth > 3:
        return
    decl = model.index.resolve_type(a.name, f)
    if decl is None or decl.kind != "annotation":
        return
    df = model.index.file_of(decl)
    for inner in decl.annotations:
        if _short(inner.name) != _short(a.name):
            yield from _effective(model, inner, df, depth + 1)


def _expr_verdict(model, ann: Annotation, f: FileIR, t: TypeDecl | None, m: Method | None) -> str:
    """'public' | 'unknown' | 'protected' for a counted annotation's expression."""
    expr = ann.args.get("value")
    values = model.index.string_values(expr, f, t, m) if expr is not None else None
    if values is None:
        # Unresolvable expression: the annotation counts as protective, never as permitAll.
        return "protected"
    out = "protected"
    for v in values:
        if _spel_verdict(v) == "access_permit" or v.strip() == "IS_AUTHENTICATED_ANONYMOUSLY":
            return "public"
        if _PERMITISH.search(v) and _spel_verdict(v) not in ("role", "authenticated"):
            out = "unknown"  # e.g. "permitAll() or hasRole('A')": not decidable here
    return out


def _level(model, sec, anns: list[tuple[Annotation, FileIR]], t: TypeDecl | None,
           m: Method | None, label: str) -> tuple[str, str, str]:
    """(state, source, reason) for one level; state is protected|public|unknown|none."""
    ms = sec.method_security
    counted = {"pre_post": ms.pre_post, "secured": ms.secured, "jsr250": ms.jsr250}
    protected = public = unknown = False
    source = reason = ""
    for a, f in anns:
        for name, inner, inner_f in _effective(model, a, f):
            if name in _FLAG_OF:
                if counted[_FLAG_OF[name]]:
                    v = _expr_verdict(model, inner, inner_f, t, m) \
                        if name in ("PreAuthorize", "PostAuthorize", "Secured") else "protected"
                    if v == "protected":
                        protected, source = True, f"@{name} on {label}"
                    elif v == "public":
                        public, source = True, source or f"@{name} on {label}"
                    else:
                        unknown = True
                        reason = reason or f"@{name} expression on {label} may permit all requests"
                elif not ms.resolved:
                    unknown = True
                    reason = reason or (f"@{name} on {label}: the method-security enabling "
                                        "flags could not be read")
            elif name == "PermitAll":
                public, source = True, source or "@PermitAll"
            elif name == "DenyAll":
                if ms.jsr250:
                    protected, source = True, f"@DenyAll on {label}"
                elif not ms.resolved:
                    unknown = True
                    reason = reason or (f"@DenyAll on {label}: the method-security enabling "
                                        "flags could not be read")
    if protected:
        return "protected", source, ""
    if unknown:
        return "unknown", "", reason
    if public:
        return "public", source, ""
    return "none", "", ""


def _recorded_verdict(sec, route) -> tuple[str, str, str]:
    """Fallback when the handler declaration cannot be located: use the recorded names."""
    ms = sec.method_security
    counted = {"pre_post": ms.pre_post, "secured": ms.secured, "jsr250": ms.jsr250}
    state, reason = "none", ""
    for n in sorted(route.auth_decorators):
        flag = _FLAG_OF.get(n)
        if flag is None:
            continue
        if counted[flag]:
            return "protected", f"@{n} on {route.handler_name}", ""
        if not ms.resolved:
            state = "unknown"
            reason = f"@{n} on {route.handler_name}: the method-security enabling flags could not be read"
    if route.explicit_access == "DenyAll" and ms.jsr250:
        return "protected", f"@DenyAll on {route.handler_name}", ""
    if state == "unknown":
        return state, "", reason
    if route.explicit_access == "PermitAll":
        return "public", "@PermitAll", ""
    return "none", "", ""


def _method_verdict(model, sec, route) -> tuple[str, str, str]:
    """(M state in protected|public|unknown|none, source, reason); method beats class."""
    qualified, name, arity = (route.meta.get("handler") or (None, None, None))
    entry = _types(model).get(qualified) if qualified else None
    if entry is None:
        return _recorded_verdict(sec, route)
    t, f = entry
    idx = model.index
    chain = [(t, f)] + [(s, idx.file_of(s)) for s in idx.supertypes(t)]
    method_pairs: list[tuple[Annotation, FileIR]] = []
    own: Method | None = None
    for ot, of in chain:
        for m in ot.methods:
            if m.name == name and (arity is None or len(m.params) == arity):
                method_pairs += [(a, of) for a in m.annotations]
                own = own or (m if ot is t else None)
    state, source, reason = _level(model, sec, method_pairs, t, own, route.handler_name)
    if state != "none":
        return state, source, reason
    class_pairs = [(a, cf) for ct, cf in chain for a in ct.annotations]
    return _level(model, sec, class_pairs, t, None, t.name)


# -- URL-level verdict ----------------------------------------------------------

def _filters(model) -> list[str]:
    out = model.cache.get("auth_filters")
    if out is None:
        out = []
        for f in model.files:
            for t in iter_types(f):
                if t.kind == "annotation":
                    continue
                names = {_simple(n) for n in [*t.extends, *t.implements]}
                for s in model.index.supertypes(t):
                    names |= {_simple(n) for n in [*s.extends, *s.implements]}
                if names & _FILTER_BASES and t.name not in out:
                    out.append(t.name)
        out.sort()
        model.cache["auth_filters"] = out
    return out


def _chain_source(chain, rule) -> str:
    what = "anyRequest" if rule.patterns is None else ", ".join(rule.patterns)
    return f"SecurityFilterChain {chain.name} ({chain.file}:{chain.line}): {what} {rule.verdict}"


def _ambiguity_reason(sec, owner, reactive: bool) -> str:
    reasons = []
    for c in sec.chains:
        if c.reactive == reactive and (not c.resolvable or c.order_unknown or not c.matchers_resolved):
            reasons.append(f"SecurityFilterChain {c.name} ({c.file}:{c.line}) is not fully resolvable"
                           + (f": {c.reason}" if c.reason else ""))
    if owner is not None:
        for r in owner.rules:
            if not r.resolved:
                reasons.append(f"unresolved matcher in SecurityFilterChain {owner.name} "
                               f"({r.file}:{r.line})" + (f": {r.reason}" if r.reason else ""))
    return "; ".join(dict.fromkeys(reasons)) or (
        "more than one SecurityFilterChain could own this path and Spring's pick is not decidable")


def _url_one(model, sec, path: str, method: str, reactive: bool) -> AuthVerdict:
    rule, amb = security_spring.ignored(sec, path, method, reactive=reactive)
    if rule is not None:
        where = "anyRequest" if rule.patterns is None else ", ".join(rule.patterns)
        return AuthVerdict("unprotected", f"WebSecurity ignoring ({rule.file}:{rule.line}): {where}",
                           "", True)
    if amb:
        bad = [r for r in sec.ignoring if not r.resolved]
        why = "; ".join(f"unresolved ignoring rule ({r.file}:{r.line})"
                        + (f": {r.reason}" if r.reason else "") for r in bad) \
            or "an ignoring rule might match this path"
        return AuthVerdict("unknown", "", why)
    if any(c.reactive == reactive for c in sec.chains):
        owner, mrule, amb = security_spring.select(sec, path, method, reactive=reactive)
        if amb:
            return AuthVerdict("unknown", "", _ambiguity_reason(sec, owner, reactive))
        if owner is None:
            return AuthVerdict("unprotected", "", "no SecurityFilterChain matches this path")
        if mrule is None:
            return AuthVerdict("unknown", "", f"no matcher in chain {owner.name} covers this path")
        src = _chain_source(owner, mrule)
        if mrule.verdict in _PUBLIC_VERDICTS:
            return AuthVerdict("public", src)
        if mrule.verdict in _PROTECTED_VERDICTS:
            return AuthVerdict("protected", src)
        return AuthVerdict("unknown", "", f"access rule in chain {owner.name} could not be evaluated")
    if sec.external_config:
        return AuthVerdict("unknown", "", sec.external_config)
    if sec.starter:
        return AuthVerdict("protected", "Spring Boot default security")
    fl = _filters(model)
    if fl:
        return AuthVerdict("unknown", "", f"custom filter {', '.join(fl)} may enforce auth; "
                                          "not analyzed until plan 2")
    return AuthVerdict("unprotected", "", "no Spring Security and no auth annotation")


def _url_verdict(model, sec, route) -> AuthVerdict:
    reactive = route.meta.get("kind") == "webflux"
    verbs = list(route.methods) or _FALLBACK_METHODS
    got = [_url_one(model, sec, route.path, v, reactive) for v in verbs]
    worst = min(got, key=lambda v: _RANK[v.state])  # the least protected method decides
    return AuthVerdict(worst.state, worst.source, worst.reason, any(v.ignored for v in got))


# -- public entry point ---------------------------------------------------------

def resolve(model, sec, route) -> AuthVerdict:
    mstate, msource, mreason = _method_verdict(model, sec, route)
    if mstate == "protected":
        verdict = AuthVerdict("protected", msource)
    elif route.meta.get("partial") or route.meta.get("path_unresolved") or route.path == "<unresolved>":
        why = ("handler overlaps a syntax error" if route.meta.get("partial")
               else "route path not resolvable")
        verdict = AuthVerdict("unknown", "", why)
    else:
        u = _url_verdict(model, sec, route)
        if u.state == "protected":
            verdict = u
        elif mstate == "public":
            verdict = AuthVerdict("public", msource, "", u.ignored)
        elif mstate == "unknown":
            verdict = AuthVerdict("unknown", "", mreason, u.ignored)
        else:
            verdict = u
    route.meta["auth"] = {"state": verdict.state, "source": verdict.source,
                          "reason": verdict.reason, "ignored": verdict.ignored}
    if verdict.source.startswith("SecurityFilterChain "):
        route.auth_matcher_verdict = verdict.source
    return verdict
