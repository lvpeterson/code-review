"""Three-state auth resolver for Spring routes.

Every route resolves to `protected | public | unprotected | unknown`. Anything the engine
cannot decide is `unknown` (reported at confidence REVIEW), never `protected` or clean.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from checks.javaengine import guards, security_spring, units
from checks.javaengine.ir import Annotation, FileIR, Method, TypeDecl, iter_types
from checks.javaengine.security_spring import simple, spel_verdict

_FLAG_OF = {"PreAuthorize": "pre_post", "PostAuthorize": "pre_post",
            "Secured": "secured", "RolesAllowed": "jsr250"}
# Annotations of one slot replace each other (method over class). The kinds are in the order
# legacy method security consults them; "filter" only ever shadows a later kind there.
_SLOT_OF = {"PreAuthorize": "pre", "PostAuthorize": "post", "PreFilter": "filter",
            "PostFilter": "filter", "Secured": "secured", "RolesAllowed": "jsr250",
            "PermitAll": "jsr250", "DenyAll": "jsr250"}
_KINDS = (("pre", "post", "filter"), ("secured",), ("jsr250",))
_PUBLIC_VERDICTS = {"permitAll", "anonymous", "access_permit"}
_PROTECTED_VERDICTS = {"denyAll", "authenticated", "role"}
_FALLBACK_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_RANK = {"unprotected": 0, "unknown": 1, "public": 2, "protected": 3}

# Whether a `may_deny` from guards.py on an authorization manager, voter, bean check or permission
# evaluator may make a route protected. Off: each of those reads unknown (see the Java README).
TRUST_AUTHZ_MAY_DENY = False
NOT_TRUSTED = "custom authorization check not trusted yet (see README)"
_NEVER_DENIES = " (its check never denies)"
POST_REASON = "@PostAuthorize runs after the action"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class AuthVerdict:
    state: str  # protected | public | unprotected | unknown
    source: str
    reason: str = ""
    ignored: bool = False
    guarded: bool = False  # unknown because a filter or interceptor may enforce auth


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


# -- method-level verdict ------------------------------------------------------

_BEAN_CALL = re.compile(r"@\w+\.\w+\((?:[^()]|\([^()]*\))*\)")
_ANON_ROLES = {"ROLE_ANONYMOUS", "ANONYMOUS", "IS_AUTHENTICATED_ANONYMOUSLY"}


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


def _arguments(call: str) -> int:
    """How many arguments the SpEL call `@bean.method(...)` passes."""
    inside = call[call.index("(") + 1:-1]
    if not inside.strip():
        return 0
    n, depth, quote = 1, 0, ""
    for ch in inside:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and not depth:
            n += 1
    return n


def _guard_failed(model, exc: Exception) -> str:
    model.cache.setdefault("guard_errors", []).append(exc)
    return f"guard analysis failed: {type(exc).__name__}"


def _bean_verdict(model, call: str, dirs) -> tuple[str, str]:
    """(protected | public | unknown, reason) for a lone `@bean.method(...)`."""
    bean, method = call[1:call.index("(")].split(".")
    try:
        got = guards.bean_check(model, bean, method, _arguments(call), dirs)
    except Exception as exc:  # noqa: BLE001
        return "unknown", _guard_failed(model, exc)
    if isinstance(got, str):
        return "unknown", f"bean check @{bean}.{method} could not be decided: {got}"
    if all(c.verdict == guards.NEVER for c in got):
        return "public", ""
    if all(c.verdict == guards.MAY for c in got):
        if TRUST_AUTHZ_MAY_DENY:
            return "protected", ""
        model.cache["untrusted_check"] = True
        return "unknown", f"bean check @{bean}.{method}: {NOT_TRUSTED}"
    why = next((c.reason for c in got if c.verdict == guards.UNKNOWN), "its methods do not agree")
    return "unknown", f"bean check @{bean}.{method} could not be decided: {why}"


def _expr_verdict(model, name: str, ann: Annotation, f: FileIR, t: TypeDecl | None,
                  m: Method | None, sec) -> tuple[str, str]:
    """('public' | 'unknown' | 'protected', reason) for a counted annotation's value. A 'public'
    with a reason comes from a bean check that never denies."""
    expr = ann.args.get("value")
    values = model.index.string_values(expr, f, t, m) if expr is not None else None
    if values is None:
        # Unresolvable value (a constant outside the repository could be "permitAll()"):
        # undecidable, never protective.
        return "unknown", ""
    out, reason, hollow = "protected", "", ""
    for v in values:
        v = v.strip()
        if name in ("Secured", "RolesAllowed"):
            if v in _ANON_ROLES:
                return "public", ""
            needs = (v, "ROLE_" + v) if name == "RolesAllowed" and not v.startswith("ROLE_") else (v,)
            why = security_spring.anonymous_passes(sec, needs)
            if why:
                out, reason = "unknown", reason or why
            continue
        verdict = spel_verdict(v)
        if verdict == "access_permit":
            return "public", ""
        if verdict == "unknown" and _BEAN_CALL.fullmatch(v):
            got, why = _bean_verdict(model, v, sec.dirs)
            if got == "protected":
                why = security_spring.anonymous_passes(sec, None)
                got = "unknown" if why else got
            if got == "public":
                hollow = _NEVER_DENIES
            elif got == "unknown":
                out, reason = "unknown", reason or why
        elif verdict in ("unknown", "anonymous"):
            out = "unknown"
        elif verdict in ("role", "authenticated"):
            why = security_spring.anonymous_passes(sec, security_spring.spel_needs(v), verdict == "role")
            if why:
                out, reason = "unknown", reason or why
    if hollow and out == "protected" and len(values) == 1:
        return "public", hollow
    return ("unknown", reason) if hollow else (out, reason)


_HANDLER = "MethodSecurityExpressionHandler"
# what changes how an expression is decided; a role hierarchy or permission evaluator does not
_HANDLER_HOOKS = ("createSecurityExpressionRoot", "createEvaluationContext",
                  "createEvaluationContextInternal", "getTrustResolver")


def _custom_handler(model, dirs) -> str:
    """The class that changes how method-security expressions are evaluated, or ''."""
    for f in model.files:
        if dirs is not None and model.module_of(f.path).dir not in dirs:
            continue
        for t in iter_types(f):
            chain = [t, *model.index.supertypes(t)]
            handler = any(simple(n).endswith(_HANDLER) for c in chain for n in (*c.extends, *c.implements))
            found = handler and any(x.name in _HANDLER_HOOKS for c in chain for x in c.methods)
            if not found:  # a trust resolver set on a handler, its own or one it builds
                nodes = list(guards._walk([x.body for x in t.methods] + [x.init for x in t.fields]))
                types = [str(d.get("type")) for d in nodes]
                types += [x for m in t.methods for x in (str(m.return_type), *(p.type for p in m.params))]
                found = any(d.get("k") == "call" and d.get("name") == "setTrustResolver" for d in nodes) \
                    and (handler or any(_HANDLER in x for x in types))
            if found:
                if not t.name.startswith("$"):
                    return t.name
                outer = [x for x in (t.outer or "").split(".") if x and not x.startswith("$")]
                return f"{outer[-1]} anonymous" if outer else "anonymous"
    return ""


def _flag_state(ms, flag: str) -> str:
    return "on" if getattr(ms, flag) else "unreadable" if flag in ms.unresolved_flags else "off"


def _unread_why(model, ms, flag: str) -> str:
    why = ms.why.get(flag, "")
    if why.startswith(security_spring.NOT_SHOWN):
        note = f"{why}; classic non-Boot Spring apps and XML method security read unknown for method annotations"
        if note not in model.notes:
            model.notes.append(note)
    return why or "the method-security enabling flag could not be read"


def _level(model, sec, anns: list[tuple[Annotation, FileIR]], t: TypeDecl | None,
           m: Method | None, label: str, slot: str) -> tuple[str, str, str]:
    """(state, source, reason) of one slot at one level; state is protected|public|unknown|none."""
    ms = sec.method_security
    protected = public = unknown = False
    source = reason = ""
    for a, f in anns:
        for name, inner, inner_f in _effective(model, a, f):
            if _SLOT_OF.get(name) != slot:
                continue
            if slot == "filter":
                state = _flag_state(ms, "pre_post")
                if state == "on":
                    public, source = True, f"@{name} on {label}"
                elif state == "unreadable":
                    unknown = True
                    reason = reason or f"@{name} on {label}: {_unread_why(model, ms, 'pre_post')}"
            elif name in _FLAG_OF:
                state = _flag_state(ms, _FLAG_OF[name])
                custom = _custom_handler(model, sec.dirs) \
                    if state == "on" and _FLAG_OF[name] == "pre_post" else ""
                if custom:
                    note = (f"{custom} changes how method-security expressions are evaluated: "
                            "@PreAuthorize and @PostAuthorize read unknown")
                    if note not in model.notes:
                        model.notes.append(note)
                    unknown = True
                    reason = reason or f"@{name} on {label}: {custom} changes how it is evaluated"
                elif state == "on":
                    v, why = _expr_verdict(model, name, inner, inner_f, t, m, sec)
                    if v == "protected":
                        protected, source = True, f"@{name} on {label}"
                    elif v == "public":
                        public = True
                        source = f"@{name} on {label}{why}" if why else source or f"@{name} on {label}"
                    else:
                        unknown = True
                        reason = reason or (f"@{name} on {label}: {why}" if why else
                                            f"@{name} expression on {label} could not be evaluated")
                elif state == "unreadable":
                    unknown = True
                    reason = reason or f"@{name} on {label}: {_unread_why(model, ms, _FLAG_OF[name])}"
            elif name == "PermitAll":
                public, source = True, source or "@PermitAll"
            elif name == "DenyAll":
                state = _flag_state(ms, "jsr250")
                if state == "on":
                    protected, source = True, f"@DenyAll on {label}"
                elif state == "unreadable":
                    unknown = True
                    reason = reason or f"@DenyAll on {label}: {_unread_why(model, ms, 'jsr250')}"
    if protected:
        return "protected", source, ""
    if unknown:
        return "unknown", "", reason
    if public:
        return "public", source, ""
    return "none", "", ""


def _signature(m: Method) -> tuple[str, ...]:
    return tuple(simple(p.type) for p in m.params)


def _locate(model, route):
    """(type, file, own method | None) for the handler, from meta then file/line."""
    qualified, name, arity = (route.meta.get("handler") or (None, None, None))
    entry = _types(model).get(qualified) if qualified else None
    if entry is not None:
        t, f = entry
        hits = [m for m in t.methods if m.name == name and m.line == route.line
                and (arity is None or len(m.params) == arity)]
        return t, f, hits[0] if len(hits) == 1 else None  # same-line overloads: unpinned
    f = model.file(route.file)
    if f is not None:
        hits = [(t, m) for t in iter_types(f) for m in t.methods
                if m.line == route.line and m.name == route.handler_name
                and not m.is_constructor]
        if len(hits) == 1:
            return hits[0][0], f, hits[0][1]
        if hits:  # same-line overloads: unpinned
            return hits[0][0], f, None
    return None


def _declared(model, refs) -> list | None:
    """(method, type, file) for each (file, type, method index) reference, or None."""
    out = []
    for path, qualified, index in refs:
        f = model.file(path)
        t = next((x for x in iter_types(f) if x.qualified == qualified), None) if f else None
        if t is None or index >= len(t.methods):
            return None
        out.append((t.methods[index], t, f))
    return out


def _hierarchy_verdict(model, sec, route, slot: str) -> tuple[str, str, str] | None:
    """The method-security verdict of a controller route, from every declaration of its handler;
    None when the declarations cannot be located."""
    decls = _declared(model, route.meta.get("declarations") or ())
    maybes = _declared(model, route.meta.get("maybe_declarations") or ())
    cf = model.file(route.meta.get("controller_file") or "")
    ctl = next((x for x in iter_types(cf) if x.qualified == route.meta.get("controller")), None) \
        if cf else None
    if not decls or maybes is None or ctl is None:
        return None
    run, declarer, _f = decls[0]
    if any(m is not run and (m.name, m.line, len(m.params)) == (run.name, run.line, len(run.params))
           for m in declarer.methods):
        return None  # same-line overloads are not told apart
    idx = model.index
    name = route.handler_name
    none = ("none", "", "")

    def of_type(x: TypeDecl) -> tuple[str, str, str]:
        f = idx.file_of(x)
        return _level(model, sec, [(a, f) for a in x.annotations], x, None, x.name, slot)

    def agreed(types) -> tuple[str, str, str]:
        got = [v for v in map(of_type, types) if v[0] != "none"]
        if len({v[0] for v in got}) > 1:
            return "unknown", "", f"class-level security above {ctl.name} disagrees for {name}()"
        return got[0] if got else none

    def method_level(group) -> tuple[str, str, str]:  # the nearest annotated declaration wins
        for m, t, f in group:
            v = _level(model, sec, [(a, f) for a in m.annotations], t, None, name, slot)
            if v[0] != "none":
                return v
        return none

    def class_level(declaring: TypeDecl) -> tuple[str, str, str]:
        if declaring is ctl:
            own = of_type(ctl)
            return own if own[0] != "none" else agreed(idx.supertypes(ctl))
        below = [ctl]  # the controller and the superclasses under the declaring type
        for s in idx.supertypes(ctl):
            if s is declaring:
                break
            if s.kind == "class":
                below.append(s)
        near = next((v for v in map(of_type, below) if v[0] != "none"), none)
        far = of_type(declaring)
        if far[0] == "none":
            far = agreed(idx.supertypes(declaring))
        res = far if near[0] == "none" else near if near[0] == far[0] else None
        if res is None:
            return ("unknown", "", f"class-level security of {ctl.name} and of {declaring.name}, which "
                                   f"declares {name}(), disagree")
        # an annotation elsewhere in the hierarchy, not carried by the declaration, may still apply
        if res[0] in ("none", "public") and agreed(idx.supertypes(ctl))[0] not in ("none", res[0]):
            return "unknown", "", f"class-level security above {ctl.name} may apply to {name}()"
        return res

    res = method_level(decls)
    fallback = class_level(decls[0][1]) if res[0] == "none" else None
    res = fallback or res
    for c in maybes:
        other = method_level([c])
        if other[0] == "none":
            if not route.meta.get("path_unresolved"):
                continue  # certainly the same method: an unannotated declaration adds nothing
            other = class_level(decls[0][1])
        if other[0] != res[0]:
            return "unknown", "", "ambiguous overload"
    return res


def _slotted(model, anns: list[tuple[Annotation, FileIR]]) -> set[str]:
    """The slots of the security annotations in `anns`, composed ones included."""
    return {_SLOT_OF[name] for a, f in anns for name, _, _ in _effective(model, a, f) if name in _SLOT_OF}


def _class_disagrees(model, sec, route, slots) -> str:
    """Why class-level annotations up the hierarchy, for a slot no method declaration takes,
    do not agree with a 'public'; '' when they do."""
    decls = _declared(model, route.meta.get("declarations") or ()) or []
    if not decls:
        found = _locate(model, route)
        if found is None:
            return ""
        t, f, own = found
        chain = [(t, f)] + [(x, model.index.file_of(x)) for x in model.index.supertypes(t)]
        decls = [(m, x, xf) for x, xf in chain for m in x.methods
                 if own is not None and m.name == own.name and len(m.params) == len(own.params)]
    cf = model.file(route.meta.get("controller_file") or "")
    ctl = next((x for x in iter_types(cf) if x.qualified == route.meta.get("controller")), None) if cf else None
    classes: dict[int, TypeDecl] = {}
    for x in [ctl] + [t for _, t, _ in decls]:
        if x is not None:
            for c in [x] + model.index.supertypes(x):
                classes.setdefault(id(c), c)
    taken = {s for m, _, f in decls for s in _slotted(model, [(a, f) for a in m.annotations])}
    for slot in slots:
        if slot in taken or slot == "filter":
            continue
        states = [_level(model, sec, [(a, model.index.file_of(c)) for a in c.annotations], c, None,
                         c.name, slot) for c in classes.values()]
        kinds = {v[0] for v in states} - {"none"}
        if kinds - {"public"}:
            return next((v[2] for v in states if v[0] == "unknown"), "") \
                or f"class-level security of {route.handler_name}() disagrees up the hierarchy"
    return ""


def _combined(model, sec, route, got: dict, slots) -> tuple[str, str, str]:
    """The verdict of annotations that all apply: every one of them has to pass."""
    states = [got[s] for s in slots if s != "filter" or got[s][0] == "unknown"]
    for want in ("protected", "unknown"):
        hit = next((v for v in states if v[0] == want), None)
        if hit:
            return hit
    public = [v for v in states if v[0] == "public"]
    if not public:
        return "none", "", ""
    hollow = next((v for v in public if v[1].endswith(_NEVER_DENIES)), None)
    if hollow:  # nothing is declared but a check that never denies
        why = _class_disagrees(model, sec, route, slots)
        if why:
            return "unknown", "", why
    return hollow or public[0]


def _method_verdict(model, sec, route) -> tuple[str, str, str]:
    """(M state in protected|public|unknown|none, source, reason). Each slot has its own
    method-over-class lookup. @EnableMethodSecurity applies all of them; legacy global method
    security applies only the first kind that has an annotation."""
    got = {s: _nearest_verdict(model, sec, route, s) for kind in _KINDS for s in kind}
    safe = bool(route.methods) and not route.meta.get("methods_unresolved") \
        and all(m.upper() in _SAFE_METHODS for m in route.methods)
    if not safe and got["post"][0] == "protected":  # it cannot stop what the handler has done
        got["post"] = ("unknown", "", POST_REASON)

    def under(mode: str) -> tuple[str, str, str]:
        if mode == "legacy":
            kind = next((k for k in _KINDS if any(got[s][0] != "none" for s in k)), ())
            return _combined(model, sec, route, got, kind)
        return _combined(model, sec, route, got, [s for k in _KINDS for s in k])

    ms = sec.method_security
    # with a proven enabler, modes include those of others that may be active
    if len(ms.modes) == 1 and not (sec.hidden_config or sec.external_config):
        return under(next(iter(ms.modes)))
    new, legacy = under("new"), under("legacy")
    if new[0] == legacy[0]:
        return new
    return "unknown", "", ("it cannot be told whether @EnableMethodSecurity or legacy global method "
                           "security applies, and they combine these annotations differently")


def _nearest_verdict(model, sec, route, slot: str) -> tuple[str, str, str]:
    """The verdict of one slot at its nearest annotated level; method beats class."""
    if route.meta.get("declarations"):
        got = _hierarchy_verdict(model, sec, route, slot)
        if got is not None:
            return got
    found = _locate(model, route)
    if found is None:
        return ("none", "", "") if slot == "filter" else _recorded_verdict(sec, route)
    t, f, own = found
    idx = model.index
    chain = [(t, f)] + [(s, idx.file_of(s)) for s in idx.supertypes(t)]
    handler = route.meta.get("handler") or (None, route.handler_name, None)
    name = own.name if own is not None else handler[1]
    arity = len(own.params) if own is not None else handler[2]

    def cands(skip_same_class_others: bool):
        for ot, of in chain:
            for m in ot.methods:
                if m.name == name and (arity is None or len(m.params) == arity):
                    if skip_same_class_others and ot is t and m is not own:
                        continue
                    yield m, ot, of

    def verdict(group) -> tuple[str, str, str]:
        pairs = [(a, of) for m, ot, of in group for a in m.annotations]
        mine = own if own is not None and any(m is own for m, _, _ in group) else None
        state = _level(model, sec, pairs, t, mine, route.handler_name, slot)
        if state[0] != "none":
            return state
        class_pairs = [(a, cf) for ct, cf in chain for a in ct.annotations]
        return _level(model, sec, class_pairs, t, None, t.name, slot)

    if own is not None:
        sig = _signature(own)
        everyone = list(cands(True))
        group = [c for c in everyone if c[0] is own or _signature(c[0]) == sig]
        res = verdict(group)
        # A supertype method whose parameter types differ textually (generics) is not
        # provably an override of the handler: it must not disagree with the verdict.
        for c in everyone:
            if c not in group and verdict([c])[0] != res[0]:
                return "unknown", "", "ambiguous overload"
        return res
    groups: dict[tuple, list] = {}
    for c in cands(False):
        groups.setdefault(_signature(c[0]), []).append(c)
    results = [verdict(g) for g in groups.values()]
    if not results:  # nothing in the scan declares the method (an inherited repository method)
        secured = any(_SLOT_OF.get(name) == slot for ct, cf in chain for a in ct.annotations
                      for name, _, _ in _effective(model, a, cf))
        if secured:
            return "unknown", "", "repository method not declared in the scan"
        return verdict([])
    if any(r[0] != results[0][0] for r in results):
        return "unknown", "", "ambiguous overload"
    return results[0]


def _recorded_verdict(sec, route) -> tuple[str, str, str]:
    """Handler declaration not located: annotation values cannot be read, so a counted
    annotation is undecidable (unknown), never protected."""
    ms = sec.method_security
    state, reason = "none", ""
    for n in sorted(route.auth_decorators):
        flag = _FLAG_OF.get(n)
        if flag is not None and _flag_state(ms, flag) != "off":
            state = "unknown"
            reason = f"@{n} on {route.handler_name}: handler declaration not located"
    if route.explicit_access == "DenyAll":
        fs = _flag_state(ms, "jsr250")
        if fs == "on":
            return "protected", f"@DenyAll on {route.handler_name}", ""
        if fs == "unreadable":
            state, reason = "unknown", f"@DenyAll on {route.handler_name}: enabling flag could not be read"
    if state == "unknown":
        return state, "", reason
    if route.explicit_access == "PermitAll":
        return "public", "@PermitAll", ""
    return "none", "", ""


# -- URL-level verdict ----------------------------------------------------------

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
    if not reasons and owner is not None and any(r.regex for r in owner.rules):
        reasons.append(f"a regex matcher in SecurityFilterChain {owner.name} may not be decided: it can match "
                       "only one of the path and its trailing-slash form")
    return "; ".join(dict.fromkeys(reasons)) or (
        "more than one SecurityFilterChain could own this path and Spring's pick is not decidable")


def _boot_off(sec) -> AuthVerdict | None:
    """The verdict when an exclusion turns the default chain off, or may."""
    stacks = (sec.stack,) if sec.stack else security_spring.STACKS
    off = [sec.default_off[s] for s in stacks if s in sec.default_off]
    if not off:
        return None
    why = "; ".join(dict.fromkeys(off))
    if sec.enabled.intersection(stacks):
        return AuthVerdict("unknown", "", f"{why}; a security annotation may still create a default chain")
    if len(off) < len(stacks):
        return AuthVerdict("unknown", "", f"{why}; the stack of the application could not be told")
    return AuthVerdict("unprotected", "", why)


def _annotated_stacks(sec, reactive: bool) -> tuple[str, ...]:
    """The stacks `@Enable*Security` must cover when the default chain rests on it."""
    if sec.stack:
        return (sec.stack,)
    if sec.no_web:
        return ("reactive",) if reactive else ("servlet",)
    return security_spring.STACKS


def _guarded(model, sec, route, reactive: bool, public: bool = False) -> AuthVerdict:
    """The verdict of the filters and interceptors in the way. With `public` (something else reads
    public), one that sets the security context counts too: it may still turn a request away."""
    kinds = {"web_filter"} if reactive else {"servlet_filter", "interceptor"}
    if sec.stack != "servlet":
        kinds.add("web_filter")  # a handler that returns no publisher may still be served reactively
    try:
        found = guards.applying(model, route, sec.dirs, kinds)
    except Exception as exc:  # noqa: BLE001
        return AuthVerdict("unknown", "", _guard_failed(model, exc), guarded=True)
    why = [f"{g.kind} {g.name} ({g.file}:{g.line}) may enforce auth: {g.reason}"
           for g in (r.guard for r, _ in found)
           if g.auth_related and (public or not g.populates_context) and g.verdict != guards.NEVER]
    if why:
        return AuthVerdict("unknown", "", "; ".join(dict.fromkeys(why)), guarded=True)
    return AuthVerdict("unprotected", "", "no Spring Security and no auth annotation")


def _url_path(model, sec, route, path: str, method: str, reactive: bool) -> AuthVerdict:
    """The verdict for a mapping: for an MVC one, the least protected of the paths that serve it."""
    got = _slash_path(model, sec, route, path, method, reactive)
    if reactive or route.meta.get("kind") not in (None, "spring", "springdata"):
        return got
    suffixes = security_spring.suffix_variants(sec, path)
    if not suffixes:
        return got
    others = [_url_one(model, sec, route, path, method, reactive, suffix=s) for s in suffixes]
    ignored = got.ignored or any(o.ignored for o in others)
    other = min(others, key=lambda v: _RANK[v.state])
    if _RANK[other.state] >= _RANK[got.state]:
        return replace(got, ignored=ignored)
    why = (f"Spring MVC suffix pattern matching also serves {path}.* for this mapping, which an ant or "
           "regex matcher does not treat like the bare path")
    detail = other.reason or other.source
    why = f"{why}: {detail}" if detail else why
    state = "unprotected" if other.state == "public" and got.state == "protected" else other.state
    return replace(other, state=state, reason=why, ignored=ignored)


def _slash_path(model, sec, route, path: str, method: str, reactive: bool) -> AuthVerdict:
    """The verdict for `path`, and for an MVC or JAX-RS mapping for `path/` if that is less protected."""
    got = _url_one(model, sec, route, path, method, reactive)
    if not reactive and route.meta.get("kind") == "jaxrs" and got.state == "protected" \
            and path != security_spring.UNRESOLVED_PATH and not path.endswith("/"):
        # JAX-RS matching also accepts a trailing slash (whatever the Spring version), which an
        # ant or regex matcher may not take like the bare path
        other = _url_one(model, sec, route, path + "/", method, reactive)
        if _RANK[other.state] < _RANK[got.state]:
            detail = other.reason or other.source
            why = f"JAX-RS also serves {path}/, which the URL rules may not cover" \
                + (f": {detail}" if detail else "")
            state = "unprotected" if other.state == "public" else other.state
            return replace(other, state=state, reason=why, ignored=got.ignored or other.ignored)
        return got
    if reactive or route.meta.get("kind") not in (None, "spring", "springdata") \
            or not security_spring.slash_variant(sec, path):
        return got
    other = _url_one(model, sec, route, path + "/", method, reactive, slash=True)
    ignored = got.ignored or other.ignored
    if _RANK[other.state] >= _RANK[got.state]:
        return replace(got, ignored=ignored)
    why = (f"Spring MVC 5 also serves {path}/ for this mapping, which an ant or regex matcher "
           "does not treat like the bare path")
    detail = other.reason or other.source
    why = f"{why}: {detail}" if detail else why
    # opening the slash form beside a restricted path declares nothing public about the handler
    state = "unprotected" if other.state == "public" and got.state == "protected" else other.state
    return replace(other, state=state, reason=why, ignored=ignored)


def _url_one(model, sec, route, path: str, method: str, reactive: bool,
             slash: bool = False, suffix: str = "") -> AuthVerdict:
    rule, amb = security_spring.ignored(sec, path, method, reactive=reactive, slash=slash, suffix=suffix)
    if rule is not None:
        where = "anyRequest" if rule.patterns is None else ", ".join(rule.patterns)
        return AuthVerdict("unprotected", f"WebSecurity ignoring ({rule.file}:{rule.line}): {where}",
                           "", True)
    if sec.hidden_config:
        # A syntax error may have swallowed a chain or ignoring rule: nothing can be decided.
        return AuthVerdict("unknown", "", sec.hidden_config)
    if amb:
        bad = [r for r in sec.ignoring if not r.resolved]
        why = "; ".join(f"unresolved ignoring rule ({r.file}:{r.line})"
                        + (f": {r.reason}" if r.reason else "") for r in bad) \
            or "an ignoring rule might match this path"
        return AuthVerdict("unknown", "", why)
    chained = any(c.reactive == reactive for c in sec.chains)
    if sec.customized and (chained or sec.starter):
        return AuthVerdict("unknown", "", sec.customized)
    if chained:
        owner, mrule, amb = security_spring.select(sec, path, method, reactive=reactive, slash=slash,
                                                   suffix=suffix)
        if amb:
            return AuthVerdict("unknown", "", _ambiguity_reason(sec, owner, reactive))
        if owner is None:
            return AuthVerdict("unprotected", "", "no SecurityFilterChain matches this path")
        if mrule is None:
            return AuthVerdict("unknown", "", f"no matcher in chain {owner.name} covers this path")
        src = _chain_source(owner, mrule)
        if mrule.custom_check and not TRUST_AUTHZ_MAY_DENY:
            model.cache["untrusted_check"] = True
            return AuthVerdict("unknown", "", f"access({mrule.custom_check}) in chain {owner.name}: "
                                              f"{NOT_TRUSTED}")
        if mrule.verdict in _PUBLIC_VERDICTS:
            return AuthVerdict("public", src)
        if mrule.verdict in ("role", "authenticated"):
            why = security_spring.anonymous_passes(sec, mrule.needs, mrule.verdict == "role")
            if why:
                return AuthVerdict("unknown", "", f"access rule in chain {owner.name}: {why}")
        if mrule.verdict in _PROTECTED_VERDICTS:
            return AuthVerdict("protected", src)
        return AuthVerdict("unknown", "", f"access rule in chain {owner.name} could not be evaluated")
    if sec.external_config:
        return AuthVerdict("unknown", "", sec.external_config)
    off = _boot_off(sec)
    if off is not None:
        if off.state != "unprotected":
            return off
        guarded = _guarded(model, sec, route, reactive)
        return guarded if guarded.state == "unknown" else off
    if sec.starter:
        if sec.config_only is not None and not sec.config_only.issuperset(_annotated_stacks(sec, reactive)):
            return AuthVerdict("unknown", "", security_spring.NO_CONFIGURATION)
        why = security_spring.anonymous_passes(sec, None, False)
        if why:
            return AuthVerdict("unknown", "", why)
        return AuthVerdict("protected", "Spring Boot default security")
    return _guarded(model, sec, route, reactive)


def _least(route, verbs: list[str], got: list[AuthVerdict]) -> AuthVerdict:
    """The least protected method decides; where that is the HEAD nobody mapped, the reason says so."""
    worst = min(got, key=lambda v: _RANK[v.state])
    verb = verbs[got.index(worst)]
    if verb == "HEAD" and "HEAD" not in [m.upper() for m in route.methods] and "GET" in verbs \
            and _RANK[got[verbs.index("GET")].state] > _RANK[worst.state]:
        why = "HEAD, which runs the GET handler, is judged too"
        why = f"{why}: {worst.reason or worst.source}" if worst.reason or worst.source else why
        if worst.state == "public" and got[verbs.index("GET")].state == "protected":
            # opening HEAD beside a restricted GET declares nothing public about the handler
            return replace(worst, state="unprotected", reason=why)
        return replace(worst, reason=why)
    return worst


def _url_verdict(model, sec, route) -> AuthVerdict:
    from checks.javaengine import auth_servlet

    reactive = route.meta.get("kind") == "webflux"
    verbs = auth_servlet.with_head(route, list(route.methods) or _FALLBACK_METHODS)
    got = [_url_path(model, sec, route, route.meta.get("security_path", route.path), v, reactive) for v in verbs]
    worst = _least(route, verbs, got)
    return AuthVerdict(worst.state, worst.source, worst.reason, any(v.ignored for v in got),
                       any(v.guarded for v in got))


# -- public entry point ---------------------------------------------------------

def _undecided(u: AuthVerdict) -> str:
    return f"URL-level verdict undecidable: {u.reason}" if u.state == "unknown" and u.reason else ""


def _replaced_in_config(model, method: str) -> str:
    """The GlobalMethodSecurityConfiguration subclass that overrides `method`, if any."""
    for f in model.files:
        for t in iter_types(f):
            chain = [t, *model.index.supertypes(t)]
            if any(simple(n) == "GlobalMethodSecurityConfiguration" for c in chain for n in c.extends) \
                    and any(x.name == method for c in chain for x in c.methods):
                return t.name
    return ""


def _resolve_view(model, sec, route, unit: str) -> AuthVerdict:
    mstate, msource, mreason = _method_verdict(model, sec, route)
    own = _replaced_in_config(model, "accessDecisionManager") if mstate in ("protected", "public") else ""
    if own:
        mstate, mreason = "unknown", (f"{own} replaces the AccessDecisionManager of method security; "
                                      "its voters are not evaluated")
    custom = _replaced_in_config(model, "customMethodSecurityMetadataSource")
    if custom:  # it is consulted before every annotation, and may secure what has none
        mstate, mreason = "unknown", (f"{custom} adds a custom method-security metadata source, "
                                      "which is not evaluated")
    elif sec.method_security.opaque:
        mstate, mreason = "unknown", sec.method_security.opaque
    unresolved_path = bool(route.meta.get("path_unresolved")) or route.path == "<unresolved>"
    if route.meta.get("auth_unresolved"):  # it cannot be told under what this handler is served
        ignored = False if unresolved_path else _url_verdict(model, sec, route).ignored
        verdict = AuthVerdict("unknown", "", route.meta["auth_unresolved"], ignored)
    elif mstate == "protected":
        verdict = AuthVerdict("protected", msource)
    elif route.meta.get("partial") or unresolved_path or route.meta.get("servlet_path"):
        why = ("handler overlaps a syntax error" if route.meta.get("partial")
               else "route path not resolvable" if unresolved_path
               else "servlet path set; matcher semantics depend on matcher type")
        # The ignoring verdict is still recorded when the path itself is usable.
        ignored = False if unresolved_path else _url_verdict(model, sec, route).ignored
        verdict = AuthVerdict("unknown", "", why, ignored)
    else:
        from checks.javaengine import auth_servlet      # imports this module in turn

        u = auth_servlet.limit_url(model, sec, route, unit, _url_verdict(model, sec, route))
        if u.state == "protected":
            verdict = u
        elif mstate == "public" and u.state == "unknown" and (u.guarded or msource.endswith(_NEVER_DENIES)):
            # a filter may still deny, or the only check there is never does: nothing is declared
            verdict = u
        elif mstate == "public":
            # An explicit developer declaration wins over an undecidable URL verdict.
            verdict = AuthVerdict("public", msource, _undecided(u), u.ignored)
        elif mstate == "unknown":
            verdict = AuthVerdict("unknown", "", "; ".join(x for x in (mreason, _undecided(u)) if x),
                                  u.ignored)
        else:
            verdict = u
    if verdict.state == "public":
        # whatever made it public, a filter or interceptor on the path still runs
        g = _guarded(model, sec, route, route.meta.get("kind") == "webflux", public=True)
        if g.state == "unknown":
            verdict = AuthVerdict("unknown", "", g.reason, verdict.ignored, True)
    return verdict


# -- layers ---------------------------------------------------------------------

def combine_layers(verdicts: list[AuthVerdict]) -> AuthVerdict:
    """Independent protections of one request: any that protects is enough; failing that, any that
    cannot be decided makes the whole unknown; else public if one of them declares it."""
    ignored = any(v.ignored for v in verdicts)
    guarded = any(v.guarded for v in verdicts)

    def joined(vs) -> str:
        return "; ".join(dict.fromkeys(v.reason for v in vs if v.reason))

    hit = next((v for v in verdicts if v.state == "protected"), None)
    if hit:
        return AuthVerdict("protected", hit.source, hit.reason, ignored, guarded)
    unknown = [v for v in verdicts if v.state == "unknown"]
    if unknown:
        return AuthVerdict("unknown", "", joined(unknown), ignored, guarded)
    public = [v for v in verdicts if v.state == "public"]
    if public:   # an annotation on the code speaks before configuration
        hit = next((v for v in public if v.source.startswith("@")), public[0])
        return AuthVerdict("public", hit.source, hit.reason, ignored, guarded)
    return AuthVerdict("unprotected", next((v.source for v in verdicts if v.source), ""),
                       joined(verdicts), ignored, guarded)


_AUTH_CALLS = ("isUserInRole", "getUserPrincipal", "getRemoteUser", "authenticate")
_MAX_HELPERS = 3


def handler_checks(model, route) -> str | None:
    """The in-method check the handler, or a method of its own classes it calls, makes."""
    found = _locate(model, route)
    if found is None or found[2] is None:
        return None
    t, f, own = found
    chain = [t, *model.index.supertypes(t)]
    todo, seen = [(own, t, f, 0)], {id(own)}
    while todo:
        m, owner, of, depth = todo.pop(0)
        nodes = list(guards._walk(m.body or []))
        sessions = {p.name for p in m.params if simple(p.type) == "HttpSession"}
        sessions |= {x.name for c in chain for x in c.fields if simple(x.type) == "HttpSession"}
        sessions |= {d.get("name") for d in nodes if d.get("k") == "local"
                     and (simple(str(d.get("type"))) == "HttpSession"
                          or (d.get("init") or {}).get("name") == "getSession")}
        for d in nodes:
            if d.get("k") != "call":
                continue
            name, obj = d.get("name"), d.get("obj") or {}
            if name in _AUTH_CALLS:
                return name
            holder = obj.get("id") or obj.get("name")
            if name == "getAttribute" and d.get("args") and (
                    obj.get("name") == "getSession" or holder in sessions or "session" in str(holder).lower()):
                values = model.index.string_values(d["args"][0], of, owner, m)
                if values is None or any(guards._AUTH_RE.search(v) for v in values):
                    return "a session attribute check"
            if depth < _MAX_HELPERS and (not obj or obj.get("k") == "this"):
                for c in chain:
                    for x in c.methods:
                        if x.name == name and id(x) not in seen:
                            seen.add(id(x))
                            todo.append((x, c, model.index.file_of(c), depth + 1))
    return None


def _url_layer(model, sec, route, unit: str) -> AuthVerdict:
    """Spring URL rules and filters for a servlet or JAX-RS route, which has no method security."""
    from checks.javaengine import auth_servlet

    unresolved = bool(route.meta.get("path_unresolved")) or route.path == "<unresolved>"
    if route.meta.get("auth_unresolved") or route.meta.get("partial") or unresolved:
        ignored = False if unresolved else _url_verdict(model, sec, route).ignored
        why = route.meta.get("auth_unresolved") or (
            "handler overlaps a syntax error" if route.meta.get("partial") else "route path not resolvable")
        if route.meta.get("kind") == "jaxrs":
            from checks.javaengine import auth_jaxrs      # imports this module in turn

            why = "; ".join(x for x in (why, auth_jaxrs.interface_note(model, route)) if x)
        return AuthVerdict("unknown", "", why, ignored)
    return auth_servlet.limit_url(model, sec, route, unit, _url_verdict(model, sec, route))


def _layered(model, sec, route, unit: str) -> AuthVerdict:
    """The verdict of one unit: every layer, method by method, the least protected method decides."""
    from checks.javaengine import auth_jaxrs, auth_servlet

    kind = route.meta.get("kind")
    if kind not in auth_servlet.SERVLET_STACK:
        return _resolve_view(model, sec, route, unit)
    spring = kind in ("spring", "springdata")
    unsure = route.meta.get("auth_unresolved") or route.meta.get("partial") \
        or route.meta.get("path_unresolved") or route.path == "<unresolved>"
    if unsure:   # nothing about paths or registration can be relied on
        return _resolve_view(model, sec, route, unit) if spring else _url_layer(model, sec, route, unit)
    verbs = auth_servlet.verbs_of(route)
    container = {v: auth_servlet.container_verdict(model, unit, route, v) for v in verbs}
    filters = auth_servlet.filter_layer(model, unit, route)
    if spring and filters is None and not any(container.values()):
        return _resolve_view(model, sec, route, unit)
    got = []
    for verb in verbs:
        # one method at a time: the layers must not bring HEAD back into the verdict for GET
        one = replace(route, methods=[verb], meta={**route.meta, "own_head": True})
        layers = [_resolve_view(model, sec, one, unit) if spring else _url_layer(model, sec, one, unit),
                  container[verb], filters]
        if kind == "jaxrs":
            layers.extend(auth_jaxrs.layers(model, unit, route, verb))
        got.append(combine_layers([v for v in layers if v is not None]))
    worst = _least(route, verbs, got)
    out = AuthVerdict(worst.state, worst.source, worst.reason, any(v.ignored for v in got),
                      any(v.guarded for v in got))
    if out.state == "public" or (not spring and out.state == "unprotected"):
        g = _guarded(model, sec, route, False, public=out.state == "public")
        if g.state == "unknown":
            out = AuthVerdict("unknown", "", g.reason, out.ignored, True)
    if not spring and out.state == "unprotected":
        check = handler_checks(model, route)
        if check:
            out = AuthVerdict("unknown", "", f"the handler makes its own check ({check})", out.ignored)
    return out


def resolve(model, sec, route) -> AuthVerdict:
    """The least protected verdict over every unit that deploys the route."""
    # a route exists where its controller is deployed, which may not be where the method is declared
    served = route.meta.get("controller_file") or route.file
    got = [(u, _layered(model, view, route, u)) for u, view in security_spring.views(model, sec, served)]
    unit, worst = min(got, key=lambda p: _RANK[p[1].state])  # ties: the first unit
    verdict = AuthVerdict(worst.state, worst.source, worst.reason, any(v.ignored for _, v in got))
    if len(got) > 1:
        tag = f" [deployed by {units.label(unit)}]"
        if verdict.source:
            verdict.source += tag
        else:
            verdict.reason += tag
    if _RANK[verdict.state] > _RANK["unknown"]:
        # A unit that only may deploy the code can lower a verdict to unknown, never below.
        for other, why, view in security_spring.possible_views(model, sec, served):
            v = _layered(model, view, route, other)
            if _RANK[v.state] < _RANK[worst.state]:
                reason = f"module {units.label(other)} may deploy this code ({why})"
                if v.reason:
                    reason += f": {v.reason}"
                verdict = AuthVerdict("unknown", "", reason, verdict.ignored)
                break
    route.meta["auth"] = {"state": verdict.state, "source": verdict.source,
                          "reason": verdict.reason, "ignored": verdict.ignored}
    if len(got) > 1:
        route.meta["auth"]["units"] = [{"unit": u, "state": v.state, "source": v.source, "reason": v.reason}
                                       for u, v in got]
    route.auth_matcher_verdict = (verdict.source if verdict.source.startswith("SecurityFilterChain ")
                                  else None)
    return verdict
