"""GO route-level flow rules: GO-CSRF-001 and GO-DES-001.

GO-CSRF-001  a POST, PUT, PATCH or DELETE route authenticated by a cookie credential, whose handler reads form values, with
             no CSRF protection on its own middleware chain
GO-DES-001   a sensitive business flow (login, signup, password reset, OTP, checkout, coupon, invite, ...) with no rate limit
             on its chain and no CAPTCHA verification in its handler

Same ownership as the other route rules: a finding belongs to the analyzer of its route (the route list the analyzer passes in
holds its own routes and its orphans' routes).

A false "safe" is the worst outcome, so a rule drops a route only on positive evidence that it does not apply (a safe method, a
header-only credential, a handler read in full that reads no form, a CSRF or limiter entry of the table on the route's own
resolved chain and not conditional, a CAPTCHA verify call of the table in the handler). A name that only looks like a control, a
chain the scanner could not resolve, a handler it could not read, a method it does not know, a control that is conditional or
that is used somewhere it cannot place: the finding is kept and marked ``REVIEW``. A finding is definite only in a run that is not
degraded, from type-resolved facts, with every deciding fact known.
"""

from __future__ import annotations

import re

from core.models import Finding, Route
from languages.go import flow_tables
from languages.go.auth import ALSO_SERVED, ROOT_KINDS, AuthVerdict, chain_detail, classify
from languages.go.facts import CallFact, Function, MiddlewareRef, RouteFact
from languages.go.files import iter_go_files
from languages.go.model import GoModel
from languages.go.routes import full_path
from languages.go.rules_config import _go_text, _imports
from languages.go.rules_errors import _Region, _function_text, _match, _name_words, _raw_lines, _route_region
from languages.go.rules_inventory import (_LIMITER_NAME, _by_name, _call_names, _conditional, _fn_region, _has_limiter,
                                          _next_before, _paren, _reach, _split_top)
from languages.go.tables import load_tables

REVIEW = "REVIEW"
_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_ANY = {"", "*", "ANY", "ALL"}
_VERSION = re.compile(r"v\d+")

# -- what a body reads ---------------------------------------------------------------------------------------------------
# request form values: net/http, gin, echo, fiber and gorilla/schema style readers
_FORM_READ = re.compile(
    r"\.\s*(?:FormValue|PostFormValue|ParseForm|ParseMultipartForm|FormFile|FormParams|MultipartForm|PostForm|DefaultPostForm|"
    r"PostFormArray|PostFormMap|GetPostForm|GetPostFormArray|GetPostFormMap|FormValues|Form)\b|\bbinding\s*\.\s*Form\w*")
# generic binders: they read a form when the target struct has form tags (gin and echo also fall back to field names)
_BIND = re.compile(r"\.\s*(?:ShouldBind|Bind|MustBindWith|ShouldBindWith|BodyParser|ShouldBindBodyWith|MustBind)\s*\(")
_COOKIE = re.compile(
    r"\.\s*(?:Cookie|Cookies|GetCookie)\s*\(|\.\s*Cookies\b|\bsessions\s*\.\s*Default\s*\(|\bsessions?\s*\.\s*(?:Get|Start)\w*\s*\(|"
    r"\b\w*[Ss]tore\w*\s*\.\s*(?:Get|New|Session)\s*\(|\b\w*[Ss]ession\w*\s*\.\s*(?:Get\w*|Load\w*|Start\w*|Exists)\s*\(|"
    r"\.\s*Session\s*\(")
_COOKIE_RAW = re.compile(r"""["'`]Cookie["'`]""", re.I)
_HEADER_RAW = re.compile(
    r"""\bAuthorization\b|\bBearer\b|["'`]X-[A-Za-z-]*(?:Key|Token)|\.\s*BasicAuth\s*\(|\bGetHeader\s*\(|\.\s*Header\s*\.\s*Get\s*\(|"""
    r"""\.\s*Query\s*\(\s*["'`](?:api_?key|token|access_token)["'`]|\.\s*GetReqHeader|\.\s*Get\s*\(\s*["'`]Authorization""", re.I)
_CSRF_NAME = re.compile(r"(?i)csrf|xsrf|nosurf|crossorigin")
_CAPTCHA_NAME = re.compile(r"(?i)captcha|turnstile|siteverify")
# methods and helpers of the limiter libraries that take a decision on a request (a constructor alone limits nothing)
_LIMIT_METHOD = re.compile(
    r"\.\s*(?:Allow|AllowN|Wait|WaitN|Reserve|ReserveN|Take|Peek|Check|Limit|LimitFunc|LimitByRequest|HttpError|Handler|"
    r"HandlerFunc|Middleware|ServeHTTP)\s*\(")
_LIMIT_CALL = re.compile(r"^(?:NewMiddleware|Middleware\w*|Handler\w*|Limit\w*|Wrap\w*)$")
_IDENT = r"[A-Za-z_]\w*"


# -- source helpers --------------------------------------------------------------------------------------------------------
def _raw(model: GoModel, reg: _Region) -> str:
    return "\n".join(_raw_lines(model, reg.file)[reg.start - 1:reg.end])


def _line_of(reg: _Region, text: str, pos: int) -> int:
    return reg.start + text.count("\n", 0, pos)


def _fn_of(model: GoModel, reg: _Region) -> Function | None:
    for f in model.facts.functions.values():
        if f.file == reg.file and f.start_line == reg.start and f.end_line == reg.end:
            return f
    return None


def _faux(fn: Function, line: int, name: str) -> CallFact:
    return CallFact(pkg=None, recv=None, name=name, args=[], assigned_to=[], error_ignored=False, in_go=False,
                    deferred=False, file=fn.file, line=line, function=fn.id, closure_line=None, resolution="name")


def _pkg_names(alias: str | None, path: str) -> list[str]:
    """The names a file may use for an imported package: its alias, else the guesses a path allows (the last element, each
    part of it, and the parts joined: ``go-recaptcha`` is package ``recaptcha``). A dot or blank import has no name."""
    if alias in ("_", "."):
        return []
    if alias:
        return [alias]
    last = [p for p in path.split("/") if not _VERSION.fullmatch(p)][-1]
    parts = [p for p in re.split(r"[-.]", last) if p and p != "go"]
    return list(dict.fromkeys([last, *parts, "".join(parts)]))


def _imported(model: GoModel, file: str, key: str) -> list[str]:
    names: list[str] = []
    for f, _line, alias, path in _imports(model):
        if f == file and flow_tables.path_match(key, path):
            names += _pkg_names(alias, path)
    return names


def _may_read(model: GoModel, kind: str) -> set[str]:
    """Ids of the project functions that may hold what ``kind`` looks for (their text matches, or their file imports the library)."""
    cache = model.cache.setdefault("flows_may", {})
    if kind not in cache:
        ids: set[str] = set()
        imports = {k: {f for f, _l, _a, p in _imports(model) if flow_tables.path_match(k, p)} for k in ("limiters", "captcha")}
        for f in model.facts.functions.values():
            text = _function_text(f)
            if kind == "form":
                hit = bool(_FORM_READ.search(text) or _BIND.search(text))
            elif kind == "cred":
                hit = bool(_COOKIE.search(text) or _COOKIE_RAW.search(f.body) or _HEADER_RAW.search(f.body))
            elif kind == "captcha":
                hit = f.file in imports["captcha"] or bool(_CAPTCHA_NAME.search(f.body))
            else:
                hit = f.file in imports["limiters"] or bool(_LIMITER_NAME.search(f.body))
            if hit:
                ids.add(f.id)
        cache[kind] = ids
    return cache[kind]


def _structs(model: GoModel) -> dict[str, list[str]]:
    """Struct name -> the bodies (text between the braces, tags kept) of every struct of that name in the project."""
    if "flows_structs" not in model.cache:
        out: dict[str, list[str]] = {}
        for p in iter_go_files(model.root):
            if p.name.endswith("_test.go"):
                continue
            rel = p.relative_to(model.root).as_posix()
            text = _go_text(model, rel)
            for m in re.finditer(rf"\btype\s+({_IDENT})\s+struct\s*\{{", text):
                end = _match(text, m.end() - 1, "{", "}")
                if end > 0:
                    out.setdefault(m.group(1), []).append(text[m.end():end])
        model.cache["flows_structs"] = out
    return model.cache["flows_structs"]


def _bound_type(text: str, arg: str) -> str | None:
    """The type name of the variable (or composite literal) a binder is given, from its declaration in the same text."""
    arg = arg.strip()
    lit = re.match(rf"&?\s*([\w.\[\]*]+?)\s*\{{", arg)
    if lit:
        return lit.group(1)
    m = re.fullmatch(rf"&?\s*({_IDENT})", arg)
    if not m:
        return None
    v = re.escape(m.group(1))
    for pat in (rf"\bvar\s+{v}\s+([\w.\[\]*]+)", rf"\b{v}\s*:=\s*&?\s*([\w.\[\]*]+?)\s*\{{", rf"\b{v}\s*:=\s*new\s*\(\s*([\w.\[\]*]+)\s*\)",
                rf"[(,]\s*{v}\s+([\w.\[\]*]+)"):
        d = re.search(pat, text)
        if d:
            return d.group(1)
    return None


def _form_tagged(model: GoModel, typ: str) -> str:
    """``yes`` (a struct of that name has a ``form`` tag), ``no`` (it has none and no embedded field), else ``unknown``."""
    name = re.sub(r"^[\[\]*]+", "", typ).rsplit(".", 1)[-1]
    bodies = _structs(model).get(name)
    if not bodies:
        return "unknown"
    if any(re.search(r"\bform\s*:\s*\"", b) for b in bodies):
        return "yes"
    if any(re.search(rf"^\s*\*?[\w.]+\s*(?:`[^`]*`)?\s*$", b, re.M) for b in bodies):
        return "unknown"
    return "no"


def _form_state(model: GoModel, reg: _Region, raw: str) -> str:
    """``yes`` / ``unknown`` / ``no``: does this body read form values."""
    text = reg.text
    if _FORM_READ.search(text):
        return "yes"
    state = "no"
    for m in _BIND.finditer(text):
        args = _split_top(_paren(text, m.end() - 1)[0])
        raw_args = _split_top(_paren(raw, m.end() - 1)[0]) if len(raw) == len(text) else args
        if any(re.search(r"\bbinding\s*\.\s*Form", a) for a in raw_args):
            return "yes"
        typ = _bound_type(text, args[0]) if args else None
        got = _form_tagged(model, typ) if typ else "unknown"
        if got == "yes":
            return "yes"
        if got == "unknown":
            state = "unknown"
    return state


# -- the route -------------------------------------------------------------------------------------------------------------
def _methods(rf: RouteFact) -> str:
    """``yes`` (a state-changing method), ``no`` (only safe methods) or ``any`` (not known, or every method)."""
    if rf.methods is None:
        return "any"
    ms = {m.upper() for m in rf.methods}
    if not ms or ms & _ANY:
        return "any"
    return "yes" if ms & _CHANGING else "no"


def _review_base(model: GoModel, rf: RouteFact, route: Route) -> list[str]:
    out: list[str] = []
    if model.degraded:
        out.append("the run is degraded")
    if rf.resolution != "type":
        out.append("the route was matched by name, not resolved by the type checker")
    if route.meta.get("degraded") and not model.degraded:
        out.append("the route facts are degraded")
    return out


def _handler(model: GoModel, rf: RouteFact):
    reg = _route_region(model, rf)
    own = model.facts.functions.get(rf.handler) if rf.handler else None
    return reg, own


def _forms(model: GoModel, rf: RouteFact) -> str:
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown"
    reach = _reach(model, reg, own, _may_read(model, "form"))
    states = [_form_state(model, r, _raw(model, r)) for r in reach.regions]
    if "yes" in states:
        return "yes"
    if "unknown" in states or reach.truncated:
        return "unknown"
    return "no"


# -- credential kind -------------------------------------------------------------------------------------------------------
def _kind_of(model: GoModel, regions: list[_Region], truncated: bool) -> str:
    """``cookie``, ``header``, ``none`` (the bodies were read in full and read no credential) or ``unknown``."""
    cookie = header = False
    for r in regions:
        raw = _raw(model, r)
        cookie = cookie or bool(_COOKIE.search(r.text) or _COOKIE_RAW.search(raw))
        header = header or bool(_HEADER_RAW.search(raw))
    if cookie:
        return "cookie"
    if truncated:
        return "unknown"
    return "header" if header else "none"


def _catalog_kind(model: GoModel, ref: MiddlewareRef) -> str:
    """A library middleware of the catalog reads a header by default; a project file that imports its package and mentions a
    cookie may have configured it to read one (the middleware config is not read), so the kind is unknown then."""
    for f, _l, _a, path in _imports(model):
        if ref.import_path and path == ref.import_path and re.search(r"(?i)cookie", _go_text(model, f)):
            return "unknown"
    return "header"


def _ref_kind(model: GoModel, ref: MiddlewareRef) -> str:
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        reg = _fn_region(model, fn)
        if reg is None:
            return "unknown"
        reach = _reach(model, reg, fn, _may_read(model, "cred"))
        return _kind_of(model, reach.regions, reach.truncated)
    if load_tables().catalog_entry(ref.import_path, ref.symbol) is not None:
        return _catalog_kind(model, ref)
    return "unknown"


def _handler_kind(model: GoModel, rf: RouteFact) -> str:
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown"
    reach = _reach(model, reg, own, _may_read(model, "cred"))
    return _kind_of(model, reach.regions, reach.truncated)


def _credential(model: GoModel, rf: RouteFact, entries, reasons: list[str]) -> tuple[str, bool]:
    """(kind, resolved): ``cookie``, ``header``, ``none`` or ``unknown`` for the unconditional denying entries of the chain (and the
    handler's own check), and whether every such entry was type-resolved. A denying entry that is a rate limiter is not a
    credential check: when nothing else denies, the handler's own reads decide. A denying entry whose body reads no credential it
    can recognise is ``unknown``, never ``none``."""
    tables = load_tables()
    also = any(r.startswith(ALSO_SERVED) for r in reasons)
    kinds: list[str] = []
    resolved = True
    for ref, where, cond in entries:
        if cond or classify(ref, tables) != "denies" or (also and where in ROOT_KINDS):
            continue
        if _ref_limits(model, ref) in ("yes", "cond"):
            continue
        kind = _ref_kind(model, ref)
        kinds.append("unknown" if kind == "none" else kind)
        resolved = resolved and ref.resolution == "type"
    if rf.handler_auth == "denies" or not kinds:
        kind = _handler_kind(model, rf)
        kinds.append(kind if rf.handler_auth == "denies" or kind != "unknown" else "unknown")
    if "cookie" in kinds:
        return "cookie", resolved
    if "unknown" in kinds:
        return "unknown", resolved
    if all(k == "header" for k in kinds):
        return "header", resolved
    return "none", resolved


def _only_limiters_unknown(model: GoModel, rf: RouteFact, entries, reasons: list[str]) -> bool:
    """True when the chain is fully resolved and the only reason its auth is ``unknown`` is rate limiters (a limiter is not a
    credential check) and the handler's own auth is known: nothing authenticates the route."""
    if reasons or rf.handler_auth == "unknown":
        return False
    tables = load_tables()
    seen = False
    for ref, _where, cond in entries:
        beh = classify(ref, tables)
        if beh in ("never_denies", "benign"):
            continue
        if beh == "unknown" and not cond and _ref_limits(model, ref) == "yes":
            seen = True
            continue
        return False
    return seen


# -- CSRF protection of the chain -------------------------------------------------------------------------------------------
def _csrf_state(model: GoModel, entries, reasons: list[str]) -> tuple[str, list[str]]:
    """(``covered`` | ``maybe`` | ``none``, why). Covered only by an entry of the table on the route's own chain, not conditional
    and not carried by a wrapper that the router's bare server skips."""
    also = any(r.startswith(ALSO_SERVED) for r in reasons)
    why: list[str] = []
    for ref, where, cond in entries:
        if flow_tables.path_match("csrf", ref.import_path, ref.symbol):
            if cond:
                why.append(f"{ref.name} (a CSRF library) is applied conditionally")
            elif also and where in ROOT_KINDS:
                why.append(f"{ref.name} (a CSRF library) wraps a server that the router is also served without")
            else:
                return "covered", []
    for ref, _where, _cond in entries:
        fn = model.facts.functions.get(ref.function) if ref.function else None
        if _CSRF_NAME.search(ref.name or "") or (fn is not None and _CSRF_NAME.search(fn.name)):
            if not flow_tables.path_match("csrf", ref.import_path, ref.symbol):
                why.append(f"{ref.name} is named like CSRF protection but is not a library of the table, so what it checks is not known")
    if reasons:
        why.append("the middleware chain is not fully resolved (" + "; ".join(reasons[:2]) + ")")
    if flow_tables.used_in_module(model, "csrf") and not any(
            flow_tables.path_match("csrf", r.import_path, r.symbol) for r in flow_tables.all_refs(model)):
        why.append("a CSRF library is used in the project where the scanner cannot tell which routes it covers")
    return ("maybe" if why else "none"), why


def _route_label(rf: RouteFact, route: Route) -> str:
    return f"{'ANY' if rf.methods is None else ','.join(route.methods)} {route.path}"


def _csrf_route(model: GoModel, rf: RouteFact, route: Route, verdict: AuthVerdict) -> Finding | None:
    if _methods(rf) == "no" or verdict.state == "unprotected":
        return None
    entries, reasons = chain_detail(rf, model.facts)
    if verdict.state == "protected":
        kind, resolved = _credential(model, rf, entries, reasons)
        if kind in ("header", "none"):
            return None
    elif _only_limiters_unknown(model, rf, entries, reasons):
        return None
    else:
        kind, resolved = "unknown", False
    forms = _forms(model, rf)
    if forms == "no":
        return None
    csrf, csrf_why = _csrf_state(model, entries, reasons)
    if csrf == "covered":
        return None
    why = _review_base(model, rf, route)
    if _methods(rf) == "any":
        why.append("the methods of the route are not known")
    if verdict.state != "protected":
        why.append("the auth of the route could not be determined (" + ("; ".join(verdict.reasons[:2]) or "unknown") + ")")
    elif kind == "unknown":
        why.append("the scanner could not tell whether the credential is a cookie or a header")
    elif not resolved:
        why.append("the auth middleware was not resolved by the type checker")
    if forms == "unknown":
        why.append("the handler could not be read in full, so whether it reads form values is not known")
    why += csrf_why
    conf = REVIEW if why else None
    return Finding(
        check_id="GO-CSRF-001", severity="medium", title="Cookie-authenticated form route has no CSRF protection",
        description=(
            f"{_route_label(rf, route)} changes state, is authenticated by "
            + ("a cookie credential" if kind == "cookie" else "a credential that may be a cookie")
            + " and reads form values, and no CSRF protection (gorilla/csrf, gin csrf, echo CSRF, fiber csrf, nosurf, "
            "http.CrossOriginProtection) is on its middleware chain. A page on another site can submit the form with the "
            "visitor's cookie. Add CSRF middleware to the route's group or server, or set `SameSite=Strict` and check the "
            "`Origin` header."
            + (" It is REVIEW because " + "; ".join(why) + "." if why else "")),
        file=route.file, line=route.line, route=route, confidence=conf)


# -- GO-DES-001 ----------------------------------------------------------------------------------------------------------
def _flow_words() -> frozenset[str]:
    flows = load_tables().watch.get("flows", {})
    return frozenset(flows.get("flow_words", [])) | frozenset(flows.get("login_words", []))


def _matched_words(model: GoModel, rf: RouteFact) -> list[str]:
    """The flow words of the route's path segments (a parameter segment is not a word of the path) and of its handler name."""
    seen: set[str] = set()
    for seg in full_path(rf, model.facts).split("/"):
        if seg and seg[0] not in ":{*":
            seen |= _name_words(seg)
    fn = model.facts.functions.get(rf.handler) if rf.handler else None
    hname = fn.name if fn is not None else "" if rf.handler_name.startswith("<") else rf.handler_name
    seen |= _name_words(hname.rsplit(".", 1)[-1])
    return sorted(seen & _flow_words())


def _lib_hits(model: GoModel, reg: _Region, key: str) -> list[tuple[int, str]]:
    """(line, token) of the uses of a library of the table ``key`` in a body: a call on its package name, a method call that takes a
    decision (limiters), a verify endpoint written in the body (captcha). Constructors of a limiter are not uses."""
    hits: list[tuple[int, str]] = []
    names = _imported(model, reg.file, key)
    for name in names:
        for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*\.\s*({_IDENT})\s*\(", reg.text):
            if key == "limiters" and not _LIMIT_CALL.match(m.group(1)):
                continue
            hits.append((_line_of(reg, reg.text, m.start()), m.group(1)))
    if key == "limiters" and names:
        for m in _LIMIT_METHOD.finditer(reg.text):
            hits.append((_line_of(reg, reg.text, m.start()), m.group(0).strip(". (")))
    if key == "captcha":
        raw = _raw(model, reg)
        for entry, _sym in flow_tables.entries(key):
            at = raw.find(entry) if "://" in entry else -1
            if at >= 0:
                hits.append((_line_of(reg, raw, at), entry))
    return hits


def _hit_state(model: GoModel, fn: Function | None, hits: list[tuple[int, str]], guard: bool = False) -> str:
    """``yes`` when a hit is made unconditionally in ``fn``, ``cond`` when every hit is conditional (or ``fn`` is unknown)."""
    if not hits:
        return "none"
    if fn is None:
        return "cond"
    for line, token in hits:
        c = _faux(fn, line, token)
        if not _conditional(model, fn, c) and not (guard and _next_before(model, fn, c)):
            return "yes"
    return "cond"


def _captcha(model: GoModel, rf: RouteFact) -> tuple[str, str]:
    """(``yes`` | ``name`` | ``unknown`` | ``none``, why). ``yes`` only for a verify package call or endpoint of the table, not
    conditional, in the handler or a function it calls directly. A call named like a CAPTCHA check whose body does not show
    one is ``name``."""
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown", "the handler could not be read"
    own = own or _fn_of(model, reg)
    own_state = _hit_state(model, own, _lib_hits(model, reg, "captcha"))
    if own_state == "yes":
        return "yes", ""
    names = _by_name(model)
    callee_cond = False
    for name in _call_names(model, reg):
        cands = names.get(name, [])
        for f in cands:
            sub = _fn_region(model, f)
            if sub is None:
                continue
            state = _hit_state(model, f, _lib_hits(model, sub, "captcha"))
            if state == "yes" and len(cands) == 1 and own is not None:
                calls = [_line_of(reg, reg.text, m.start()) for m in re.finditer(rf"\b{re.escape(name)}\s*\(", reg.text)]
                if any(not _conditional(model, own, _faux(own, ln, name)) for ln in calls):
                    return "yes", ""
            if state != "none":
                callee_cond = True
    reach = _reach(model, reg, own, _may_read(model, "captcha"))
    if own_state == "cond" or callee_cond:
        return "name", "a CAPTCHA verify call is made only in a conditional block or by a function the scanner could not tie to every request"
    if any(_CAPTCHA_NAME.search(r.text) or _CAPTCHA_NAME.search(_raw(model, r)) for r in reach.regions):
        return "name", "the handler calls something named like a CAPTCHA check whose body does not call a known verify endpoint or package"
    if reach.truncated:
        return "unknown", "the handler calls functions the scanner could not read in full"
    return "none", ""


def _ref_limits(model: GoModel, ref: MiddlewareRef) -> str:
    """``yes`` (limits), ``cond`` (limits only in a conditional block), ``name`` (named like a limiter, not shown to limit),
    ``maybe`` (cannot be read) or ``no``."""
    if flow_tables.path_match("limiters", ref.import_path, ref.symbol):
        return "yes"
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        reg = _fn_region(model, fn)
        if reg is None:
            return "maybe"
        state = _hit_state(model, fn, _lib_hits(model, reg, "limiters"), guard=True)
        if state != "none":
            return state
        reach = _reach(model, reg, fn, _may_read(model, "limiters"))
        if any(_lib_hits(model, r, "limiters") for r in reach.regions[1:]):
            return "cond"
        if _LIMITER_NAME.search(ref.name or "") or _LIMITER_NAME.search(fn.name):
            return "name"
        return "maybe" if reach.truncated else "no"
    if ref.import_path:
        return "no" if ref.resolution == "type" else "maybe"
    return "name" if _LIMITER_NAME.search(ref.name or "") else "maybe"


def _des_route(model: GoModel, rf: RouteFact, route: Route) -> Finding | None:
    if _methods(rf) == "no":
        return None
    words = _matched_words(model, rf)
    if not words:
        return None
    captcha, captcha_why = _captcha(model, rf)
    if captcha == "yes":
        return None
    entries, reasons = chain_detail(rf, model.facts)
    also = any(r.startswith(ALSO_SERVED) for r in reasons)
    states: list[str] = []
    for ref, where, cond in entries:
        st = _ref_limits(model, ref)
        if st == "yes" and (cond or (also and where in ROOT_KINDS)):
            st = "cond"
        states.append(st)
    reg, own = _handler(model, rf)
    if reg is not None:
        own = own or _fn_of(model, reg)
        own_hits = _hit_state(model, own, _lib_hits(model, reg, "limiters"), guard=True)
        states.append(own_hits if own_hits != "none" else "no")
    if "yes" in states:
        return None
    why = _review_base(model, rf, route)
    if _methods(rf) == "any":
        why.append("the methods of the route are not known")
    if reasons:
        why.append("the middleware chain is not fully resolved (" + "; ".join(reasons[:2]) + ")")
    if "cond" in states:
        why.append("a limiter on the route is conditional")
    if "name" in states:
        why.append("a middleware of the chain is named like a rate limiter and the scanner did not confirm that it limits")
    if "maybe" in states:
        why.append("a middleware of the chain could not be read and may be a rate limiter")
    if captcha in ("name", "unknown"):
        why.append(captcha_why)
    elsewhere = _has_limiter(model)
    if elsewhere in ("yes", "name"):
        why.append("a rate limiter is used elsewhere in the project but not on this route's chain")
    conf = REVIEW if why else None
    return Finding(
        check_id="GO-DES-001", severity="medium", title="Sensitive business flow has no rate limit or CAPTCHA",
        description=(
            f"{_route_label(rf, route)} looks like a sensitive business flow (name words: {', '.join(words)}), and no rate "
            "limiter is on its middleware chain and its handler does not verify a CAPTCHA. Without one a client can guess "
            "credentials or codes, create accounts or abuse a coupon or checkout as fast as the server answers. Add a limiter "
            "per client or per account, or a CAPTCHA, to this flow."
            + (" It is REVIEW because " + "; ".join(why) + "." if why else "")),
        file=route.file, line=route.line, route=route, confidence=conf)


def check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]], framework: str,
          orphans: list[str], owner: bool) -> list[Finding]:
    """Findings for the routes this analyzer owns (``routes`` holds its own and its orphans' routes; a gRPC method has no form and
    no URL path)."""
    out: list[Finding] = []
    for rf, route, verdict in routes:
        if rf.framework == "grpc":
            continue
        for rule in (_csrf_route, _des_route):
            f = rule(model, rf, route, verdict) if rule is _csrf_route else rule(model, rf, route)
            if f is not None:
                out.append(f)
    return out
