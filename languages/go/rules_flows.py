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

import os
import re
from dataclasses import dataclass

from core.models import Finding, Route
from languages.go import flow_tables, flow_text
from languages.go.auth import ALSO_SERVED, ROOT_KINDS, AuthVerdict, chain_detail, classify
from languages.go.facts import CallFact, Function, MiddlewareRef, RouteFact
from languages.go.files import iter_go_files
from languages.go.model import GoModel
from languages.go.routes import full_path
from languages.go.rules_config import _go_text, _imports
from languages.go.rules_errors import (_Region, _file_lines, _function_text, _match, _name_words, _raw_lines,
                                       _route_region)
from languages.go.rules_inventory import (_LIMITER_NAME, _by_name, _call_names, _conditional, _fn_region, _has_limiter,
                                          _next_before, _params, _paren, _reach, _split_top)
from languages.go.tables import load_tables, pkg_candidates

REVIEW = "REVIEW"
_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_ANY = {"", "*", "ANY", "ALL"}
_VERSION = re.compile(r"v\d+")

# -- what a body reads ---------------------------------------------------------------------------------------------------
# request form values: net/http, gin, echo, fiber and gorilla/schema style readers
_FORM_READ = re.compile(
    r"\.\s*(?:FormValue|PostFormValue|ParseForm|ParseMultipartForm|FormFile|FormParams|MultipartForm|PostForm|DefaultPostForm|"
    r"PostFormArray|PostFormMap|GetPostForm|GetPostFormArray|GetPostFormMap|FormValues|MultipartReader|Form)\b|\bbinding\s*\.\s*Form\w*")
# generic binders: they read a form when the content type says so; gin falls back to the field name when a field has no tag, so
# a struct without ``form`` tags is a form read there. echo and fiber also bind a form body by content type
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
# methods of the limiter libraries that take a decision on a request or wrap a handler (a constructor alone limits nothing). A
# name-only match on a receiver the scanner cannot tie to a limiter uses the first set only (``Handler`` and ``ServeHTTP`` are plumbing)
_LIMIT_DECIDE = frozenset({"Allow", "AllowN", "Wait", "WaitN", "Reserve", "ReserveN", "Take", "Peek", "Check", "Limit", "LimitFunc",
                           "LimitByRequest", "HttpError"})
_LIMIT_TIED = _LIMIT_DECIDE | {"Handler", "HandlerFunc", "Middleware", "ServeHTTP", "Get", "RateLimit", "LimitReached", "Increment"}
_LIMIT_WRAP = frozenset({"Handler", "HandlerFunc", "Middleware", "ServeHTTP", "LimitFunc"})
_LIMIT_CALL = re.compile(r"^(?:NewMiddleware|Middleware\w*|Handler\w*|Limit\w*|Wrap\w*)$")
_LIMIT_FUNC_DECIDE = frozenset({"LimitByRequest", "LimitByKeys"})   # package functions that return the verdict
_OUTBOUND = frozenset({"Get", "Post", "PostForm", "Head", "Put", "Do", "NewRequest", "NewRequestWithContext", "Send", "SetRequestURI"})
_LOGGING = re.compile(r"^(?:Print\w*|Log\w*|Fatal\w*|Panic\w*|Debug\w*|Info\w*|Warn\w*|Error\w*|Sprint\w*|New|Wrap\w*)$")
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


_NON_FORM_BINDING = re.compile(r"\bbinding\s*\.\s*(?:JSON|XML|YAML|TOML|ProtoBuf|MsgPack|BSON)\b")


def _form_state(model: GoModel, reg: _Region, raw: str, framework: str = "gin") -> str:
    """``yes`` / ``unknown`` / ``no``: does this body read form values. A binder into a struct with no ``form`` tag is a form read
    in gin (it falls back to the field name) and ``unknown`` in echo and fiber (they bind a form body by content type too); an
    explicit JSON, XML or YAML binding is not a form read."""
    text = reg.text
    if _FORM_READ.search(text):
        return "yes"
    state = "no"
    for m in _BIND.finditer(text):
        args = _split_top(_paren(text, m.end() - 1)[0])
        raw_args = _split_top(_paren(raw, m.end() - 1)[0]) if len(raw) == len(text) else args
        if any(re.search(r"\bbinding\s*\.\s*Form", a) for a in raw_args):
            return "yes"
        if any(_NON_FORM_BINDING.search(a) for a in raw_args[1:]):
            continue
        typ = _bound_type(text, args[0]) if args else None
        got = _form_tagged(model, typ) if typ else "unknown"
        if got == "yes" or (got == "no" and framework == "gin"):
            return "yes"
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
    states = [_form_state(model, r, _raw(model, r), rf.framework) for r in reach.regions]
    if "yes" in states:
        return "yes"
    if "unknown" in states or reach.truncated:
        return "unknown"
    return "no"


# -- credential kind -------------------------------------------------------------------------------------------------------
_SKIP_CALLEE = frozenset({"ServeHTTP", "Next", "next", "handler", "h"})
_REQ_ARG_NAMES = frozenset({"r", "req", "request", "c", "ctx", "echoCtx"})


def _unread_request_calls(model: GoModel, r: _Region) -> bool:
    """True when the body passes the request, the context or a header map to a call whose body the scanner does not read: a
    function of a library or of a value it cannot tie, never a method of the request or context itself, a project function (those
    are read by the caller's reach) or the standard library."""
    text = r.text
    req, ctx, _sigs = _params(text)
    names = set(_REQ_ARG_NAMES) | set(req) | set(ctx)
    project = _by_name(model)
    std = {n for f, _l, alias, path in _imports(model) if f == r.file and "." not in path.split("/")[0]
           for n in _pkg_names(alias, path)}
    for m in re.finditer(rf"((?:{_IDENT}\s*\.\s*)*)({_IDENT})\s*\(", text):
        if m.group(2) in project or m.group(2) in _SKIP_CALLEE or m.group(2) in ("func", "if", "for", "switch", "return"):
            continue
        quals = [q.strip() for q in m.group(1).split(".") if q.strip()]
        if quals and (quals[0] in names or quals[0] in std):
            continue
        args = _split_top(_paren(text, m.end() - 1)[0])
        for a in args:
            a = a.strip().lstrip("&")
            root = re.match(rf"({_IDENT})", a)
            if root and root.group(1) in names and re.fullmatch(rf"{_IDENT}(?:\s*\.\s*{_IDENT}(?:\s*\(\s*\))?)*", a) and \
                    not re.search(r"\.\s*(?:Get|Value|Cookie)\w*\s*\(", a):
                return True
    return False


def _kind_of(model: GoModel, regions: list[_Region], truncated: bool) -> str:
    """``cookie``, ``header``, ``none`` (the bodies were read in full and read no credential) or ``unknown``. A body that hands the
    request to a call it cannot read has an unknown credential unless a cookie read is already seen."""
    cookie = header = unread = False
    for r in regions:
        raw = _raw(model, r)
        cookie = cookie or bool(_COOKIE.search(r.text) or _COOKIE_RAW.search(raw))
        header = header or bool(_HEADER_RAW.search(raw))
        unread = unread or _unread_request_calls(model, r)
    if cookie:
        return "cookie"
    if truncated or unread:
        return "unknown"
    return "header" if header else "none"


def _call_args(model: GoModel, ref: MiddlewareRef) -> str | None:
    """The argument text of the call of ``ref.symbol`` written on or after the reference's line, or None."""
    if not ref.file or not ref.symbol:
        return None
    lines = _raw_lines(model, ref.file)
    if not lines or ref.line < 1:
        return None
    src = flow_text.blank_comments("\n".join(lines[ref.line - 1:ref.line + 40]))
    m = re.search(rf"(?<![\w]){re.escape(ref.symbol)}\s*\(", src)
    if m is None:
        return None
    end = _match(src, m.end() - 1, "(", ")")
    return src[m.end():end] if end > 0 else None


_LOOKUP_OVERRIDES = re.compile(r"\b(?:TokenLookupFuncs|Extractor|Extractors|KeyLookupFuncs)\b")


def _lookup_kind(value: str) -> str:
    """``header`` (every source of the lookup string is a header), ``cookie`` (one is a cookie) or ``unknown``."""
    kinds = [p.split(":")[0].strip().lower() for p in value.split(",") if p.strip()]
    if not kinds:
        return "unknown"
    if "cookie" in kinds:
        return "cookie"
    return "header" if all(k == "header" for k in kinds) else "unknown"


def _key_value(text: str, key: str) -> tuple[bool, str | None]:
    """(present, literal): is the config key written in ``text``, and its value when that is one string literal."""
    m = re.search(rf"\b{key}\s*:\s*", text)
    if m is None:
        return False, None
    lit = re.match(r'"([^"\n]*)"|`([^`]*)`', text[m.end():])
    if lit is None:
        return True, None
    return True, lit.group(1) if lit.group(1) is not None else lit.group(2)


def _from_config(text: str, key: str, default: str) -> str:
    if _LOOKUP_OVERRIDES.search(text):
        return "unknown"
    present, value = _key_value(text, key)
    if present:
        return _lookup_kind(value) if value is not None else "unknown"
    return default


def _credential_row(ref: MiddlewareRef) -> dict | None:
    for row in load_tables().watch.get("flows", {}).get("credentials", []):
        if ref.symbol == row["symbol"] and ref.import_path and row["import_path"] in pkg_candidates(ref.import_path):
            return row
    return None


def _chi_kind(model: GoModel, entries) -> str:
    """The credential a chi ``jwtauth.Authenticator`` checks is the one the chain's verifier read: ``Verifier`` reads the header
    and the ``jwt`` cookie; ``Verify`` reads the sources it is given. No verifier on the chain, or a source that is neither the
    header nor the cookie extractor, is unknown."""
    kinds: list[str] = []
    for ref, _where, _cond in entries:
        if not (ref.import_path and "github.com/go-chi/jwtauth" in pkg_candidates(ref.import_path)):
            continue
        if ref.symbol == "Verifier":
            kinds.append("cookie")
        elif ref.symbol == "Verify":
            args = _call_args(model, ref)
            fns = [a.strip() for a in _split_top(args)[1:]] if args else []
            if not fns:
                kinds.append("unknown")
            for fn in fns:
                last = fn.rsplit(".", 1)[-1]
                kinds.append("header" if last == "TokenFromHeader" else "cookie" if last == "TokenFromCookie" else "unknown")
        elif ref.symbol == "VerifyRequest":
            kinds.append("unknown")
    if not kinds:
        return "unknown"
    return "cookie" if "cookie" in kinds else "unknown" if "unknown" in kinds else "header"


def _catalog_kind(model: GoModel, ref: MiddlewareRef, entries) -> str:
    """The credential of a library middleware of the catalog, from its row in ``watch.flows.credentials``: ``header`` only when
    the config at the call site resolves and reads a header, or resolves, names no token source and the documented default is a
    header; a ``cookie`` source is a cookie; a config the scanner cannot read, or a row with no entry, is ``unknown``."""
    row = _credential_row(ref)
    if row is None:
        return "unknown"
    how = row["lookup"]
    if how in ("fixed", "none"):
        return row["default"]
    if how == "chi":
        return _chi_kind(model, entries)
    if how.startswith("key:"):
        args = _call_args(model, ref)
        if args is None:
            return "unknown"
        if not args.strip():
            return row["default"]
        if "{" not in args:           # a variable or a helper: the config is built elsewhere
            return "unknown"
        return _from_config(args, how.split(":", 1)[1], row["default"])
    if how.startswith("literal:"):
        _tag, typ, key = how.split(":")
        src = flow_text.blank_comments("\n".join(_raw_lines(model, ref.file)))
        lits = list(re.finditer(rf"\b{typ}\s*\{{", src))
        if len(lits) != 1:
            return "unknown"
        end = _match(src, lits[0].end() - 1, "{", "}")
        return _from_config(src[lits[0].end():end], key, row["default"]) if end > 0 else "unknown"
    return "unknown"


def _ref_kind(model: GoModel, ref: MiddlewareRef, entries=()) -> str:
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        reg = _fn_region(model, fn)
        if reg is None:
            return "unknown"
        reach = _reach(model, reg, fn, _may_read(model, "cred"))
        return _kind_of(model, reach.regions, reach.truncated)
    if load_tables().catalog_entry(ref.import_path, ref.symbol) is not None:
        return _catalog_kind(model, ref, entries)
    return "unknown"


def _handler_kind(model: GoModel, rf: RouteFact) -> str:
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown"
    reach = _reach(model, reg, own, _may_read(model, "cred"))
    return _kind_of(model, reach.regions, reach.truncated)


def _is_limiter_row(ref: MiddlewareRef) -> bool:
    return flow_tables.path_match("limiters", ref.import_path, ref.symbol)


def _credential(model: GoModel, rf: RouteFact, entries, reasons: list[str]) -> tuple[str, bool]:
    """(kind, resolved): ``cookie``, ``header``, ``none`` or ``unknown`` for the unconditional denying entries of the chain (and the
    handler's own check), and whether every such entry was type-resolved. A denying entry that is a rate limiter is not a
    credential check, but a limiter never removes a credential: a middleware whose body reads one stays a credential source.
    ``header`` needs proof (see ``_catalog_kind`` and ``_kind_of``); a denying entry whose body reads no credential it can
    recognise is ``unknown``, never ``none``."""
    tables = load_tables()
    also = any(r.startswith(ALSO_SERVED) for r in reasons)
    kinds: list[str] = []
    resolved = True
    for ref, where, cond in entries:
        if cond or classify(ref, tables) != "denies" or (also and where in ROOT_KINDS):
            continue
        if _is_limiter_row(ref):
            continue
        kind = _ref_kind(model, ref, entries)
        if kind == "none" and _ref_limits(model, ref) in ("yes", "cond"):
            continue
        kinds.append("unknown" if kind == "none" else kind)
        resolved = resolved and ref.resolution == "type"
    if rf.handler_auth == "denies" or not kinds:
        kinds.append(_handler_kind(model, rf))
    if "cookie" in kinds:
        return "cookie", resolved
    if "unknown" in kinds:
        return "unknown", resolved
    if all(k == "header" for k in kinds):
        return "header", resolved
    return "none", resolved


def _only_limiters_unknown(model: GoModel, rf: RouteFact, entries, reasons: list[str]) -> bool:
    """True when the chain is fully resolved and the only reason its auth is ``unknown`` is rate limiters (a limiter is not a
    credential check, and none of them reads a credential) and the handler's own auth is known: nothing authenticates the route."""
    if reasons or rf.handler_auth == "unknown":
        return False
    tables = load_tables()
    seen = False
    for ref, _where, cond in entries:
        beh = classify(ref, tables)
        if beh in ("never_denies", "benign"):
            continue
        if beh == "unknown" and not cond and _ref_limits(model, ref) == "yes" and (
                _is_limiter_row(ref) or _ref_kind(model, ref, entries) == "none"):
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
@dataclass
class _Flow:
    strong: list[str]
    weak: list[str]
    unresolved: bool
    harmless: bool


_UNRESOLVED_PATH = re.compile(r"""[+"'`()\s]""")
_KEYWORDS = frozenset({"return", "case", "go", "defer", "else", "range", "in", "var", "const", "type", "func", "if", "for", "switch"})


def _flow_vocab() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """(strong, weak, harmless): the words that make a flow, the words that only make a REVIEW, the last segments that leave a
    route with only weak words out."""
    flows = load_tables().watch.get("flows", {})
    weak = frozenset(flows.get("flow_weak", []))
    strong = (frozenset(flows.get("flow_words", [])) | frozenset(flows.get("login_words", []))) - weak
    return strong, weak, frozenset(flows.get("flow_harmless", []))


def _flow_match(model: GoModel, rf: RouteFact) -> _Flow:
    """The flow words of the route's path segments (a parameter segment is not a word of the path) and of its handler name. A path
    the producer could not resolve (an expression, not a path) is read for its visible words and is never definite."""
    strong_w, weak_w, harmless_w = _flow_vocab()
    path = full_path(rf, model.facts)
    unresolved = bool(_UNRESOLVED_PATH.search(path))
    seen: set[str] = set()
    last: set[str] = set()
    segs = [s for s in path.split("/") if s]
    for seg in segs:
        if seg[0] not in ":{*":
            seen |= _name_words(seg)
    if segs and segs[-1][0] not in ":{*":
        last = _name_words(segs[-1])
    fn = model.facts.functions.get(rf.handler) if rf.handler else None
    hname = fn.name if fn is not None else "" if rf.handler_name.startswith("<") else rf.handler_name
    seen |= _name_words(hname.rsplit(".", 1)[-1])
    return _Flow(sorted(seen & strong_w), sorted(seen & weak_w), unresolved, bool(last & harmless_w) and not unresolved)


# -- ties: which names hold a value built from a library of a table -----------------------------------------------------------
def _file_code(model: GoModel, file: str) -> str:
    """The stripped text of a whole file (comments, strings and runes blanked)."""
    return "\n".join(_file_lines_of(model, file))


def _file_lines_of(model: GoModel, file: str) -> list[str]:
    return _file_lines(model, file) or []


def _alias_paths(model: GoModel, file: str) -> dict[str, str]:
    cache = model.cache.setdefault("flows_alias", {})
    if file not in cache:
        out: dict[str, str] = {}
        for f, _line, alias, path in _imports(model):
            if f == file:
                for n in _pkg_names(alias, path):
                    out.setdefault(n, path)
        cache[file] = out
    return cache[file]


def _is_other_package(path: str) -> bool:
    """True for a package that is known not to hold a limiter or a CAPTCHA: the standard library, or a package of
    ``watch.flows.not_limiters``."""
    if "." not in path.split("/")[0]:
        return True
    return any(path == p or path.startswith(p + "/") for p in load_tables().watch.get("flows", {}).get("not_limiters", []))


def _tied(model: GoModel, file: str, key: str) -> tuple[set[str], set[str], set[str]]:
    """(package names, tied names, tied functions) for a file and a table: the names the file uses for a package of ``key``, the
    names of the variables, parameters and fields built from it or declared with a type of it (and the names assigned from them), and
    the project functions that return a value of it."""
    cache = model.cache.setdefault("flows_tied", {})
    if (file, key) in cache:
        return cache[(file, key)]
    pkgs = set(_imported(model, file, key))
    idents: set[str] = set()
    funcs: set[str] = set()
    if pkgs:
        text = _file_code(model, file)
        p = "(?:" + "|".join(re.escape(n) for n in sorted(pkgs)) + ")"
        for m in re.finditer(rf"((?:{_IDENT}\s*,\s*)*{_IDENT}(?:\s*\.\s*{_IDENT})*)\s*(?::=|=(?!=))\s*&?\s*{p}\s*\.\s*{_IDENT}\s*[({{]", text):
            idents |= {x.split(".")[-1].strip() for x in m.group(1).split(",")}
        for m in re.finditer(rf"\b({_IDENT})\s*:\s*&?\s*{p}\s*\.\s*{_IDENT}\s*[({{]", text):
            idents.add(m.group(1))
        for m in re.finditer(rf"\b({_IDENT})\s+(?:map\s*\[[^\]]*\]|\[[^\]]*\]|\*)*\s*{p}\s*\.\s*{_IDENT}\b", text):
            idents.add(m.group(1))
        for m in re.finditer(rf"\bfunc\s+(?:\([^)]*\)\s*)?({_IDENT})\s*\([^)]*\)\s*\(?[^{{;\n]*?{p}\s*\.\s*{_IDENT}", text):
            funcs.add(m.group(1))
        for _ in range(3):
            for m in re.finditer(rf"((?:{_IDENT}\s*,\s*)*{_IDENT})\s*:?=(?!=)\s*&?\s*({_IDENT})\s*(\(|\[|;|\n|$)", text):
                head, how = m.group(2), m.group(3)
                if (how == "(" and head in funcs) or (how != "(" and head in idents):
                    idents |= {x.strip() for x in m.group(1).split(",")}
        idents -= _KEYWORDS | {"_"}
    cache[(file, key)] = (pkgs, idents, funcs)
    return cache[(file, key)]


def _field_names(model: GoModel, key: str) -> set[str]:
    """The names declared with a type of the library in any file that imports it (struct fields of other files)."""
    cache = model.cache.setdefault("flows_fields", {})
    if key not in cache:
        out: set[str] = set()
        for f in {f for f, _l, _a, p in _imports(model) if flow_tables.path_match(key, p)}:
            out |= _tied(model, f, key)[1]
        cache[key] = out
    return cache[key]


def _is_tied(model: GoModel, file: str, key: str, chain: list[str]) -> bool:
    pkgs, idents, funcs = _tied(model, file, key)
    if not chain:
        return False
    last = chain[-1]
    if last.endswith("()"):
        return last[:-2] in funcs
    if chain[0] in pkgs or last in idents:
        return True
    return len(chain) > 1 and last in _field_names(model, key)


def _declared_elsewhere(model: GoModel, reg: _Region, ident: str) -> bool:
    """True when the name is declared in the region (or its file) with a type or constructor of a package that is known not to be
    a limiter or CAPTCHA library: ``var wg sync.WaitGroup``, ``db := gorm.Open(...)``."""
    paths = _alias_paths(model, reg.file)
    v = re.escape(ident)
    for text in (reg.text, _file_code(model, reg.file)):
        for pat in (rf"\bvar\s+{v}\s+\*?\s*({_IDENT})\s*\.", rf"\b{v}\s*(?:,\s*{_IDENT}\s*)?:=\s*&?\s*({_IDENT})\s*\.\s*{_IDENT}\s*[({{]",
                    rf"[(,]\s*{v}\s+\*?\s*({_IDENT})\s*\.\s*{_IDENT}\b", rf"^\s*{v}\s+\*?\s*({_IDENT})\s*\.\s*{_IDENT}\s*$"):
            for m in re.finditer(pat, text, re.M):
                path = paths.get(m.group(1))
                if path is not None and _is_other_package(path):
                    return True
    return False


def _typed_calls(model: GoModel, reg: _Region) -> dict[tuple[int, str], CallFact]:
    """The type-resolved call facts of a region by (line, method name)."""
    cache = model.cache.setdefault("flows_calls", {})
    if "all" not in cache:
        by_file: dict[str, list[CallFact]] = {}
        for c in model.facts.calls:
            if c.resolution == "type":
                by_file.setdefault(c.file, []).append(c)
        cache["all"] = by_file
    return {(c.line, c.name): c for c in cache["all"].get(reg.file, []) if reg.start <= c.line <= reg.end}


# -- limiter evidence --------------------------------------------------------------------------------------------------------
def _limit_scan(model: GoModel, reg: _Region) -> list[tuple[str, int, str]]:
    """(``proven`` | ``unproven``, line, token) for what a body does with a limiter of ``watch.flows.limiters``.

    PROVEN: a call of a wrapper of the limiter package that is applied or returned; a call of a package function that returns the
    verdict (``tollbooth.LimitByRequest``) whose result decides a denial; a method call whose receiver is tied to a value built from
    the package (a variable, parameter, field or the result of a function returning its type) or whose call fact is type-resolved
    to the package, whose result is read in an ``if`` or ``switch`` whose block denies.
    UNPROVEN: the same calls with a result that is ignored, never decided on, or decided on by a block that does not deny; a call of
    a method with a limiter-like name (``Allow``, ``Wait``, ``Check``, ``Limit``...) on a receiver that is not tied to a limiter and is
    not known to be something else.
    A method called on a receiver that is known to be another type (a type-resolved call fact of another package, a name declared
    with a standard-library or ``not_limiters`` type) is not evidence."""
    names = _imported(model, reg.file, "limiters")
    if not names:
        return []
    text = reg.text
    typed = _typed_calls(model, reg)
    out: list[tuple[str, int, str]] = []
    for name in dict.fromkeys(names):
        for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*\.\s*({_IDENT})\s*\(", text):
            sym = m.group(1)
            line = _line_of(reg, text, m.start())
            end = flow_text.call_end(text, m.end() - 1)
            if sym in _LIMIT_FUNC_DECIDE:
                out.append(("proven" if flow_text.result_use(text, m.start(), end) == "decided" else "unproven", line, sym))
            elif _LIMIT_CALL.match(sym):
                before = text[:m.start()].rstrip()
                applied = bool(re.match(r"\s*\(", text[end:])) or before.endswith("return")
                out.append(("proven" if applied else "unproven", line, sym))
    alt = "|".join(sorted(_LIMIT_TIED))
    for m in re.finditer(rf"\.\s*({alt})\s*\(", text):
        meth = m.group(1)
        chain, start = flow_text.recv_chain(text, m.start())
        if not chain:
            continue
        line = _line_of(reg, text, m.start())
        fact = typed.get((line, meth))
        if fact is not None:
            tied = flow_tables.path_match("limiters", fact.pkg)
            if not tied:
                continue
        else:
            tied = _is_tied(model, reg.file, "limiters", chain)
            if not tied and (meth not in _LIMIT_DECIDE or _declared_elsewhere(model, reg, chain[0].rstrip("()"))):
                continue
        end = flow_text.call_end(text, m.end() - 1)
        if not tied:
            out.append(("unproven", line, meth))
        elif meth in _LIMIT_WRAP:
            out.append(("proven" if flow_text.result_use(text, start, end, True) != "ignored" else "unproven", line, meth))
        else:
            out.append(("proven" if flow_text.result_use(text, start, end) == "decided" else "unproven", line, meth))
    return out


def _evidence_state(model: GoModel, fn: Function | None, evs: list[tuple[str, int, str]], guard: bool = False) -> str:
    """``yes`` (a proven use made unconditionally), ``cond`` (every proven use is conditional, or ``fn`` is unknown), ``unproven``
    (uses that are not shown to decide) or ``none``."""
    proven = [(ln, tok) for st, ln, tok in evs if st == "proven"]
    if proven:
        return "yes" if _hit_state(model, fn, proven, guard) == "yes" else "cond"
    return "unproven" if evs else "none"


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


def _ref_limits(model: GoModel, ref: MiddlewareRef) -> str:
    """``yes`` (limits, proven), ``cond`` (proven only in a conditional block), ``unproven`` (a limiter-like call that is not shown
    to decide a denial), ``name`` (named like a limiter, not shown to limit), ``maybe`` (cannot be read) or ``no``.

    Proven: an entry of ``watch.flows.limiters`` as the reference, or a project middleware whose body has proven evidence (see
    ``_limit_scan``); evidence in a function the middleware calls is ``unproven`` (the scanner cannot tie it to every request)."""
    if flow_tables.path_match("limiters", ref.import_path, ref.symbol):
        return "yes"
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        reg = _fn_region(model, fn)
        if reg is None:
            return "maybe"
        state = _evidence_state(model, fn, _limit_scan(model, reg), guard=True)
        if state != "none":
            return state
        reach = _reach(model, reg, fn, _may_read(model, "limiters"))
        if any(_limit_scan(model, r) for r in reach.regions[1:]):
            return "unproven"
        if _LIMITER_NAME.search(ref.name or "") or _LIMITER_NAME.search(fn.name):
            return "name"
        return "maybe" if reach.truncated else "no"
    if ref.import_path:
        return "no" if ref.resolution == "type" else "maybe"
    return "name" if _LIMITER_NAME.search(ref.name or "") else "maybe"


# -- CAPTCHA evidence --------------------------------------------------------------------------------------------------------
def _captcha_rows(model: GoModel, file: str) -> list[tuple[list[str], set[str], set[str], set[str]]]:
    """(package names, verify functions, verify methods, non-verify symbols) of each CAPTCHA package the file imports."""
    flows = load_tables().watch.get("flows", {})
    rows = []
    for f, _line, alias, path in _imports(model):
        if f != file or not flow_tables.path_match("captcha", path):
            continue
        cands = pkg_candidates(path)

        def syms(key: str) -> list[str]:
            return [e.partition("#")[2] for e in flows.get(key, []) if e.partition("#")[0] in cands]
        verify = syms("captcha_verify")
        rows.append((_pkg_names(alias, path), {v for v in verify if not v.startswith(".")},
                     {v[1:] for v in verify if v.startswith(".")}, set(syms("captcha_nonverify"))))
    return rows


def _url_consts(model: GoModel, file: str) -> set[str]:
    cache = model.cache.setdefault("flows_urlconst", {})
    if file not in cache:
        src = flow_text.blank_comments("\n".join(_raw_lines(model, file)))
        urls = [u for u, _s in flow_tables.entries("captcha") if "://" in u]
        out: set[str] = set()
        for u in urls:
            for m in re.finditer(rf"\b({_IDENT})\s*(?:string\s*)?(?::=|=)\s*[\"`]{re.escape(u)}", src):
                out.add(m.group(1))
        cache[file] = out
    return cache[file]


def _enclosing_callee(text: str, pos: int) -> str | None:
    """The name of the call whose parentheses hold ``pos``, or None when it is not inside one."""
    depth = 0
    for i in range(pos - 1, -1, -1):
        ch = text[i]
        if ch in ";{}":
            if depth == 0:
                return None
        elif ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                m = re.search(rf"({_IDENT})\s*$", text[:i])
                return m.group(1) if m else None
            depth -= 1
    return None


def _captcha_scan(model: GoModel, reg: _Region) -> list[tuple[str, int, str]]:
    """(``proven`` | ``unproven``, line, token) for what a body does with a CAPTCHA verify.

    PROVEN: a call of a verify function of a package of ``watch.flows.captcha`` (``captcha_verify``), or of a verify method on a
    value built from it, or an outbound HTTP call or request whose argument is a verify endpoint of the table (written there, or held
    by a constant of the file), whose result is read in an ``if`` or ``switch`` whose block denies, or returned.
    UNPROVEN: the same calls with a result that is ignored (a bare statement, ``_ =``, ``go``, ``defer``) or never decided on; a call
    of a symbol of a CAPTCHA package that is neither a known verify nor a known non-verify (``Init``, ``New``); a verify endpoint that
    is used in a way the scanner cannot follow.
    Not evidence: a comment, a log line or any other use of a verify endpoint that is not a call to it, and ``Init``/``New``."""
    text = reg.text
    out: list[tuple[str, int, str]] = []
    rows = _captcha_rows(model, reg.file)
    _pk, idents, funcs = _tied(model, reg.file, "captcha")
    for names, verify, methods, nonverify in rows:
        for name in dict.fromkeys(names):
            for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*\.\s*({_IDENT})\s*\(", text):
                sym = m.group(1)
                if sym in nonverify:
                    continue
                line = _line_of(reg, text, m.start())
                end = flow_text.call_end(text, m.end() - 1)
                ok = sym in verify and flow_text.result_use(text, m.start(), end, True) == "decided"
                out.append(("proven" if ok else "unproven", line, sym))
    methods_all = sorted({x for _n, _v, ms, _nv in rows for x in ms})
    if methods_all:
        for m in re.finditer(rf"\.\s*({'|'.join(methods_all)})\s*\(", text):
            chain, start = flow_text.recv_chain(text, m.start())
            if not chain or not _is_tied(model, reg.file, "captcha", chain):
                continue
            line = _line_of(reg, text, m.start())
            end = flow_text.call_end(text, m.end() - 1)
            out.append(("proven" if flow_text.result_use(text, start, end, True) == "decided" else "unproven", line, m.group(1)))
    out += _url_scan(model, reg)
    return out


def _url_scan(model: GoModel, reg: _Region) -> list[tuple[str, int, str]]:
    raw = _raw(model, reg)
    text = reg.text
    urls = [u for u, _s in flow_tables.entries("captcha") if "://" in u]
    if not urls or len(raw) != len(text):
        return []
    nc = flow_text.blank_comments(raw)
    consts = _url_consts(model, reg.file)
    out: list[tuple[str, int, str]] = []
    covered: list[tuple[int, int]] = []
    alt = "|".join(sorted(_OUTBOUND))
    for m in re.finditer(rf"(?<![\w]){'(?:' + alt + ')'}\s*\(", text):
        end = flow_text.call_end(text, m.end() - 1)
        args = nc[m.end():end - 1]
        if not (any(u in args for u in urls) or any(re.search(rf"\b{re.escape(c)}\b", args) for c in consts)):
            continue
        covered.append((m.end(), end))
        line = _line_of(reg, text, m.start())
        start = m.start()
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_."):
            start -= 1
        sym = re.match(r"\w+", m.group(0)).group(0)
        if sym.startswith("NewRequest"):
            # a request constructor: the request is sent by a later ``.Do(req)`` whose result must decide
            nm = re.search(rf"({_IDENT})\s*(?:,\s*{_IDENT}\s*)?:?=\s*(?:{_IDENT}\s*\.\s*)?$", text[:start])
            do = re.search(rf"\.\s*Do\s*\(\s*{re.escape(nm.group(1))}\b", text[end:]) if nm else None
            use = flow_text.result_use(text, _recv_start(text, end + do.start()), flow_text.call_end(text, end + do.end() - 1),
                                       True) if do else "unused"
        else:
            use = flow_text.result_use(text, start, end, True)
        out.append(("proven" if use == "decided" else "unproven", line, "siteverify"))
    for u in urls:
        for m in re.finditer(re.escape(u), nc):
            if any(a <= m.start() < b for a, b in covered):
                continue
            callee = _enclosing_callee(text, m.start())
            if callee and _LOGGING.match(callee):
                continue
            out.append(("unproven", _line_of(reg, text, m.start()), "siteverify"))
    return out


def _recv_start(text: str, dot: int) -> int:
    return flow_text.recv_chain(text, dot)[1]


def _mask_nonverify(model: GoModel, reg: _Region) -> str:
    """The region's text with the calls of known non-verify symbols of CAPTCHA packages blanked (``captcha.New()`` mentions a
    CAPTCHA and verifies none)."""
    text = reg.text
    for names, _v, _m, nonverify in _captcha_rows(model, reg.file):
        for name in names:
            for sym in nonverify:
                text = re.sub(rf"(?<![\w.]){re.escape(name)}\s*\.\s*{re.escape(sym)}\b", lambda m: " " * len(m.group(0)), text)
    return text


def _var_type(model: GoModel, reg: _Region, name: str) -> str | None:
    t = _bound_type(reg.text, name) or _bound_type(_file_code(model, reg.file), name)
    return re.sub(r"^[\[\]*]+", "", t).rsplit(".", 1)[-1] if t else None


def _tie(model: GoModel, reg: _Region, cand: Function, quals: list[tuple[str, bool]], line: int) -> str:
    """How a call written in ``reg`` is tied to the project function ``cand``: ``tied`` (it is that function: a bare call in the same
    package, a call on a package alias of the candidate's package, or a method call on a value of its receiver type, by a type-resolved
    call fact when there is one), ``other`` (it is known to be another function) or ``name`` (only the name is the same)."""
    recv = (cand.receiver or "").lstrip("*")
    for fact in _typed_calls(model, reg).values():
        if fact.line == line and fact.name == cand.name:
            same = (fact.recv or "") == recv
            if same and not recv:
                same = os.path.basename(cand.file.rsplit("/", 1)[0] if "/" in cand.file else "") == fact.pkg.rsplit("/", 1)[-1] \
                    if fact.pkg else True
            return "tied" if same else "other"
    cand_dir = cand.file.rsplit("/", 1)[0] if "/" in cand.file else ""
    here = reg.file.rsplit("/", 1)[0] if "/" in reg.file else ""
    if not quals:
        return "tied" if not recv and cand_dir == here else "other"
    if len(quals) > 1 or quals[0][1]:
        return "name"
    q = quals[0][0]
    paths = _alias_paths(model, reg.file)
    if q in paths:
        return "tied" if not recv and cand_dir and paths[q].rstrip("/").rsplit("/", 1)[-1] == cand_dir.rsplit("/", 1)[-1] else "other"
    typ = _var_type(model, reg, q)
    if typ is None:
        return "name"
    if typ == recv:
        return "tied"
    ifaces = _structs_kind(model)
    return "name" if typ in ifaces else "other"


def _structs_kind(model: GoModel) -> set[str]:
    """Names of the interface types of the project."""
    if "flows_ifaces" not in model.cache:
        out: set[str] = set()
        for p in iter_go_files(model.root):
            if not p.name.endswith("_test.go"):
                out |= set(re.findall(rf"\btype\s+({_IDENT})\s+interface\b", _go_text(model, p.relative_to(model.root).as_posix())))
        model.cache["flows_ifaces"] = out
    return model.cache["flows_ifaces"]


_CALL_SITE = re.compile(rf"(?<![\w.])((?:{_IDENT}\s*(?:\([^()]*\))?\s*\.\s*)*)({_IDENT})\s*\(")


def _captcha(model: GoModel, rf: RouteFact) -> tuple[str, str]:
    """(``yes`` | ``name`` | ``unknown`` | ``none``, why). ``yes`` only for proven evidence (see ``_captcha_scan``), not
    conditional, in the handler, or in a project function the handler calls that is tied to the call (a bare call, a call on its
    package, or a method call on a value of its receiver type) whose verdict decides the request. A call that is only the same name
    as a function that verifies, evidence that is not proven, and a call named like a CAPTCHA check whose body does not show one are
    ``name`` (REVIEW)."""
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown", "the handler could not be read"
    own = own or _fn_of(model, reg)
    own_state = _evidence_state(model, own, _captcha_scan(model, reg))
    if own_state == "yes":
        return "yes", ""
    names = _by_name(model)
    note = False
    live: set[str] = set()      # callees the call sites may be (tied, or only the same name)
    dead: set[str] = set()      # callees known to be another function than every call that has their name
    text = reg.text
    for m in _CALL_SITE.finditer(text):
        cands = names.get(m.group(2), [])
        quals = [(q, bool(c)) for q, c in re.findall(rf"({_IDENT})\s*(\([^()]*\))?\s*\.", m.group(1))]
        line = _line_of(reg, text, m.start())
        for cand in cands:
            tie = _tie(model, reg, cand, quals, line)
            if tie == "other":
                dead.add(cand.id)
                continue
            live.add(cand.id)
            sub = _fn_region(model, cand)
            state = _evidence_state(model, cand, _captcha_scan(model, sub)) if sub is not None else "none"
            if state == "none":
                continue
            if state == "yes" and tie == "tied" and own is not None:
                end = flow_text.call_end(text, m.end() - 1)
                if flow_text.result_use(text, m.start(), end) == "decided" and \
                        not _conditional(model, own, _faux(own, line, m.group(2))):
                    return "yes", ""
            note = True
    skip = dead - live
    reach = _reach(model, reg, own, _may_read(model, "captcha"))
    if own_state in ("cond", "unproven") or note:
        return "name", ("a CAPTCHA verify is made only in a conditional block, with a verdict that is not shown to decide the request, or "
                        "by a function the scanner could not tie to every request")
    for r in reach.regions:
        f = _fn_of(model, r)
        if f is not None and f.id in skip:
            continue
        if _CAPTCHA_NAME.search(_mask_nonverify(model, r)):
            return "name", ("the handler calls something named like a CAPTCHA check whose body does not call a known verify endpoint "
                            "or package")
    if reach.truncated:
        return "unknown", "the handler calls functions the scanner could not read in full"
    return "none", ""


def _des_route(model: GoModel, rf: RouteFact, route: Route) -> Finding | None:
    if _methods(rf) == "no":
        return None
    fm = _flow_match(model, rf)
    if not fm.strong and (not fm.weak or fm.harmless):
        return None
    words = fm.strong + fm.weak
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
        own_hits = _evidence_state(model, own, _limit_scan(model, reg), guard=True)
        states.append(own_hits if own_hits != "none" else "no")
    if "yes" in states:
        return None
    why = _review_base(model, rf, route)
    if _methods(rf) == "any":
        why.append("the methods of the route are not known")
    if not fm.strong:
        why.append("its only flow words (" + ", ".join(fm.weak) + ") also name routes that are not a business flow")
    if fm.unresolved:
        why.append("the path of the route could not be resolved, so the words of the path are only the visible part of it")
    if reasons:
        why.append("the middleware chain is not fully resolved (" + "; ".join(reasons[:2]) + ")")
    if "cond" in states:
        why.append("a limiter on the route is conditional")
    if "unproven" in states:
        why.append("a call with a limiter-like name is on the route but is not shown to be a limiter whose answer decides a denial")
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
