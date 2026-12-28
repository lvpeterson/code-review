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
from dataclasses import dataclass

from core.models import Finding, Route
from languages.go import flow_tables, flow_text
from languages.go.auth import ALSO_SERVED, ROOT_KINDS, AuthVerdict, chain_detail, classify
from languages.go.facts import CallFact, Function, MiddlewareRef, RouteFact
from languages.go.files import iter_go_files
from languages.go.model import GoModel
from languages.go.routes import full_path, router_chain
from languages.go.rules_config import _go_text, _imports
from languages.go.rules_errors import (_Region, _file_lines, _function_text, _match, _name_words, _raw_lines,
                                       _route_region)
from languages.go.rules_inventory import _LIMITER_NAME, _by_name, _fn_region, _has_limiter, _params, _paren, _reach, _split_top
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
# a cookie read: the request's own cookie methods, or a call of a session package
_COOKIE = re.compile(
    r"\.\s*(?:Cookie|Cookies|GetCookie)\s*\(|\.\s*Cookies\b|\bsessions\s*\.\s*Default\s*\(|\bsessions?\s*\.\s*(?:Get|Start)\w*\s*\(|"
    r"\.\s*Session\s*\(")
# a store or session read named like one: a cookie only in a file that imports a known session package, otherwise nothing is proven
# either way (the call that gets the request or the context is an unread call, which makes the credential unknown)
_COOKIE_STORE = re.compile(
    r"\b\w*[Ss]tore\w*\s*\.\s*(?:Get|New|Session)\s*\(|\b\w*[Ss]ession\w*\s*\.\s*(?:Get\w*|Load\w*|Start\w*|Exists)\s*\(")
_SESSION_PKGS = ("gorilla/sessions", "gin-contrib/sessions", "alexedwards/scs", "echo-contrib/session", "middleware/session",
                 "gofiber/storage", "boj/redistore", "go-session/session", "kataras/iris/sessions")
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
                hit = bool(_COOKIE.search(text) or _COOKIE_STORE.search(text) or _COOKIE_RAW.search(f.body) or _HEADER_RAW.search(f.body))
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


def _form_blocked_methods(rf: RouteFact) -> set[str]:
    """The state-changing methods of a route with known methods and no POST: a plain HTML form cannot send them."""
    if rf.methods is None:
        return set()
    ms = {m.upper() for m in rf.methods}
    if not ms or ms & _ANY or "POST" in ms:
        return set()
    return ms & _CHANGING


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
    if "unknown" in states or reach.truncated or any(_unread_request_calls(model, r, True) for r in reach.regions):
        return "unknown"
    return "no"


# -- credential kind -------------------------------------------------------------------------------------------------------
_SKIP_CALLEE = frozenset({"ServeHTTP", "Next", "next", "handler", "h"})
_REQ_ARG_NAMES = frozenset({"r", "req", "request", "c", "ctx", "echoCtx"})


# calls known not to read a form: response writers and loggers (``render.JSON(w, r, v)``, ``logger.Info(...)``)
_NO_FORM_CALL = re.compile(r"^(?:JSON\w*|XML|HTML|String|Respond|Render|Status|NoContent|Error|Info\w*|Warn\w*|Debug\w*|Print\w*|Log\w*)$")
_CONTEXT_ONLY = re.compile(r"\.\s*Context\s*\(\s*\)\s*$")


_CTX_DECL = re.compile(rf"\b({_IDENT})\s+context\s*\.\s*Context\b")
_CTX_ASSIGN = re.compile(
    rf"\b({_IDENT})(?:\s*,\s*{_IDENT})?\s*:?=\s*(?:context\s*\.\s*With\w+\s*\(\s*)?"
    rf"((?:{_IDENT}\s*\.\s*)*{_IDENT})\s*(?:\(\s*\))?\s*\.\s*(Context|UserContext)\s*\(\s*\)")
_FIBER_NAME = re.compile(rf"\b({_IDENT})\s+\*\s*fiber\s*\.\s*Ctx\b")


def _context_values(text: str, req: frozenset, ctx: frozenset) -> tuple[set[str], set[str]]:
    """(names that hold a ``context.Context`` and so do not carry the form, names typed as a fiber context). A name declared as
    ``context.Context``, or assigned from the ``Context()`` of a request (``r.Context()``, ``c.Request.Context()``,
    ``c.Request().Context()``) or from fiber's ``UserContext()``, is a context value. A framework context keeps the form (fiber's
    ``c.Context()`` is the fasthttp request context, which can read it)."""
    fiber = set(_FIBER_NAME.findall(text))
    plain = set(_CTX_DECL.findall(text))
    for m in _CTX_ASSIGN.finditer(text):
        recv = re.split(r"\s*\.\s*", m.group(2))
        if m.group(3) == "UserContext" or recv[-1] == "Request" or recv[0] in req:
            plain.add(m.group(1))
    return plain - set(req) - set(ctx), fiber


def _project_call(model: GoModel, file: str, quals: list[str], name: str, project: dict, modules: list[str],
                  imports: dict[str, str]) -> bool:
    """True when ``name(...)`` is really a function or method of the project: unqualified and defined in the file's package, or a
    function of an imported package of the project's own modules. A method on a value (a qualifier that is no import) or a
    ``pkg.Var.Method`` of a project package counts only when a project function of that name takes the request, a context or a
    header. A qualifier that is an imported package of anything else is a library call, whatever a project function is called."""
    if name not in project:
        return False
    if not quals:
        here = file.rsplit("/", 1)[0] if "/" in file else ""
        return any((f.file.rsplit("/", 1)[0] if "/" in f.file else "") == here for f in project[name])
    path = imports.get(quals[0])
    if path is None or (len(quals) > 1 and any(path == m or path.startswith(m + "/") for m in modules)):
        return any(_takes_request(model, f) for f in project[name])
    return any(path == m or path.startswith(m + "/") for m in modules)


_REQ_SIG = re.compile(r"\b(?:Request|Ctx|Context|Header)\b")


def _takes_request(model: GoModel, f) -> bool:
    """True when the function's signature has the request, a context or a header (a value it could read a credential from)."""
    reg = _fn_region(model, f)
    head = reg.text.split("{", 1)[0] if reg else ""
    return bool(_REQ_SIG.search(head))


def _unread_request_calls(model: GoModel, r: _Region, form: bool = False) -> bool:
    """True when the body passes the request, the context or a header map to a call whose body the scanner does not read: a
    function of a library or of a value it cannot tie, never a method of the request or context itself, a project function (those
    are read by the caller's reach) or the standard library. A call is the project's only by its qualifier (see ``_project_call``),
    and in credential mode a store or session read named like one is never skipped. With ``form`` the call may read a form
    (``render.Decode(r, &f)``, ``httpx.Parse(r, &f)``), so a response writer, a logger, an argument that is only ``r.Context()`` and
    a name that holds a ``context.Context`` are left out."""
    text = r.text
    req, ctx, _sigs = _params(text)
    names = set(_REQ_ARG_NAMES) | set(req) | set(ctx)
    fiber: set[str] = set()
    if form:
        plain, fiber = _context_values(text, req, ctx)
        names -= plain
    project = _by_name(model)
    imps = [(alias, path) for f, _l, alias, path in _imports(model) if f == r.file]
    modules = [m.path for m in model.facts.modules]
    std = {n for f, _l, alias, path in _imports(model) if f == r.file and "." not in path.split("/")[0]
           and not any(path == m or path.startswith(m + "/") for m in modules) for n in _pkg_names(alias, path)}
    by_alias = {n: path for alias, path in imps for n in _pkg_names(alias, path)}
    receivers = set(re.findall(rf"\bfunc\s*\(\s*({_IDENT})\s+\*?\s*[\w.]+\s*\)", text)) & {"c", "r", "ctx"}
    for m in re.finditer(rf"((?:{_IDENT}\s*\.\s*)*)({_IDENT})\s*\(", text):
        if m.group(2) in _SKIP_CALLEE or m.group(2) in ("func", "if", "for", "switch", "return"):
            continue
        quals = [q.strip() for q in m.group(1).split(".") if q.strip()]
        if _project_call(model, r.file, quals, m.group(2), project, modules, by_alias) and \
                not (not form and _COOKIE_STORE.search(text[m.start():m.end()])):
            continue
        if form and _NO_FORM_CALL.match(m.group(2)):
            continue
        if quals and ((quals[0] in names and not (len(quals) > 1 and quals[0] in receivers)) or quals[0] in std):
            continue
        args = _split_top(_paren(text, m.end() - 1)[0])
        for a in args:
            a = a.strip().lstrip("&")
            root = re.match(rf"({_IDENT})", a)
            if form and _CONTEXT_ONLY.search(a) and not (root and root.group(1) in fiber):
                continue
            if root and root.group(1) in names and re.fullmatch(rf"{_IDENT}(?:\s*\.\s*{_IDENT}(?:\s*\(\s*\))?)*", a) and \
                    not re.search(r"\.\s*(?:Get|Value|Cookie)\w*\s*\(", a):
                return True
    return False


_BASIC = re.compile(r"\.\s*BasicAuth\s*\(")


def _session_file(model: GoModel, file: str) -> bool:
    return any(f == file and any(k in path for k in _SESSION_PKGS) for f, _l, _a, path in _imports(model))


def _kind_of(model: GoModel, regions: list[_Region], truncated: bool) -> str:
    """``cookie``, ``basic`` (HTTP Basic: a browser attaches it to cross-site requests, so it is no header-only proof), ``header``,
    ``none`` (the bodies were read in full and read no credential) or ``unknown``. A body that hands the request to a call it
    cannot read has an unknown credential unless a cookie read is already seen. A store or session lookup named like one is a cookie
    only in a file that imports a session package; by name alone it proves nothing either way."""
    cookie = header = unread = basic = False
    for r in regions:
        raw = _raw(model, r)
        cookie = cookie or bool(_COOKIE.search(r.text) or _COOKIE_RAW.search(raw)
                                or (_COOKIE_STORE.search(r.text) and _session_file(model, r.file)))
        header = header or bool(_HEADER_RAW.search(raw))
        basic = basic or bool(_BASIC.search(r.text))
        unread = unread or _unread_request_calls(model, r)
    if cookie:
        return "cookie"
    if basic:
        return "basic"
    if truncated or unread:
        return "unknown"
    return "header" if header else "none"


def _call_args(model: GoModel, ref: MiddlewareRef) -> str | None:
    """The argument text of the call that is THIS reference: ``alias.Symbol(`` with the alias the file uses for the reference's
    package, starting on the reference's line (or, for a call whose line starts with the opening of the list, within the next three).
    More than one such call, or none, cannot be singled out: None."""
    if not ref.file or not ref.symbol or not ref.import_path or ref.line < 1:
        return None
    names = [n for f, _l, alias, path in _imports(model) if f == ref.file and path == ref.import_path for n in _pkg_names(alias, path)]
    lines = _raw_lines(model, ref.file)
    if not names or not lines:
        return None
    src = flow_text.blank_comments("\n".join(lines[ref.line - 1:ref.line + 40]))
    alt = "|".join(re.escape(n) for n in dict.fromkeys(names))
    found = list(re.finditer(rf"(?<![\w.])(?:{alt})\s*\.\s*{re.escape(ref.symbol)}\s*\(", src))
    pool = [m for m in found if "\n" not in src[:m.start()]] or [m for m in found if src.count("\n", 0, m.start()) <= 3]
    if len(pool) != 1:
        return None
    end = _match(src, pool[0].end() - 1, "(", ")")
    return src[pool[0].end():end] if end > 0 else None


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


def _major(path: str | None) -> str:
    """The major version of an import path: its ``/vN`` element, else ``v1`` (a path without one is v0 or v1)."""
    m = re.search(r"/(v\d+)(?:/|$)", path or "")
    return m.group(1) if m else "v1"


def _default_kind(row: dict, ref: MiddlewareRef) -> str:
    """The credential a row says its middleware reads when the call site names no source. A default of ``header`` is proof only
    for a row that records its ``source`` and the versions it was ``verified`` at, and only for one of those majors; any other
    row, or another major, is ``unknown``."""
    default = row["default"]
    if default != "header":
        return default
    majors = {"v" + v[1:].split(".")[0] for v in row.get("verified", [])}
    return "header" if row.get("source") and _major(ref.import_path) in majors else "unknown"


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
    the config at the call site resolves and reads a header, or resolves, names no token source and the default is a header
    recorded with its source for this major (see ``_default_kind``); a ``cookie`` source is a cookie; HTTP Basic is ``basic``; a
    config the scanner cannot read, or a row with no entry, is ``unknown``."""
    row = _credential_row(ref)
    if row is None:
        return "unknown"
    how = row["lookup"]
    default = _default_kind(row, ref)
    if how in ("fixed", "none"):
        return default
    if how == "chi":
        return _chi_kind(model, entries)
    if how.startswith("key:"):
        args = _call_args(model, ref)
        if args is None:
            return "unknown"
        if not args.strip():
            return default
        if "{" not in args:           # a variable or a helper: the config is built elsewhere
            return "unknown"
        return _from_config(args, how.split(":", 1)[1], default)
    if how.startswith("literal:"):
        _tag, typ, key = how.split(":")
        src = flow_text.blank_comments("\n".join(_raw_lines(model, ref.file)))
        lits = list(re.finditer(rf"\b{typ}\s*\{{", src))
        if len(lits) != 1:
            return "unknown"
        end = _match(src, lits[0].end() - 1, "{", "}")
        return _from_config(src[lits[0].end():end], key, default) if end > 0 else "unknown"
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


def _credential(model: GoModel, rf: RouteFact, entries, reasons: list[str], only_cookie: bool = False) -> tuple[str, bool]:
    """(kind, resolved): ``cookie``, ``basic``, ``header``, ``none`` or ``unknown`` for the unconditional denying entries of the chain (and the
    handler's own check), and whether every such entry was type-resolved. A denying entry that is a limiter row of the table is not
    a credential check; any other middleware stays a credential source, whatever else it does.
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
        kinds.append("unknown" if kind == "none" else kind)
        resolved = resolved and ref.resolution == "type"
    if rf.handler_auth == "denies" or not kinds:
        kinds.append(_handler_kind(model, rf))
    if "cookie" in kinds:
        if only_cookie and any(k != "cookie" for k in kinds):
            return "unknown", resolved          # a header credential is also required: another site cannot send it
        return "cookie", resolved
    if "basic" in kinds:
        return "basic", resolved
    if "unknown" in kinds:
        return "unknown", resolved
    if all(k == "header" for k in kinds):
        return "header", resolved
    return "none", resolved


def _only_limiters_unknown(model: GoModel, rf: RouteFact, entries, reasons: list[str]) -> bool:
    """True when the chain is fully resolved and the only reason its auth is ``unknown`` is limiter middleware of the table (a
    limiter is not a credential check, and none of them reads a credential) and the handler's own auth is known: nothing authenticates the route."""
    if reasons or rf.handler_auth == "unknown":
        return False
    tables = load_tables()
    seen = False
    for ref, _where, cond in entries:
        beh = classify(ref, tables)
        if beh in ("never_denies", "benign"):
            continue
        if beh == "unknown" and not cond and _is_limiter_row(ref):
            seen = True
            continue
        return False
    return seen


# -- a middleware whose config can leave routes out ------------------------------------------------------------------------
_SKIP_KEY = re.compile(r"\b(?:Next|Skipper|Skip)\s*:")
_DEFAULT_SKIPPER = re.compile(r"\b(?:Skipper|Skip)\s*:\s*(?:\w+\s*\.\s*)?DefaultSkipper\b")


def _config_state(model: GoModel, ref: MiddlewareRef) -> str:
    """``plain`` or ``cond``, for a library middleware of a table (CSRF, limiter). ``cond``: the call that is this reference has a
    config with a ``Next``, ``Skipper`` or ``Skip`` key (they leave routes out), or the call or its config cannot be read at the
    call site (a variable, a helper, another file). A call with no config argument, or with a literal that has no such key, is
    ``plain`` (``echo``'s ``DefaultSkipper`` skips nothing)."""
    args = _call_args(model, ref)
    if args is None:
        return "cond"
    args = _DEFAULT_SKIPPER.sub("", args)
    if _SKIP_KEY.search(args):
        return "cond"
    with_config = bool(ref.symbol and ref.symbol.endswith("WithConfig")) or \
        bool(ref.import_path and ref.import_path.rstrip("/").endswith(("/middleware/csrf", "/middleware/limiter", "/gin-csrf")))
    if with_config:
        for a in _split_top(args):
            a = a.strip()
            if a and not re.match(r"[\"'`\d\[\-]|&?\s*(?:\w+\s*\.\s*)?\w+\s*\{", a):   # also a literal handed to a helper
                return "cond"
    return "plain"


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
            elif _config_state(model, ref) == "cond":
                why.append(f"{ref.name} (a CSRF library) has a config with a Next or Skipper function, or one the scanner cannot read, "
                           "so it may leave routes out")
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
    csrf, csrf_why = _csrf_state(model, entries, reasons)
    if forms == "no":
        if csrf == "none" and kind == "cookie" and resolved and verdict.state == "protected" and _methods(rf) == "yes" \
                and rf.methods is not None and "POST" in {m.upper() for m in rf.methods} \
                and _credential(model, rf, entries, reasons, only_cookie=True)[0] == "cookie":
            return _csrf_no_form(model, rf, route)
        return None
    if csrf == "covered":
        return None
    why = _review_base(model, rf, route)
    if _methods(rf) == "any":
        why.append("the methods of the route are not known")
    if verdict.state != "protected":
        why.append("the auth of the route could not be determined (" + ("; ".join(verdict.reasons[:2]) or "unknown") + ")")
    elif kind == "basic":
        why.append("the credential is HTTP Basic auth, which a browser attaches to a cross-site request by itself, so the route can be "
                   "forged like a cookie route")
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
            + ("a cookie credential" if kind == "cookie" else "HTTP Basic credentials (cached by the browser)" if kind == "basic"
               else "a credential that may be a cookie")
            + (" and reads form values" if forms == "yes" else " and may read form values")
            + ", and no CSRF protection (gorilla/csrf, gin csrf, echo CSRF, fiber csrf, nosurf, "
            "http.CrossOriginProtection) is on its middleware chain. A page on another site can submit the form with the "
            "visitor's cookie."
            + (" A plain HTML form cannot send " + "/".join(sorted(ms)) + ", so a page on another site needs a permissive CORS "
               "policy (or a method override the server honours) to forge it: check both." if (ms := _form_blocked_methods(rf)) else "")
            + " Add CSRF middleware to the route's group or server, or set `SameSite=Strict` and check the "
            "`Origin` header."
            + (" It is REVIEW because " + "; ".join(why) + "." if why else "")),
        file=route.file, line=route.line, route=route, confidence=conf)


def _csrf_no_form(model: GoModel, rf: RouteFact, route: Route) -> Finding:
    """A POST behind a proven cookie login whose handler is read in full and reads no form: a page on another site can still send
    it (no body, or JSON sent as ``text/plain``), unless the handler checks Content-Type, a custom header, Origin or SameSite."""
    return Finding(
        check_id="GO-CSRF-001", severity="low", title="Cookie-authenticated POST route reads no form and has no CSRF protection",
        description=(
            f"{_route_label(rf, route)} changes state, is authenticated by a cookie credential, reads no form values, and no CSRF "
            "protection (gorilla/csrf, gin csrf, echo CSRF, fiber csrf, nosurf, http.CrossOriginProtection) is on its middleware "
            "chain. A page on another site can still send this POST with the visitor's cookie: with no body, or with a JSON body "
            "sent as `text/plain`, which a browser sends without a preflight. Check that the handler rejects any request whose "
            "`Content-Type` is not `application/json`, requires a custom header, or checks the `Origin` header, or that the "
            "session cookie is `SameSite=Strict` or `Lax`. It is REVIEW because the scanner does not read those checks."),
        file=route.file, line=route.line, route=route, confidence=REVIEW)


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


_HOST_PATH = re.compile(r"[\w.-]+\.[\w.-]+(?::\d+)?/")


def _is_path_text(part: str) -> bool:
    """True for a written path (or prefix): it starts with ``/`` after an optional method and host of a net/http pattern. A name or a
    selector (``loginPath``, ``cfg.LoginPath``) is the source text of an expression the producer could not resolve."""
    part = re.sub(r"^[A-Z]+\s+", "", part.strip())
    return not part or part.startswith("/") or bool(_HOST_PATH.match(part))


def _flow_match(model: GoModel, rf: RouteFact) -> _Flow:
    """The flow words of the route's path segments (a parameter segment is not a word of the path) and of its handler name. A path
    the producer could not resolve (an expression, not a path) is read for its visible words and is never definite."""
    strong_w, weak_w, harmless_w = _flow_vocab()
    path = full_path(rf, model.facts)
    parts = [r.prefix for r in router_chain(rf.router, model.facts)[0]] + [rf.path]
    unresolved = bool(_UNRESOLVED_PATH.search(path)) or not all(_is_path_text(x) for x in parts)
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
# Only a middleware of a limiter package of the table (``watch.flows.limiters``) on the route's own resolved chain, not
# conditional, makes the route silent. Anything else that looks like a limiter -- a project middleware or handler that calls a
# limiter, a store lookup, a wrapper -- is evidence the scanner cannot prove blocks the request: REVIEW, whether or not the
# result looks checked.
def _limit_hits(model: GoModel, reg: _Region) -> list[tuple[int, str]]:
    """(line, token) of every use of a limiter of ``watch.flows.limiters`` in a body: a call of a package function or wrapper, or a
    method call with a limiter-like name on a receiver tied to a value built from the package, or whose type-resolved call fact is
    of the package, or on a receiver not known to be another type. A method called on a receiver known to be another type (a
    type-resolved call fact of another package, a name declared with a standard-library or ``not_limiters`` type) is nothing."""
    names = _imported(model, reg.file, "limiters")
    if not names:
        return []
    text = reg.text
    typed = _typed_calls(model, reg)
    out: list[tuple[int, str]] = []
    for name in dict.fromkeys(names):
        for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*\.\s*({_IDENT})\s*\(", text):
            if m.group(1) in _LIMIT_FUNC_DECIDE or _LIMIT_CALL.match(m.group(1)):
                out.append((_line_of(reg, text, m.start()), m.group(1)))
    alt = "|".join(sorted(_LIMIT_TIED))
    for m in re.finditer(rf"\.\s*({alt})\s*\(", text):
        meth = m.group(1)
        chain, _start = flow_text.recv_chain(text, m.start())
        if not chain:
            continue
        line = _line_of(reg, text, m.start())
        fact = typed.get((line, meth))
        if fact is not None:
            if not flow_tables.path_match("limiters", fact.pkg):
                continue
        elif not _is_tied(model, reg.file, "limiters", chain) and (
                meth not in _LIMIT_DECIDE or _declared_elsewhere(model, reg, chain[0].rstrip("()"))):
            continue
        out.append((line, meth))
    return out


def _body_limits(model: GoModel, reg: _Region, fn: Function | None) -> bool:
    """True when the body, or a function it calls, uses something of a limiter package."""
    reach = _reach(model, reg, fn, _may_read(model, "limiters"))
    return any(_limit_hits(model, r) for r in reach.regions)


def _ref_limits(model: GoModel, ref: MiddlewareRef) -> str:
    """``yes`` (an entry of ``watch.flows.limiters`` as the reference, with a config that leaves no route out: the only silent state),
    ``cond`` (such an entry whose config has a ``Next`` or ``Skipper`` key or cannot be read), ``unproven`` (a project middleware that
    uses a limiter), ``name`` (named like a limiter, not shown to use one), ``maybe`` (cannot be read) or ``no``."""
    if flow_tables.path_match("limiters", ref.import_path, ref.symbol):
        return "yes" if _config_state(model, ref) == "plain" else "cond"
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        reg = _fn_region(model, fn)
        if reg is None:
            return "maybe"
        if _body_limits(model, reg, fn):
            return "unproven"
        if _LIMITER_NAME.search(ref.name or "") or _LIMITER_NAME.search(fn.name):
            return "name"
        return "maybe" if _reach(model, reg, fn, _may_read(model, "limiters")).truncated else "no"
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


def _captcha_hits(model: GoModel, reg: _Region) -> list[tuple[int, str]]:
    """(line, token) of every use of a CAPTCHA package or verify endpoint in a body: a call of any symbol of a package of
    ``watch.flows.captcha`` except the known non-verify ones (``Init``, ``New``), a verify method on a value built from one, and an
    endpoint of the table written in the body (a comment or a logging call holding one is nothing) or held by a constant that is
    the argument of an outbound call."""
    text = reg.text
    out: list[tuple[int, str]] = []
    rows = _captcha_rows(model, reg.file)
    for names, _verify, _methods, nonverify in rows:
        for name in dict.fromkeys(names):
            for m in re.finditer(rf"(?<![\w.]){re.escape(name)}\s*\.\s*({_IDENT})\s*\(", text):
                if m.group(1) not in nonverify:
                    out.append((_line_of(reg, text, m.start()), m.group(1)))
    methods_all = sorted({x for _n, _v, ms, _nv in rows for x in ms})
    if methods_all:
        for m in re.finditer(rf"\.\s*({'|'.join(methods_all)})\s*\(", text):
            chain, _start = flow_text.recv_chain(text, m.start())
            if chain and _is_tied(model, reg.file, "captcha", chain):
                out.append((_line_of(reg, text, m.start()), m.group(1)))
    return out + _url_hits(model, reg)


def _url_hits(model: GoModel, reg: _Region) -> list[tuple[int, str]]:
    raw = _raw(model, reg)
    text = reg.text
    urls = [u for u, _s in flow_tables.entries("captcha") if "://" in u]
    if not urls or len(raw) != len(text):
        return []
    nc = flow_text.blank_comments(raw)
    out: list[tuple[int, str]] = []
    for u in urls:
        for m in re.finditer(re.escape(u), nc):
            callee = _enclosing_callee(text, m.start())
            if not (callee and _LOGGING.match(callee)):
                out.append((_line_of(reg, text, m.start()), "siteverify"))
    consts = _url_consts(model, reg.file)
    if consts:
        for m in re.finditer(rf"(?<![\w]){'(?:' + '|'.join(sorted(_OUTBOUND)) + ')'}\s*\(", text):
            args = nc[m.end():flow_text.call_end(text, m.end() - 1) - 1]
            if any(re.search(rf"\b{re.escape(c)}\b", args) for c in consts):
                out.append((_line_of(reg, text, m.start()), "siteverify"))
    return out


def _mask_nonverify(model: GoModel, reg: _Region) -> str:
    """The region's text with the calls of known non-verify symbols of CAPTCHA packages blanked (``captcha.New()`` mentions a
    CAPTCHA and verifies none)."""
    text = reg.text
    for names, _v, _m, nonverify in _captcha_rows(model, reg.file):
        for name in names:
            for sym in nonverify:
                text = re.sub(rf"(?<![\w.]){re.escape(name)}\s*\.\s*{re.escape(sym)}\b", lambda m: " " * len(m.group(0)), text)
    return text


def _captcha(model: GoModel, rf: RouteFact) -> tuple[str, str]:
    """(``evidence`` | ``name`` | ``unknown`` | ``none``, why). ``evidence``: the handler, or a function it calls, uses a CAPTCHA
    package or verify endpoint (see ``_captcha_hits``); that never suppresses the finding, because what the code does with the
    answer is not proven. ``name``: something is named like a CAPTCHA check and shows no CAPTCHA package or endpoint."""
    reg, own = _handler(model, rf)
    if reg is None:
        return "unknown", "the handler could not be read"
    reach = _reach(model, reg, own, _may_read(model, "captcha"))
    if any(_captcha_hits(model, r) for r in reach.regions):
        return "evidence", ""
    for r in reach.regions:
        if _CAPTCHA_NAME.search(_mask_nonverify(model, r)):
            return "name", ("the handler calls something named like a CAPTCHA check whose body does not call a known verify endpoint "
                            "or package")
    if reach.truncated:
        return "unknown", "the handler calls functions the scanner could not read in full"
    return "none", ""


_EVIDENCE_NOTE = "a limiter or CAPTCHA check appears to be used; check that it blocks the request"


def _des_route(model: GoModel, rf: RouteFact, route: Route) -> Finding | None:
    if _methods(rf) == "no":
        return None
    fm = _flow_match(model, rf)
    if not fm.strong and (not fm.weak or fm.harmless):
        return None
    words = fm.strong + fm.weak
    captcha, captcha_why = _captcha(model, rf)
    entries, reasons = chain_detail(rf, model.facts)
    also = any(r.startswith(ALSO_SERVED) for r in reasons)
    states: list[str] = []
    for ref, where, cond in entries:
        st = _ref_limits(model, ref)
        if st == "yes" and (cond or (also and where in ROOT_KINDS)):
            st = "cond"
        states.append(st)
    if "yes" in states:
        return None
    reg, own = _handler(model, rf)
    if reg is not None and _body_limits(model, reg, own):
        states.append("unproven")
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
    if "unproven" in states or captcha == "evidence":
        why.append(_EVIDENCE_NOTE)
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
    soft = {_EVIDENCE_NOTE, "a limiter on the route is conditional",
            "its only flow words (" + ", ".join(fm.weak) + ") also name routes that are not a business flow"}
    if "cond" in states or "unproven" in states:  # the limiter found elsewhere is the one this route appears to use
        soft.add("a rate limiter is used elsewhere in the project but not on this route's chain")
    severity = "low" if why and all(w in soft for w in why) else "medium"
    return Finding(
        check_id="GO-DES-001", severity=severity, title="Sensitive business flow has no rate limit or CAPTCHA",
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
