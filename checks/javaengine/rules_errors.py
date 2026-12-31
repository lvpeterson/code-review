"""Logging and error handling: JAVA-LOG-001 (log injection), JAVA-LOG-002 (sensitive data logged),
JAVA-LOG-003 (login or access failure not logged), JAVA-LOG-004 (Log4j 2 lookups fed by requests),
JAVA-ERR-001 (swallowed exception), JAVA-ERR-002 (exception details to the client), JAVA-ERR-003
(fail-open) and JAVA-ERR-004 (no global error handler).

Everything here is local to one method (LOG-001, LOG-002, ERR-001..003) or an absence check per module
(LOG-003, ERR-004). See the Java README for what can be missed."""
from __future__ import annotations

import posixpath
import re

from checks.javaengine import sites
from checks.javaengine.config import _profile_matches
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types
from core.fsutil import read_text_safe

# ------------------------------------------------------------------ shared

_PASS_METHODS = {"trim", "toLowerCase", "toUpperCase", "strip", "toString", "formatted", "concat"}
_STATIC_PASS = {("String", "valueOf"), ("String", "format"), ("String", "join"), ("Objects", "toString"),
                ("Arrays", "toString")}
_REQUEST_TYPES = ("jakarta.servlet.http.HttpServletRequest", "jakarta.servlet.ServletRequest",
                  "jakarta.servlet.http.HttpServletRequestWrapper")
_LOG_METHODS = {"trace", "debug", "info", "warn", "error", "fatal", "log", "warning", "severe", "fine",
                "finer", "finest"}
_LOGGER_NAME = re.compile(r"^_?(?:log|logger|LOG|LOGGER)$|Logger$|LOGGER$|_LOG$|[a-z]Log$")


def _kind(e) -> str | None:
    return e.get("k") if isinstance(e, dict) else None


def _ident(e) -> str | None:
    """The last name of a `name` or field chain."""
    if _kind(e) == "name":
        return e.get("id")
    if _kind(e) == "field":
        return e.get("name")
    return None


def _call_names(node) -> set[str]:
    return {n["name"] for n in sites.walk(node) if n.get("k") == "call"}


def _is_request(body, e) -> bool:
    ty = body.type_of(e)
    if ty is None:
        return _ident(e) in ("request", "req", "httpRequest", "servletRequest")
    return sites.is_type(body, ty, *_REQUEST_TYPES)


def _is_log_call(body, n) -> bool:
    if _kind(n) != "call" or n["name"] not in _LOG_METHODS:
        return False
    obj = n.get("obj")
    if sites.simple(body.type_of(obj)) in ("Logger", "Log", "XLogger"):
        return True
    name = _ident(obj) or (obj.get("name") if _kind(obj) == "call" else None)
    return bool(name) and bool(_LOGGER_NAME.search(name) or name in ("getLogger", "logger", "log"))


def _logs(node, body) -> bool:
    return any(_is_log_call(body, n) for n in sites.walk(node))


def _leaves(e):
    """The expressions whose own text ends up in the string built by `e`. Any other call is taken to
    change (mask, clean, measure) its arguments, so it is one leaf."""
    stack = [e]
    while stack:
        x = stack.pop()
        k = _kind(x)
        if k == "bin" and x["op"] == "+":
            stack += [x["r"], x["l"]]
        elif k == "assign":
            stack.append(x["value"])
        elif k == "cond":
            stack += [x["b"], x["a"]]
        elif k == "cast":
            stack.append(x["e"])
        elif k in ("array", "newarray"):
            stack += reversed(x.get("items") or [])
        elif k == "lambda":
            body = x.get("body")
            if isinstance(body, dict):
                stack.append(body)
        elif k == "call" and (_ident(x.get("obj")), x["name"]) in _STATIC_PASS:
            stack += reversed(x.get("args") or [])
        elif k == "call" and x["name"] in _PASS_METHODS and x.get("obj") is not None:
            stack += reversed(x.get("args") or [])
            stack.append(x["obj"])
        elif k is not None:
            yield x


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _annotations(m_or_t) -> set[str]:
    return {_short(a.name) for a in m_or_t.annotations}


def _module_dir(model, path: str) -> str:
    return model.module_of(path).dir


class _Context:
    """What the request-facing parts of the project are."""

    def __init__(self, model, routes):
        self.model = model
        spans: dict[str, list] = {}
        for r in routes:
            if r.source_start_line and r.source_end_line:     # else it may point at a registration
                spans.setdefault(r.source_file or r.file, []).append(r)
        self.handlers: dict[int, object] = {}      # id(body) -> route
        self.controllers: set[int] = set()         # id(type) with a route
        for body in sites.bodies(model):
            for r in spans.get(body.f.path, ()):
                m = body.m
                if r.source_start_line <= m.line <= r.source_end_line and not m.name.startswith("<"):
                    self.handlers[id(body)] = r
                    self.controllers.add(id(body.t))
                    break
        self._supers: dict[int, set[str]] = {}

    def supers(self, t) -> set[str]:
        """Simple names of everything `t` extends or implements, in the project or not."""
        got = self._supers.get(id(t))
        if got is None:
            got = self._supers[id(t)] = set()
            for x in [t] + list(self.model.index.supertypes(t)):
                got.update(_short(n.split("<", 1)[0].strip()) for n in list(x.extends) + list(x.implements))
        return got


# ------------------------------------------------------------------ LOG-001

_PARAM_ANNOTATIONS = {"RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue",
                      "MatrixVariable", "QueryParam", "PathParam", "HeaderParam", "FormParam", "CookieParam",
                      "MatrixParam", "RestQuery", "RestPath", "RestForm", "RestHeader", "RestCookie"}
_REQUEST_GETTERS = {"getParameter", "getHeader", "getQueryString", "getHeaderString"}
_STRING = ("String", "java.lang.String")


def _request_source(body, e) -> bool:
    return _kind(e) == "call" and e["name"] in _REQUEST_GETTERS and e.get("obj") is not None \
        and _is_request(body, e["obj"])


def _from_request(body, e, tainted: set[str]) -> str | None:
    for leaf in _leaves(e):
        k = _kind(leaf)
        if k == "name" and leaf["id"] in tainted:
            return leaf["id"]
        if k == "call":
            if _request_source(body, leaf):
                return leaf["name"] + "()"
            if leaf["name"] == "substring":
                got = _from_request(body, leaf.get("obj"), tainted)
                if got:
                    return got
    return None


_ESCAPED = re.compile(r"%(?:replace|enc\b|enc\{|encode)")
_MESSAGE = re.compile(r"%(?:-?\d+(?:\.\d+)?)?(?:m\b|m\{|msg|message)")
_PATTERN = re.compile(r"<[Pp]attern>([^<]*)</|\b[Pp]attern=\"([^\"]*)\"|\.pattern[ \t]*[=:][ \t]*([^\r\n]*)")
_JSON_ENCODER = ("LogstashEncoder", "LogstashLayout", "JsonLayout", "JsonTemplateLayout", "JsonEncoder",
                 "logging.structured.format")
_LOG_CONFIG = re.compile(r"^(?:logback[\w.-]*\.xml|log4j2[\w.-]*\.(?:xml|ya?ml|properties|json))$")


def _log_configs(model) -> dict[str, list[tuple[str, str]]]:
    """module dir -> [(path, text)] of the logging configuration files."""
    cached = model.cache.get("log_configs")
    if cached is None:
        cached = model.cache["log_configs"] = {}
        for rel in model.all_files:
            if _LOG_CONFIG.match(posixpath.basename(rel)) and "/test/" not in "/" + rel:
                cached.setdefault(_module_dir(model, rel), []).append((rel, read_text_safe(model.root / rel)))
    return cached


def _escapes_crlf(model, module: str) -> bool:
    files = _log_configs(model).get(module)
    if not files:
        return False
    escaped = False
    for _path, text in files:
        for groups in _PATTERN.findall(text):
            pattern = "".join(groups)
            if _MESSAGE.search(pattern):
                if not _ESCAPED.search(pattern):
                    return False
                escaped = True
        escaped = escaped or any(x in text for x in _JSON_ENCODER)
    return escaped


def _log_injection(ctx, taken: set) -> list:
    model = ctx.model
    out, seen = [], set()
    for body in sites.bodies(model):
        m = body.m
        tainted: set[str] = set()
        if id(body) in ctx.handlers:
            for p in m.params:
                if p.type in _STRING and _PARAM_ANNOTATIONS & _annotations(p) \
                        and not {"Pattern"} & _annotations(p):
                    tainted.add(p.name)
        if not tainted and not any(s.name in _REQUEST_GETTERS for s in body.calls):
            continue
        for n in sites.walk(m.body):
            k = n.get("k")
            if k == "local" or (k == "assign" and _kind(n.get("target")) == "name"):
                name = n["name"] if k == "local" else n["target"]["id"]
                value = n.get("init") if k == "local" else n.get("value")
                if _from_request(body, value, tainted):
                    tainted.add(name)
                elif k == "assign" and n.get("op") == "=":
                    tainted.discard(name)
            if not _is_log_call(body, n):
                continue
            what = next(filter(None, (_from_request(body, a, tainted) for a in n.get("args") or [])), None)
            line = n.get("line") or m.line
            key = (body.f.path, id(body.t), m.line)
            if what is None or key in seen or (body.f.path, line) in taken:
                continue
            seen.add(key)
            module = _module_dir(model, body.f.path)
            if _escapes_crlf(model, module):
                note = ("log injection is not reported where every pattern of the logging configuration "
                        "escapes line breaks or writes JSON")
                if note not in model.notes:
                    model.notes.append(note)
                continue
            out.append(java_finding(
                "JAVA-LOG-001", "low", "Request data written to the log uncleaned",
                f"{body.t.name}.{m.name} logs {what}, which comes from the request. Line breaks in it can "
                "forge log entries. Check the logging configuration escapes CR and LF (or writes JSON), or "
                "clean the value. Only the first such log call of the method is listed.",
                body.f.path, line, route=ctx.handlers.get(id(body)), confidence="REVIEW"))
    return out


# ------------------------------------------------------------------ LOG-002

_SECRETS = {"password", "passwd", "pwd", "secret", "clientsecret", "secretkey", "apikey", "apisecret",
            "accesstoken", "refreshtoken", "authtoken", "bearertoken", "jwt", "jwttoken", "sessiontoken",
            "idtoken", "newpassword", "oldpassword", "rawpassword", "confirmpassword", "currentpassword",
            "plainpassword", "userpassword"}
_SECURITY_NAME = re.compile(r"Security|Jwt|JWT|Token(?!iz)|Login|Permission|Credential|Auth(?!or(?!i[sz]))|OAuth")
_USERISH = re.compile(r"(?i)user|account|credential|login|principal|auth|member|customer|request|form|dto|"
                      r"register|signup|employee|admin")
_HIDERS = re.compile(r"(?i)encode|encrypt|hash|mask|digest|redact|obfuscat|anonym")
_AUTH_HEADERS = {"authorization", "proxy-authorization"}
_STRING_OR_UNKNOWN = (None, "String", "java.lang.String", "char[]")
# the only system properties and environment variables known to hold no secret; any other key may
_ORDINARY_KEY = re.compile(r"(?:java|os)\.[\w.]+|user\.(?:dir|home|name)|line\.separator|file\.separator|"
                           r"path\.separator|PWD|HOME|PATH")
_MASK = re.compile(r"[*xX#.\-]{3,}")


def _no_secret_value(init) -> bool:
    """The initialiser is a mask, or one of a few system settings such as user.dir."""
    if _kind(init) == "lit":
        return isinstance(init.get("v"), str) and bool(_MASK.fullmatch(init["v"]))
    if _kind(init) == "call" and init["name"] in ("getProperty", "getenv") and _ident(init.get("obj")) == "System":
        args = init.get("args") or []
        key = sites.literal(args[0]) if args else None
        return isinstance(key, str) and bool(_ORDINARY_KEY.fullmatch(key))
    return False


def _norm(name: str) -> str:
    return name.replace("_", "").lower()


def _header_arg(e) -> str | None:
    if _kind(e) == "lit" and isinstance(e.get("v"), str):
        return e["v"].lower()
    if _ident(e) in ("AUTHORIZATION", "PROXY_AUTHORIZATION"):
        return _ident(e).lower().replace("_", "-")
    return None


def _annotation_name(a) -> str | None:
    for key in ("value", "name"):
        got = _header_arg(a.args.get(key))
        if got:
            return got
    return None


class _Secrets:
    """What one method's log calls must not print."""

    def __init__(self, ctx, body):
        self.ctx, self.body = ctx, body
        self.locals: dict[str, dict] = {}       # local name -> initialiser
        self.params = {p.name: p for p in body.m.params}
        self.constants = {f.name for t in [body.t] for f in t.fields
                          if {"static", "final"} <= f.modifiers and _kind(f.init) == "lit"}

    def declared(self, name: str, node: dict) -> None:
        self.locals[name] = node

    def leaf(self, leaf) -> tuple[str, bool] | None:
        """(what, proven) when the expression is a secret or a whole request container."""
        body = self.body
        k = _kind(leaf)
        if k == "call":
            return self._call(leaf)
        if k not in ("name", "field"):
            return None
        name = _ident(leaf)
        if k == "name":
            if name in self.locals:
                init = self.locals[name].get("init")
                if _kind(init) == "call" and _HIDERS.search(init["name"]) or _no_secret_value(init):
                    return None
                if _kind(init) == "lit" and init.get("v") is None:
                    init = None
                if _kind(init) == "call" and init["name"] not in ("toString", "valueOf"):
                    got = self._call(init)
                    if got:
                        return name, got[1]
            p = self.params.get(name)
            if p is not None:
                got = self._param(p)
                if got is not False:
                    return got
        if name in self.constants or (name.isupper() and name.endswith(("_KEY", "_HEADER", "_NAME", "_PARAM"))):
            return None
        if name not in self.locals and name not in self.params \
                and self.ctx.model.index.string_values(leaf, body.f, body.t, body.m) is not None:
            return None         # a constant such as Fields.PASSWORD: a field name, not someone's password
        ty = body.type_of(leaf)
        if _norm(name) in _SECRETS or name == "token":
            if ty not in _STRING_OR_UNKNOWN:
                return None
            proven = ty is not None and (name != "token" or bool(_SECURITY_NAME.search(body.t.name)))
            return name, proven
        return self._container(name, ty)

    def _param(self, p):
        """Judged by its annotation: False when the annotation says nothing."""
        anns = {_short(a.name): a for a in p.annotations}
        for header in ("RequestHeader", "HeaderParam"):
            if header in anns:
                named = _annotation_name(anns[header])
                if named in _AUTH_HEADERS:
                    return "the Authorization header", True
                if p.type.startswith(("Map", "HttpHeaders", "MultiValueMap")):
                    return "all request headers", False
        for param in ("RequestParam", "QueryParam", "FormParam", "PathVariable", "PathParam"):
            if param in anns:
                named = _annotation_name(anns[param])
                if named and _norm(named) in _SECRETS and p.type in _STRING:
                    return f"the request parameter {named}", True
        if "RequestBody" in anns:
            base = p.type.split("<", 1)[0]
            target = self.ctx.model.index.resolve_type(base, self.body.f)
            if target is not None and not _prints_secret(target):
                return None
            return f"the whole request body ({p.name})", False
        return False

    def _container(self, name: str, ty: str | None):
        if ty is None:
            return None
        if sites.simple(ty) == "HttpHeaders":
            return "all request headers", False
        target = self.ctx.model.index.resolve_type(ty, self.body.f)
        if target is not None and _prints_secret(target):
            return f"{name}, a {target.name} that prints its {_prints_secret(target)} field", False
        return None

    def _call(self, call) -> tuple[str, bool] | None:
        body = self.body
        name, args, obj = call["name"], call.get("args") or [], call.get("obj")
        if name in ("getHeader", "getFirst", "getHeaderString", "getRequestHeader", "getParameter"):
            named = _header_arg(args[0]) if args else None
            if named in _AUTH_HEADERS and name != "getParameter":
                return "the Authorization header", True
            if named and _norm(named) in _SECRETS and name == "getParameter":
                return f"the request parameter {named}", True
            return None
        if name == "getParameterMap" and obj is not None and _is_request(body, obj):
            return "all request parameters", False
        if name in ("substring", "replace", "replaceFirst"):
            inner = self.leaf(obj) if obj is not None else None
            # cutting off the "Bearer " prefix leaves the token; a prefix of it does not
            keeps = (name == "substring" and len(args) == 1) or (
                name != "substring" and args and str(sites.literal(args[0])).strip().lower().startswith(("bearer", "^bearer")))
            return inner if keeps else None
        if args or obj is None:
            return None
        field_name = name[3:] if name.startswith("get") else name
        if _norm(field_name) not in _SECRETS and name != "getToken":
            return None
        if name == field_name and _norm(name) not in ("password", "secret", "apikey", "clientsecret"):
            return None
        if body.type_of(call) not in _STRING_OR_UNKNOWN:
            return None
        holder = sites.simple(body.type_of(obj)) or _ident(obj) or ""
        proven = bool(_USERISH.search(holder)) and name != "getToken"
        return f"{name}()", proven


def _prints_secret(t) -> str | None:
    """The secret field a class's own string form contains, when it has one."""
    fields = [(f.name, f.annotations) for f in t.fields] + [(p.name, p.annotations) for p in t.record_components]
    found = [(n, a) for n, a in fields if _norm(n) in _SECRETS | {"token"}]
    if not found:
        return None
    own = next((m for m in t.methods if m.name == "toString" and not m.params), None)
    if own is not None:
        used = {_ident(n) for n in sites.walk(own.body)} | _call_names(own.body)
        return next((n for n, _ in found if n in used or "get" + n[0].upper() + n[1:] in used), None)
    if t.kind == "record":
        return found[0][0]
    class_anns = {_short(a.name): a for a in t.annotations}
    if not {"Data", "ToString", "Value"} & set(class_anns):
        return None
    excluded = str(class_anns["ToString"].args) if "ToString" in class_anns else ""
    return next((n for n, a in found
                 if not any(x.name.endswith("Exclude") for x in a) and f"'{n}'" not in excluded), None)


def _sensitive_logs(ctx) -> list:
    out, seen = [], set()
    for body in sites.bodies(ctx.model):
        printers = [s for s in body.calls if s.node["k"] == "call"
                    and (s.name in _LOG_METHODS or s.name in ("println", "print", "printf"))]
        if not printers:
            continue
        secrets = _Secrets(ctx, body)
        for n in sites.walk(body.m.body):
            if n.get("k") == "local" and "name" in n:
                secrets.declared(n["name"], n)
                continue
            if n.get("k") != "call":
                continue
            obj = n.get("obj")
            console = n["name"] in ("println", "print", "printf") and _kind(obj) == "field" \
                and _ident(obj.get("obj")) == "System"
            if not (console or _is_log_call(body, n)):
                continue
            hits = []
            for a in n.get("args") or []:
                hits += filter(None, (secrets.leaf(x) for x in _leaves(a)))
            line = n.get("line") or body.m.line
            if not hits or (body.f.path, line) in seen:
                continue
            seen.add((body.f.path, line))
            what, proven = max(hits, key=lambda h: h[1])
            proven = proven and body.m.name != "main"      # a command line entry may be a developer's tool
            check = "" if proven else " Check what the value really holds."
            out.append(java_finding(
                "JAVA-LOG-002", "medium", "Sensitive data written to the log",
                f"{body.t.name}.{body.m.name} writes {what} to the {'console' if console else 'log'}. "
                f"Remove it or mask it.{check}",
                body.f.path, line, route=ctx.handlers.get(id(body)),
                confidence=None if proven else "REVIEW"))
    return out


# ------------------------------------------------------------------ LOG-003

_FAILURE_HANDLERS = {"AuthenticationFailureHandler", "AccessDeniedHandler", "AuthenticationEntryPoint",
                     "ServerAuthenticationFailureHandler", "ServerAccessDeniedHandler",
                     "ServerAuthenticationEntryPoint"}
_FAILURE_EXCEPTIONS = re.compile(r"\b(?:\w*AuthenticationException|AccessDeniedException|BadCredentialsException|"
                                 r"AuthorizationDeniedException|UnauthorizedException|ForbiddenException)\b")
_FAILURE_EVENTS = re.compile(r"AuthenticationFailure\w*Event|AuthorizationDeniedEvent|AuthorizationFailureEvent|"
                             r"AbstractAuthorizationEvent|AbstractAuthenticationEvent|AuditApplicationEvent")
_LOGIN_PATH = re.compile(r"(?i)(?:^|/)(?:login|signin|sign-in|authenticate|token)/?$")
_LOGIN_CALLS = ("formLogin", "httpBasic", "oauth2Login")


def _denies(body) -> bool:
    for n in sites.walk(body.m.body):
        if n.get("k") == "field" and n.get("name") in ("UNAUTHORIZED", "FORBIDDEN", "SC_UNAUTHORIZED",
                                                       "SC_FORBIDDEN"):
            return True
        if n.get("k") == "call" and n["name"] in ("sendError", "setStatus", "status") and n.get("args") \
                and sites.literal(n["args"][0]) in (401, 403):
            return True
        if n.get("k") == "call" and n["name"] == "unauthorized":
            return True
    return False


def _unlogged_failures(ctx) -> list:
    model = ctx.model
    listens, logged, silent, login, logins_logged = set(), set(), {}, {}, set()
    by_type: dict[int, list] = {}
    for body in sites.bodies(model):
        by_type.setdefault(id(body.t), []).append(body)
    for body in sites.bodies(model):
        t, m = body.t, body.m
        module = _module_dir(model, body.f.path)
        supers = ctx.supers(t)
        if any(_FAILURE_EVENTS.search(p.type) for p in m.params) \
                or {"AuthenticationEventPublisher", "AbstractAuthenticationAuditListener",
                    "AbstractAuthorizationAuditListener", "AuditEventRepository"} & supers:
            listens.add(module)
        place = (body.f.path, m.line)
        handler = None
        if supers & _FAILURE_HANDLERS and m.name in ("handle", "commence", "onAuthenticationFailure"):
            handler = any(_logs(b.m.body, b) for b in by_type[id(t)])
        elif "ExceptionHandler" in _annotations(m):
            named = " ".join([p.type for p in m.params] + [
                str(x.get("type")) for a in m.annotations for x in sites.walk(a.args) if x.get("k") == "class_lit"])
            if _FAILURE_EXCEPTIONS.search(named):
                handler = _logs(m.body, body)
        elif id(body) in ctx.handlers:
            route = ctx.handlers[id(body)]
            any_log = any(_logs(b.m.body, b) for b in by_type[id(t)] if b is body or "private" in b.m.modifiers)
            if "POST" in route.methods and _LOGIN_PATH.search(route.path):
                if any_log:
                    logins_logged.add(module)
                else:
                    login.setdefault(module, []).append(place)
            if _denies(body):
                handler = any_log
        if handler is True:
            logged.add(module)
        elif handler is False:
            silent.setdefault(module, []).append(place)
    for s in sites.sites(model, *_LOGIN_CALLS):
        login.setdefault(_module_dir(model, s.file), []).append((s.file, s.line))
    out = []
    for module in sorted(set(silent) | set(login)):
        if module in listens or module in logged:
            continue
        if module in silent:
            file, line = min(silent[module])
            what = "this code answers a failed login or a refused request without logging it"
        elif module in logins_logged:
            continue
        else:
            file, line = min(login[module])
            what = "there is a login, but no failure handler or failure event listener was found and the " \
                   "login code writes no log"
        out.append(java_finding(
            "JAVA-LOG-003", "low", "Authentication or authorization failures are not logged",
            f"In this module {what}. Attacks would go unnoticed. Check whether a called service, a library, "
            "a gateway or framework audit logging records these failures.",
            file, line, confidence="REVIEW"))
    return out


# ------------------------------------------------------------------ LOG-004

_LOOKUP = re.compile(r"\$\$?\{(ctx|jndi):([^}\s\"'<]*)")


def _context_puts(model) -> dict[str, bool]:
    """ThreadContext / MDC key -> whether a value from the request is put under it. "" is an unread key."""
    out: dict[str, bool] = {}
    for s in sites.sites(model, "put"):
        holder = _ident(s.node.get("obj"))
        if holder not in ("ThreadContext", "MDC") or len(s.args) != 2:
            continue
        keys = sites.strings(s, s.args[0], model) or [""]
        # the request getter in the value, or a request-facing method holding it
        direct = any(_request_source(s.body, x) for x in sites.walk(s.args[1]))
        uses = any(x.name in _REQUEST_GETTERS for x in s.body.calls) or any(
            _PARAM_ANNOTATIONS & _annotations(p) for p in s.body.m.params)
        for key in keys:
            out[key] = out.get(key, False) or direct or uses
    return out


def _lookups(ctx) -> list:
    model = ctx.model
    out, puts = [], None
    for _module, files in sorted(_log_configs(model).items()):
        for path, text in files:
            if not posixpath.basename(path).startswith("log4j2"):
                continue
            seen = set()
            text = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)
            for number, line in enumerate(text.split("\n"), 1):
                if line.lstrip().startswith("#"):
                    continue
                for kind, key in _LOOKUP.findall(line):
                    if (kind, key) in seen:
                        continue
                    seen.add((kind, key))
                    if puts is None:
                        puts = _context_puts(model)
                    fed = kind == "ctx" and puts.get(key.split(":")[0], False)
                    why = (f"the code puts request data under the context key '{key}'" if fed else
                           "check whether request data can reach it")
                    out.append(java_finding(
                        "JAVA-LOG-004", "medium" if fed else "low", "Log4j 2 lookup in the logging layout",
                        f"The configuration uses a ${{{kind}:...}} lookup; {why}. Old Log4j 2 versions evaluate "
                        "lookups inside such values (CVE-2021-45046, CVE-2021-45105). Use %X{key} instead "
                        "and check the Log4j version.",
                        path, number, confidence="REVIEW"))
    return out


# ------------------------------------------------------------------ ERR-001..003 helpers

_FILTERS = {"Filter", "OncePerRequestFilter", "GenericFilterBean", "HttpFilter", "GenericFilter", "WebFilter",
            "ContainerRequestFilter", "ContainerResponseFilter", "AbstractAuthenticationProcessingFilter",
            "BasicAuthenticationFilter", "UsernamePasswordAuthenticationFilter", "AccessControlFilter",
            "AuthenticatingFilter"}
_INTERCEPTORS = {"HandlerInterceptor", "AsyncHandlerInterceptor", "HandlerInterceptorAdapter",
                 "WebRequestInterceptor", "ChannelInterceptor", "HandshakeInterceptor"}
_SECURITY_TYPES = {"AuthenticationProvider", "AccessDecisionVoter", "AuthorizationManager",
                   "ReactiveAuthorizationManager", "PermissionEvaluator", "AuthenticationManager",
                   "AuthenticationSuccessHandler", "AuthorizingRealm", "AuthenticatingRealm"} | _FAILURE_HANDLERS
_QUIET_EXCEPTIONS = {"InterruptedException", "NumberFormatException"}
_BROAD = {"Exception", "Throwable", "RuntimeException", "Error"}


def _catches(body):
    """(try node, catch dict) of every catch in the method, lambdas included."""
    for n in sites.walk(body.m.body):
        if n.get("k") == "try":
            for c in n.get("catches") or []:
                yield n, c


def _stack_trace_only(c) -> bool:
    return all(s.get("k") == "expr" and _kind(s.get("e")) == "call" and s["e"]["name"] == "printStackTrace"
               and not s["e"].get("args") for s in c["body"])


def _only_closes(stmts: list) -> bool:
    """The statements only close things, `if (x != null)` around them included."""
    todo, found = list(stmts), False
    while todo:
        s = todo.pop()
        if s.get("k") == "if":
            todo += (s.get("then") or []) + (s.get("else") or [])
        elif s.get("k") == "block":
            todo += s.get("body") or []
        elif s.get("k") == "expr" and _kind(s.get("e")) == "call" and s["e"]["name"] == "close":
            found = True
        else:
            return False
    return found


def _swallowed(ctx, reported: set) -> list:
    out = []
    for body in sites.bodies(ctx.model):
        t, m = body.t, body.m
        found = [(n, c) for n, c in _catches(body) if _stack_trace_only(c)]
        if not found:
            continue
        supers = ctx.supers(t)
        proven = True
        if id(body) in ctx.handlers:
            where = "a request handler"
        elif supers & (_FILTERS | _INTERCEPTORS):
            where = "a filter or interceptor"
        elif supers & _SECURITY_TYPES:
            where = "security code"
        elif {"ControllerAdvice", "RestControllerAdvice"} & _annotations(t):
            where = "an exception handler"
        elif id(t) in ctx.controllers:
            where, proven = "a class that handles requests", False
        elif _SECURITY_NAME.search(t.name):
            where, proven = "what looks like security code (by class name)", False
        else:
            continue
        for tried, c in found:
            types = set(c["types"])
            if id(c) in reported or (types and types <= _QUIET_EXCEPTIONS):
                continue
            if _only_closes(tried.get("body") or []):
                continue
            explained = c.get("comment") or c["name"].lower().startswith(("ignore", "expected", "unused"))
            empty = not c["body"]
            certain = proven and empty and not explained and bool(types & _BROAD)
            how = "is empty" if empty else "only prints the stack trace"
            more = " A comment or the variable name says it is meant; check that is true." if explained else \
                "" if certain else " Check that ignoring the failure is safe here."
            out.append(java_finding(
                "JAVA-ERR-001", "low", "Exception swallowed in request or security code",
                f"The catch of {'/'.join(sorted(types)) or 'an exception'} in {t.name}.{m.name}, {where}, {how}: "
                f"the failure is not handled or logged.{more}",
                body.f.path, c.get("line") or tried.get("line") or m.line,
                route=ctx.handlers.get(id(body)), confidence=None if certain else "REVIEW"))
    return out


# ------------------------------------------------------------------ ERR-002

_DETAILS = {"getMessage", "getLocalizedMessage", "toString", "getStackTrace", "getCause", "getRootCause",
            "getMostSpecificCause", "getSQLState"}
_TRACE_HELPERS = {"getStackTrace", "getStackTraceAsString", "getMessage", "getRootCauseMessage",
                  "stackTraceToString", "getFullStackTrace"}
_TECHNICAL = _BROAD | {"SQLException", "DataAccessException", "IOException", "NullPointerException",
                       "PersistenceException", "HibernateException", "DataIntegrityViolationException",
                       "SQLGrammarException", "NestedRuntimeException", "ReflectiveOperationException"}
_VALIDATION = {"MethodArgumentNotValidException", "ConstraintViolationException", "BindException",
               "WebExchangeBindException", "ValidationException", "HandlerMethodValidationException"}
_BUILDER_CALLS = {"body", "entity", "ok", "bodyValue", "badRequest"}
_RESPONSE_WORDS = re.compile(r"ResponseEntity|Response|ServerResponse|BodyBuilder|ResponseBuilder")
_WRITES = {"print", "println", "write", "printf", "format", "append"}
_CONTAINERS = {"of", "singletonMap", "entry", "asList", "singletonList"}
# what these return says something about the text, it is not the text
_PREDICATES = {"contains", "equals", "equalsIgnoreCase", "startsWith", "endsWith", "isEmpty", "isBlank", "length",
               "indexOf", "lastIndexOf", "matches", "compareTo", "compareToIgnoreCase", "hashCode", "isInstance",
               "containsKey", "containsValue", "anyMatch", "allMatch", "noneMatch"}
_PLAIN_HOLDERS = {"Map", "HashMap", "LinkedHashMap", "TreeMap", "List", "ArrayList", "LinkedList", "Set", "HashSet",
                  "ProblemDetail", "StringBuilder", "StringBuffer", "ObjectNode", "ArrayNode", "JSONObject"}
_PROFILE_CALLS = {"acceptsProfiles", "matchesProfiles", "getActiveProfiles", "isProfileActive"}
_DEV_FLAG = re.compile(r"(?i)^(?:is|get)?_?(?:dev|development|debug)(?:_?(?:mode|enabled|profile|env))?$")


def _outside_production(ctx, body) -> bool:
    """The method may only run, or only answer this way, outside production: a dev-only @Profile, or a
    test of the active profile or of a dev/debug flag."""
    for a in list(body.t.annotations) + list(body.m.annotations):
        if _short(a.name) == "Profile" and "value" in a.args:
            names = ctx.model.index.string_values(a.args["value"], body.f, body.t)
            if names and not any(_profile_matches(n) for n in names):
                return True
    for n in sites.walk(body.m.body):
        if n.get("k") == "call" and n["name"] in _PROFILE_CALLS:
            return True
        if n.get("k") in ("if", "cond") and any(
                _DEV_FLAG.match(x.get("id") or x.get("name") or "")
                for x in sites.walk(n.get("c")) if x.get("k") in ("name", "field", "call")):
            return True
    return False


class _Exposure:
    """Where the details of one caught or handled exception go."""

    def __init__(self, ctx, body, name: str, writers: set, handler: bool, rest_like: bool):
        self.ctx, self.body = ctx, body
        self.names = {name}
        self.exception = name
        self.stack: set[str] = set()          # locals holding a stack trace
        self.weak: set[str] = set()           # objects that were handed the details and may not show them
        self.locals: set[str] = set()         # the local variables of the method
        self.writers = writers                # locals writing into the response
        self.handler, self.rest_like = handler, rest_like
        self.hits: list[tuple[int, str, bool, bool]] = []   # line, how, direct, stack trace

    def find_writers(self) -> None:
        for n in sites.walk(self.body.m.body):
            if n.get("k") == "local" and self._response_writer(n.get("init")):
                self.writers.add(n["name"])

    def _response(self, e) -> bool:
        ty = self.body.type_of(e)
        if ty is None:
            return _ident(e) in ("response", "resp", "res", "httpResponse", "servletResponse")
        return sites.simple(ty) in ("HttpServletResponse", "ServletResponse")

    def _response_writer(self, e) -> bool:
        if _kind(e) == "name":
            return e["id"] in self.writers
        if _kind(e) == "new":
            return any(self._response_writer(a) for a in e.get("args") or [])
        if _kind(e) == "call" and e["name"] in ("getWriter", "getOutputStream"):
            return self._response(e.get("obj"))
        if _kind(e) == "call" and e.get("obj") is not None and e["name"] in _WRITES:
            return self._response_writer(e["obj"])
        return False

    def _root(self, e) -> bool:
        while _kind(e) == "call" and e["name"] in _DETAILS:
            e = e.get("obj")
        return _kind(e) == "name" and e["id"] == self.exception

    def detail(self, e) -> tuple[bool, bool] | None:
        """(direct, is a stack trace) when `e` carries details of the exception. Not direct: it is an
        argument of a call or object that may not put it in the response."""
        todo = [(e, True)]
        best = None
        while todo:
            x, direct = todo.pop()
            k = _kind(x)
            hit = None
            if k == "name" and x["id"] in self.names:
                hit = (direct and x["id"] not in self.weak, x["id"] in self.stack)
            elif k == "call" and x["name"] in _DETAILS and x.get("obj") is not None and self._root(x["obj"]):
                hit = (direct, x["name"] == "getStackTrace")
            elif k == "call" and x["name"] in _TRACE_HELPERS and any(self._root(a) for a in x.get("args") or []):
                hit = (direct, "StackTrace" in x["name"])
            elif k == "call" and x["name"] in _PREDICATES:
                continue
            elif k == "bin":
                if x["op"] == "+":
                    todo += [(x["l"], direct), (x["r"], direct)]
            elif k == "cond":
                todo += [(x["a"], direct), (x["b"], direct)]
            elif k == "cast":
                todo.append((x["e"], direct))
            elif k in ("array", "newarray"):
                todo += [(i, direct) for i in x.get("items") or []]
            elif k == "call":
                obj = x.get("obj")
                owner = _ident(obj)
                kept = direct and ((owner, x["name"]) in _STATIC_PASS or x["name"] in _PASS_METHODS
                                   or x["name"] in _CONTAINERS and owner in ("Map", "List", "Set", "Arrays",
                                                                            "Collections")
                                   or x["name"] in _BUILDER_CALLS | {"put"} or self._builder(x))
                todo += [(a, kept) for a in x.get("args") or []]
                if obj is not None:
                    todo.append((obj, direct))
            elif k == "new":
                kept = direct and sites.simple(x.get("type")) in ("ResponseEntity", "HashMap", "LinkedHashMap")
                todo += [(a, kept) for a in x.get("args") or []]
            if hit and (best is None or hit > best):
                best = hit
        return best

    def _builder(self, call) -> bool:
        """A call on a response builder chain (`ResponseEntity.status(..).body(x)`)."""
        e = call
        while _kind(e) == "call":
            e = e.get("obj")
        return bool(e) and bool(_RESPONSE_WORDS.search(_ident(e) or sites.simple(self.body.type_of(e)) or ""))

    def add(self, line: int, how: str, got: tuple[bool, bool]) -> None:
        self.hits.append((line, how, got[0], got[1]))

    def statements(self, stmts: list) -> None:
        for n in sites.walk(stmts):
            k = n.get("k")
            line = n.get("line") or self.body.m.line
            if k in ("local", "assign"):
                value = n.get("init") if k == "local" else n.get("value")
                target = n.get("name") if k == "local" else _ident(n.get("target"))
                got = self.detail(value)
                holder = self._holder(n.get("target")) if k == "assign" else None
                if got and holder:
                    self._hand_over(holder, got, plain=False)
                elif target and got and (got[0] or _kind(value) != "new"):
                    self.names.add(target)
                    if got[1]:
                        self.stack.add(target)
            elif k == "call":
                self._call(n, line)
            elif k == "new" and sites.simple(n.get("type")) == "ResponseEntity":
                for a in (n.get("args") or [])[:1]:
                    got = self.detail(a)
                    if got:
                        self.add(line, "puts it in the response body", got)
            elif k == "return" and self.handler and n.get("e") is not None:
                got = self.detail(n["e"])
                # a `new ResponseEntity` is reported where it is made
                if got and not (_kind(n["e"]) == "new" and sites.simple(n["e"].get("type")) == "ResponseEntity"):
                    direct = got[0] and self.rest_like
                    self.add(line, "returns it", (direct, got[1]))

    def _holder(self, e) -> str | None:
        """The local object a field or getter chain starts from: `d` in `d.message`, `d.getErrors()`."""
        steps = 0
        while _kind(e) in ("field", "call") and e.get("obj") is not None:
            e, steps = e["obj"], steps + 1
        return e["id"] if steps and _kind(e) == "name" and e["id"] in self.locals else None

    def _hand_over(self, holder: str, got: tuple[bool, bool], plain: bool) -> None:
        """Sent later, the object takes the details with it. Unless it is a plain holder of a direct
        value, it may not show them."""
        if holder not in self.names and not (plain and got[0]):
            self.weak.add(holder)
        self.names.add(holder)
        if got[1]:
            self.stack.add(holder)

    def _call(self, n, line: int) -> None:
        name, args, obj = n["name"], n.get("args") or [], n.get("obj")
        if name == "printStackTrace" and obj is not None and self._root(obj) and args:
            target = args[0]
            if self._response_writer(target):
                self.add(line, "prints the stack trace into the response", (True, True))
                return
            for x in sites.walk(target):     # into a StringWriter that is sent later
                if x.get("k") == "name":
                    self.names.add(x["id"])
                    self.stack.add(x["id"])
            return
        hits = [g for g in map(self.detail, args) if g]
        if not hits:
            return
        got = max(hits)
        holder = obj["id"] if _kind(obj) == "name" and obj["id"] in self.locals else self._holder(obj)
        if holder and holder not in self.writers \
                and (name in ("put", "putIfAbsent", "append") or name.startswith(("set", "add", "with"))):
            self._hand_over(holder, got, plain=_kind(obj) == "name"
                            and sites.simple(self.body.type_of(obj)) in _PLAIN_HOLDERS)
        if name in _WRITES and obj is not None and self._response_writer(obj):
            self.add(line, "writes it to the response", (True, got[1]))
        elif name == "sendError" and self._response(obj):
            self.add(line, "sends it as the error message", (True, got[1]))
        elif name in _BUILDER_CALLS and self._builder(n):
            self.add(line, "puts it in the response body", got)
        elif name in ("addAttribute", "setAttribute", "addObject") and self.handler \
                and sites.simple(self.body.type_of(obj)) not in ("HttpSession",):
            self.add(line, "puts it in the page model", (False, got[1]))


def _regions(body, ctx):
    """(variable, type names, statements, inside a request handler) of every place an exception is in
    hand."""
    m = body.m
    mapper = m.name == "toResponse" and "ExceptionMapper" in ctx.supers(body.t) and m.params
    annotated = {"ExceptionHandler", "ServerExceptionMapper"} & _annotations(m)
    if mapper or annotated:
        named = [sites.simple(x.get("type")) for a in m.annotations if _short(a.name) in (
            "ExceptionHandler", "ServerExceptionMapper") for x in sites.walk(a.args) if x.get("k") == "class_lit"]
        for p in m.params:
            simple = sites.simple(p.type.split("<", 1)[0])
            if mapper or simple.endswith(("Exception", "Error", "Throwable")):
                yield p.name, named or [simple], m.body, True
    for _tried, c in _catches(body):
        yield c["name"], c["types"], c["body"], id(body) in ctx.handlers


def _exposed(ctx) -> list:
    model = ctx.model
    out, seen = [], set()
    for body in sites.bodies(model):
        m, t = body.m, body.t
        route = ctx.handlers.get(id(body))
        anns = _annotations(m) | _annotations(t)
        rest = bool({"ResponseBody", "RestController", "RestControllerAdvice"} & anns) \
            or bool(re.search(r"ResponseEntity|Response\b|^Map\b", m.return_type or "")) \
            or (route is not None and bool(route.meta.get("api_surface"))) \
            or "ExceptionMapper" in ctx.supers(t) or "ServerExceptionMapper" in anns
        writers = local_names = None
        for name, types, stmts, handler in _regions(body, ctx):
            if not name or not stmts:
                continue
            exposure = _Exposure(ctx, body, name, writers if writers is not None else set(), handler, rest)
            if writers is None:
                exposure.find_writers()
                writers = exposure.writers
                local_names = {n["name"] for n in sites.walk(m.body) if n.get("k") == "local" and "name" in n}
            exposure.locals = local_names
            exposure.statements(stmts)
            if not exposure.hits:
                continue
            simple = [x.split("<", 1)[0] for x in types]
            own = [x for x in simple if x in _VALIDATION or model.index.resolve_type(x, body.f) is not None]
            by_design = bool(simple) and len(own) == len(simple)
            hits = [h for h in exposure.hits if h[3] or not by_design]
            if not hits:
                continue
            line, how, direct, trace = max(hits, key=lambda h: (h[2] and (h[3] or bool(set(simple) & _TECHNICAL)),
                                                               -h[0]))
            certain = direct and (trace or bool(set(simple) & _TECHNICAL))
            hidden = certain and _outside_production(ctx, body)
            certain = certain and not hidden
            if (body.f.path, line) in seen:
                continue
            seen.add((body.f.path, line))
            more = "" if certain else (" It may only happen outside production; check which profiles and "
                                       "flags production runs with." if hidden else
                                       " Check what this message can contain and that it reaches the client.")
            out.append(java_finding(
                "JAVA-ERR-002", "medium", "Exception details returned to the client",
                f"{t.name}.{m.name} takes {'the stack trace' if trace else 'details'} of "
                f"{'/'.join(simple) or 'an exception'} and {how}. Internal messages can name classes, queries and "
                f"paths. Return a fixed message and log the exception.{more}",
                body.f.path, line, route=route, confidence=None if certain else "REVIEW"))
    return out


# setting -> (values that always expose, values that expose on request, severity, what the client gets)
_ERROR_SETTINGS = (
    ("server.error.include-stacktrace", ("always",), ("onparam", "ontraceparam"), "medium", "the stack trace"),
    ("server.error.include-message", ("always",), ("onparam",), "low", "exception messages"),
    ("server.error.include-exception", ("true",), (), "low", "the exception class name"),
    ("server.error.include-binding-errors", (), ("always", "onparam"), "low", "binding error details"),
)


def _error_settings(ctx) -> list:
    model = ctx.model
    out, seen = [], set()
    for module in model.modules:
        config = model.config_for(posixpath.join(module.dir, "x") if module.dir else "x")
        for key, always, asked, severity, what in _ERROR_SETTINGS:
            got = config.get(key)
            if got is None or (got.file, got.line) in seen:
                continue
            value = got.value.strip().lower().replace("_", "").replace("-", "")
            unresolved = "${" in got.value
            if unresolved:
                default = got.value.rsplit(":", 1)[-1].rstrip("} ").lower().replace("_", "").replace("-", "")
                if default not in always + asked:
                    continue
            elif value not in always + asked:
                continue
            seen.add((got.file, got.line))
            certain = not unresolved and value in always
            more = "" if certain else (" A request parameter or the environment decides it; check that "
                                       "clients cannot get it in production.")
            out.append(java_finding(
                "JAVA-ERR-002", severity, "Error responses include internal details",
                f"{key}={got.value} sends {what} to clients in production.{more}",
                got.file, got.line, confidence=None if certain else "REVIEW"))
    return out


# ------------------------------------------------------------------ ERR-003

_CHECK_NAME = re.compile(r"^(?:has|can|check|verify|validate|authori[sz]e|authenticate|allow|permit|"
                         r"is(?:Valid|Auth|Allowed|Permitted|Granted|Owner|Admin|Member|Safe|Trusted))")
_NEGATIVE_NAME = re.compile(r"Expired|Revoked|Black|Lock|Denied|Invalid|Forbidden|Anonymous|Blocked|Restricted|"
                            r"Disabled|Required|Requires|Need|Skip|Exclude|Ignore|Public|White")
_STRONG_NAME = re.compile(r"Permission|Access|Token|Auth|Role|Jwt|JWT|Signature|Password|Credential|Otp|Captcha|"
                          r"Csrf|Session|Owner|Login|SSRF|Ssrf|Safe|Redirect|Origin|Refer|Cors|Sign")
_CHECK_CALL = re.compile(r"(?i)check|verif|valid|auth|permi|allow|token|parse|decode|role|access|secur|sign|claim|"
                         r"session|login|grant|owner|^has|^can[A-Z]|admin|decrypt")
_SECURITY_EXCEPTION = re.compile(r"(?i)jwt|auth|security|access|token|signature|parse|verif|credential|permission|"
                                 r"IllegalArgument|claim")
_GRANTED = {"ACCESS_GRANTED", "GRANTED", "ALLOW", "ALLOWED", "PERMIT"}
_BOOLEAN = ("boolean", "Boolean")
# a call that looks at a credential or a right; `parse`, `session` and `check` alone do not
_CREDENTIAL = re.compile(r"(?i)verif|auth(?!or(?!i[sz]))|token|jwt|permi|credential|password|signature|api_?key|"
                         r"role|access|grant|owner|claim|log(?:ged)?in|admin|csrf|captcha|otp")
_SPEL_BEAN = re.compile(r"(!\s*)?@(\w+)\.(\w+)\s*\(")
_STEREOTYPES = {"Component", "Service", "Repository", "Controller", "RestController", "Configuration", "Named"}


_ANONYMOUS = "AnonymousAuthenticationToken"


def _grants(e) -> bool:
    k = _kind(e)
    if k == "lit":
        return e.get("v") is True
    if k in ("name", "field"):
        return _ident(e) in _GRANTED
    if k == "cond":
        return _grants(e["a"]) and _grants(e["b"])
    if k == "new":
        kind = sites.simple(e.get("type"))
        args = e.get("args") or []
        if kind in ("AuthorizationDecision", "AuthorizationResult"):
            return bool(args) and sites.literal(args[0]) is True
        return kind.endswith("AuthenticationToken") and kind != _ANONYMOUS and len(args) >= 3
    if k == "call" and e["name"] in ("just",) and e.get("args"):
        return _grants(e["args"][0])
    return False


def _refusal(n: dict) -> bool:
    """A statement or call that turns the request away."""
    if n.get("k") == "throw" or n.get("k") == "call" and n["name"] in ("sendError", "abortWith"):
        return True
    if n.get("k") == "call" and n["name"] in ("setStatus", "setStatusCode") and n.get("args"):
        a = n["args"][0]
        return sites.literal(a) in (401, 403) \
            or _ident(a) in ("SC_UNAUTHORIZED", "SC_FORBIDDEN", "UNAUTHORIZED", "FORBIDDEN")
    return False


def _denies_here(node, returns: bool = True) -> bool:
    """The statements refuse or leave: they throw, send an error or (with `returns`) return."""
    return any(_refusal(n) or returns and n.get("k") == "return"
               or n.get("k") == "call" and n["name"] == "sendRedirect" for n in sites.walk(node))


def _passes_on(node, chains: set) -> bool:
    """The statements hand the request to the next filter."""
    return any(n.get("k") == "call" and (n["name"] == "doFilter"
                                         or n["name"] == "filter" and _ident(n.get("obj")) in chains)
               for n in sites.walk(node))


def _after(stmts: list, wanted) -> dict[int, bool]:
    """id(try statement) -> whether something that runs after it satisfies `wanted`. One pass."""
    out: dict[int, bool] = {}
    todo = [(stmts, False)]
    while todo:
        items, later = todo.pop()
        for s in reversed(items):
            if isinstance(s, dict):
                if s.get("k") == "try":
                    out[id(s)] = later
                for v in s.values():
                    if isinstance(v, (dict, list)):
                        todo.append((v if isinstance(v, list) else [v], later))
            later = later or wanted(s)
    return out


def _preauthorize_guards(model) -> set[tuple[int, str]]:
    """(id(type), method name) of the bean methods a security expression calls: `@bean.method(..)`.
    A negated use is left out: there, `true` refuses."""
    beans: dict[str, list] = {}
    uses: set[tuple[str, str]] = set()
    for f in model.files:
        for t in iter_types(f):
            for a in t.annotations:
                if _short(a.name) in _STEREOTYPES:
                    named = model.index.string_values(a.args["value"], f, t) if "value" in a.args else None
                    default = t.name if t.name[:2].isupper() else t.name[:1].lower() + t.name[1:]
                    beans.setdefault(named[0] if named else default, []).append(t)
            for m in t.methods:
                if "Bean" in _annotations(m) and m.return_type:
                    target = model.index.resolve_type(m.return_type.split("<", 1)[0], f)
                    if target is not None:
                        beans.setdefault(m.name, []).append(target)
            for a in list(t.annotations) + [a for m in t.methods for a in m.annotations]:
                if _short(a.name) in ("PreAuthorize", "PostAuthorize", "PreFilter", "PostFilter") \
                        and "value" in a.args:
                    for text in model.index.string_values(a.args["value"], f, t) or ():
                        uses.update((bean, name) for no, bean, name in _SPEL_BEAN.findall(text) if not no)
    return {(id(t), name) for bean, name in uses for t in beans.get(bean, ())}


def _guard_method(ctx, body) -> tuple[str, bool] | None:
    """(kind, proven) when the method decides whether a request may go on."""
    m, t = body.m, body.t
    if m.name.startswith("<"):
        return None
    supers = ctx.supers(t)
    params = " ".join(p.type for p in m.params)
    if m.name in ("doFilter", "doFilterInternal", "filter") and (
            supers & _FILTERS or "FilterChain" in params or "ContainerRequestContext" in params):
        return "filter", True
    if m.name == "preHandle" and supers & _INTERCEPTORS:
        return "interceptor", True
    if (id(t), m.name) in ctx.preauthorize:
        return "check", True
    if m.name == "hasPermission" and "PermissionEvaluator" in supers \
            or m.name in ("check", "authorize") and supers & {"AuthorizationManager", "ReactiveAuthorizationManager"} \
            or m.name == "vote" and "AccessDecisionVoter" in supers \
            or m.name == "authenticate" and supers & {"AuthenticationProvider", "AuthenticationManager"}:
        return "check", True
    if m.return_type not in _BOOLEAN or not _CHECK_NAME.match(m.name) or _NEGATIVE_NAME.search(m.name):
        return None
    # a name alone says what the method may be for, never that a request depends on it
    if _SECURITY_NAME.search(t.name) or "Access" in t.name or "Role" in t.name or _STRONG_NAME.search(m.name):
        return "check", False
    return None


def _credential_call(node) -> bool:
    return any(n.get("k") in ("call", "new") and _CREDENTIAL.search(n.get("name") or n.get("type") or "")
               for n in sites.walk(node))


def _can_refuse(stmts: list, catches: list) -> bool:
    """Outside its catch blocks an interceptor can say no: a refusal, or a return that is not `true`."""
    skip = {id(x) for _t, c in catches for x in sites.walk(c["body"])}
    return any(id(n) not in skip and _turns_away(n) for n in sites.walk(stmts))


def _turns_away(n: dict) -> bool:
    """A refusal, or a return that is not `true`."""
    return _refusal(n) or n.get("k") == "return" and n.get("e") is not None and sites.literal(n["e"]) is not True


def _fail_open(ctx, reported: set) -> list:
    out = []
    ctx.preauthorize = _preauthorize_guards(ctx.model)
    for body in sites.bodies(ctx.model):
        found = list(_catches(body))
        if not found:
            continue
        got = _guard_method(ctx, body)
        if got is None:
            continue
        kind, proven = got
        m, t = body.m, body.t
        calls = _call_names(m.body)
        chains = {p.name for p in m.params if p.type.split("<", 1)[0].endswith("Chain")}
        # a JAX-RS request filter has no chain: the request goes on unless it is aborted
        container = not chains and len(m.params) == 1 and m.params[0].type.endswith("ContainerRequestContext")
        refuses = kind == "filter" and _denies_here_outside(m.body, found)
        can_refuse = kind == "interceptor" and _can_refuse(m.body, found)
        grants_after = _after(m.body, lambda s: any(n.get("k") == "return" and _grants(n.get("e"))
                                                    for n in sites.walk(s)))
        passes_after = _after(m.body, lambda s: _passes_on(s, chains)) if kind == "filter" else {}
        turns_away = kind == "interceptor" and any(
            _turns_away(n) or n.get("k") == "call" and n["name"] == "sendRedirect" for n in sites.walk(m.body))
        for tried, c in found:
            stmts = c["body"]
            granting = next((n for n in sites.walk(stmts) if n.get("k") == "return" and _grants(n.get("e"))), None)
            tries = tried.get("body") or []
            checks = any(n.get("k") == "throw" or n.get("k") == "return" and sites.literal(n.get("e")) is False
                         or n.get("k") in ("call", "new") and _CHECK_CALL.search(n.get("name") or n.get("type") or "")
                         for n in sites.walk(tries))
            credential = _credential_call(tries)
            if kind == "interceptor" and not turns_away and not credential:
                continue        # it lets every request through anyway: no access check
            why = None
            certain = False
            line = c.get("line") or tried.get("line") or m.line
            if granting is not None:
                broad = any(x in _BROAD or _SECURITY_EXCEPTION.search(x) for x in c["types"])
                if kind == "interceptor":
                    certain = can_refuse and credential and broad
                else:
                    certain = proven and checks and broad
                line = granting.get("line") or line
                why = "the catch grants access"
            elif any(n.get("k") == "return" and _kind(n.get("e")) == "new"
                     and sites.simple(n["e"].get("type")) == _ANONYMOUS for n in sites.walk(stmts)):
                why = "the catch returns an anonymous authentication"
            elif kind == "filter":
                if _denies_here(stmts, returns=False):
                    continue
                if _passes_on(stmts, chains):
                    passes = True
                elif any(n.get("k") == "return" for n in sites.walk(stmts)):
                    passes = container
                else:
                    passes = container or passes_after.get(id(tried), False)
                if passes and "setAuthentication" not in calls and (checks if refuses else credential):
                    why = "after the catch the request goes on" + (
                        ", although this filter refuses requests elsewhere" if refuses else "")
            elif _denies_here(stmts):
                continue
            elif any(n.get("k") == "assign" and sites.literal(n.get("value")) is True for n in sites.walk(stmts)):
                why = "the catch sets the result to true"
            elif checks and grants_after.get(id(tried), False):
                why = "after the catch the method goes on and grants access"
            if why is None:
                continue
            reported.add(id(c))
            more = "" if certain else " Check that a failed check cannot end in access."
            out.append(java_finding(
                "JAVA-ERR-003", "high" if certain else "medium", "Access check fails open",
                f"In {t.name}.{m.name} an exception during the check does not refuse the request: {why}.{more}",
                body.f.path, line, confidence=None if certain else "REVIEW"))
    return out


def _denies_here_outside(stmts: list, catches: list) -> bool:
    """The method refuses requests somewhere that is not a catch block."""
    skip = {id(x) for _t, c in catches for x in sites.walk(c["body"])}
    return any(id(n) not in skip and _refusal(n) for n in sites.walk(stmts))


# ------------------------------------------------------------------ ERR-004

_HANDLER_TYPES = {"ExceptionMapper", "ErrorController", "ErrorWebExceptionHandler", "WebExceptionHandler",
                  "HandlerExceptionResolver", "ResponseEntityExceptionHandler", "AbstractErrorController",
                  "ErrorAttributes", "DefaultErrorAttributes"}


def _no_global_handler(ctx, routes) -> list:
    model = ctx.model
    covered: set[str] = set()
    for f in model.files:
        for t in iter_types(f):
            if {"ControllerAdvice", "RestControllerAdvice", "ExceptionMapper"} & _annotations(t) \
                    or ctx.supers(t) & _HANDLER_TYPES \
                    or any("ServerExceptionMapper" in _annotations(m) for m in t.methods):
                covered.add(_module_dir(model, f.path))
    for rel in model.all_files:
        if posixpath.basename(rel) == "web.xml" and "<error-page" in read_text_safe(model.root / rel):
            covered.add(_module_dir(model, rel))
    # a handler covers every application that ships it: the module and everything it depends on
    artifacts = {m.artifact_id: m.dir for m in model.modules if m.artifact_id}
    deps = {m.dir: set(m.project_deps + m.uncertain_project_deps)
            | {artifacts[d[1]] for d in m.effective_dependencies + m.uncertain_dependencies if d[1] in artifacts}
            for m in model.modules}
    shipped = []
    for start in deps:
        seen, todo = {start}, [start]
        while todo:
            for dep in deps.get(todo.pop(), ()):
                if dep not in seen:
                    seen.add(dep)
                    todo.append(dep)
        if seen & covered:
            shipped.append(seen)
    first: dict[str, object] = {}
    for r in sorted(routes, key=lambda r: (r.file, r.line, r.path)):
        if r.meta.get("api_surface") and r.file.endswith((".java", ".kt")):
            first.setdefault(_module_dir(model, r.file), r)
    out = []
    for module, r in sorted(first.items()):
        if module in covered or any(module in s for s in shipped):
            continue
        if model.config_for(r.file).keys("server.error"):
            continue
        out.append(java_finding(
            "JAVA-ERR-004", "low", "API has no global exception handler",
            "No @ControllerAdvice, ExceptionMapper, error page or server.error setting was found for this API, "
            "so unexpected errors get the framework's default response. Check whether a library adds one, or "
            "add a handler that returns a fixed message.",
            r.file, r.line, confidence="REVIEW"))
    return out


# ------------------------------------------------------------------ entry

def check(model, routes) -> list:
    ctx = _Context(model, routes)
    secrets = _sensitive_logs(ctx)
    opened: set[int] = set()
    fail_open = _fail_open(ctx, opened)
    proven = {(f.file, f.line) for f in secrets if f.confidence is None}
    return (_log_injection(ctx, proven) + secrets + _unlogged_failures(ctx)
            + _lookups(ctx) + _swallowed(ctx, opened) + _exposed(ctx) + _error_settings(ctx) + fail_open
            + _no_global_handler(ctx, routes))
