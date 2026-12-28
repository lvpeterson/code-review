"""Can a guard (filter, interceptor, voter or similar) ever deny a request?

`may_deny` is claimed only for a plain denial written in the guard itself, `never_denies` only when
every path passes and everything on the way is on a short list of forms. All else is `unknown`.
An authorization manager, voter, boolean or bean check, or permission evaluator may deny only when
every way it can grant passes a test of identity or rights from a short list (role or authority,
anonymous rejection, servlet principal, ownership), or cannot grant at all.
The walk is path-insensitive: both branches of a condition are possible unless it is a constant."""
from __future__ import annotations

import operator
import re
from collections import Counter
from dataclasses import dataclass
from typing import NamedTuple

from checks.javaengine.ir import FileIR, Method, TypeDecl, iter_types, overlaps

NEVER, MAY, UNKNOWN = "never_denies", "may_deny", "unknown"
_PASS, _DENY, _UNK = "pass", "deny", "unknown"
_MAX_CALL_DEPTH = 3
_MAX_STATES = 8
_MAX_DEPTH = 200         # nested expressions or statements
_MAX_NESTING = 6         # loops and `try` inside one another: each level is walked more than once
_MAX_PENDING = 8         # ways out that each walk a `finally` again


@dataclass
class Guard:
    kind: str
    name: str
    qualified: str
    method: str
    file: str
    line: int
    verdict: str
    auth_related: bool
    populates_context: bool
    reason: str
    server: bool = False      # a Quarkus `@ServerRequestFilter` method


class _State(NamedTuple):
    passed: bool = False     # the request was already handed on
    flagged: bool = False    # an error status or redirect was written
    escaped: bool = False    # something else may hand the request on, or end it
    half: bool = False       # an earlier condition passed on one side only


class _Out(NamedTuple):
    kind: str                # ret, end, throw, deny, risk, unk
    state: _State
    reason: str
    expr: dict | None = None


_KIND_TYPES = {
    "servlet_filter": ("Filter", "OncePerRequestFilter", "GenericFilterBean", "HttpFilter"),
    "web_filter": ("WebFilter",),
    "interceptor": ("HandlerInterceptor", "AsyncHandlerInterceptor", "HandlerInterceptorAdapter"),
    "jaxrs_filter": ("ContainerRequestFilter",),
    "authorization_manager": ("AuthorizationManager", "ReactiveAuthorizationManager"),
    "voter": ("AccessDecisionVoter",),
    "permission_evaluator": ("PermissionEvaluator",),
}
# method name -> accepted parameter counts
_KIND_METHODS = {
    "servlet_filter": (("doFilterInternal", (3,)), ("doFilter", (3,))),
    "web_filter": (("filter", (2,)),),
    "interceptor": (("preHandle", (3,)),),
    "jaxrs_filter": (("filter", (1,)),),
    "authorization_manager": (("authorize", (2,)), ("check", (2,))),
    "voter": (("vote", (3,)),),
    "permission_evaluator": (("hasPermission", (3, 4)),),
}
_ANON_KINDS = ("authorization_manager", "voter", "permission_evaluator", "boolean")
# JDK throwables whose place in the hierarchy is relied on: name -> superclass.
_JDK_THROWABLES = {
    "Throwable": None, "Exception": "Throwable", "Error": "Throwable",
    "RuntimeException": "Exception", "IOException": "Exception", "SQLException": "Exception",
    "InterruptedException": "Exception", "ReflectiveOperationException": "Exception",
    "GeneralSecurityException": "Exception", "ClassNotFoundException": "ReflectiveOperationException",
    "FileNotFoundException": "IOException", "UncheckedIOException": "RuntimeException",
    "IllegalArgumentException": "RuntimeException", "IllegalStateException": "RuntimeException",
    "NullPointerException": "RuntimeException", "SecurityException": "RuntimeException",
    "UnsupportedOperationException": "RuntimeException", "ArithmeticException": "RuntimeException",
    "ClassCastException": "RuntimeException", "IndexOutOfBoundsException": "RuntimeException",
    "ConcurrentModificationException": "RuntimeException",
    "NumberFormatException": "IllegalArgumentException", "AssertionError": "Error",
}
_COMPARE = {"==": operator.eq, "!=": operator.ne, "<": operator.lt, ">": operator.gt,
            "<=": operator.le, ">=": operator.ge}
_CHAIN_CALL = {"servlet_filter": ("doFilter", 2), "web_filter": ("filter", 1)}
_CHAIN_POSITION = {"servlet_filter": 2, "web_filter": 1}

_AUTH_RE = re.compile(r"(?i)auth|token|jwt|login|session|principal|permission|role|credential"
                      r"|api[-_]?key|secur")

_INT_RE = re.compile(r"(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)([lL]?)")

_ROLE_CALLS = ("hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority")
_RESOLVERS = ("AuthenticationTrustResolver", "AuthenticationTrustResolverImpl")
_REQUESTS = ("request", "servlet", "ctx")     # values that come with the call, identity apart
# The caller's own object, a header, cookie, session or request-attribute value, and whatever is
# read from one of them, is never the request side of a comparison.
_BARRED = "barred"
_CALLER_TYPES = ("Authentication", "Token", "Principal", "UserDetails", "SecurityContext", "Jwt",
                 "OidcUser", "OAuth2User", "DecodedJWT", "Claims", "HttpSession", "WebSession", "HttpHeaders", "Cookie")
_BARRED_ANNOTATIONS = frozenset((
    "AuthenticationPrincipal", "CurrentUser", "CurrentSecurityContext", "RequestHeader",
    "SessionAttribute", "SessionAttributes", "RequestAttribute", "CookieValue", "HeaderParam",
    "CookieParam"))
# calls that read one of those values, on whatever receiver
_BARRED_CALL = re.compile(r"Header|Cookie|Session|Attribute")

# Names a value may use without the repo declaring them, and only before a `.`.
_JDK_QUALIFIERS = ("Objects", "String", "Boolean", "Optional", "Collections", "Map", "List", "Set",
                   "Arrays", "Math")
_FRAMEWORK_QUALIFIERS = ("SecurityContextHolder", "Authentication", "AuthorizationDecision",
                         "AccessDecisionVoter", "Mono", "HandlerMethod")
_VOTES = ("ACCESS_GRANTED", "ACCESS_DENIED", "ACCESS_ABSTAIN")

# Request and response accessors that do not deny. Only honoured on a chain rooted at a web object.
_WEB_TYPES = ("HttpServletRequest", "ServletRequest", "HttpServletResponse", "ServletResponse",
              "ContainerRequestContext", "ContainerResponseContext", "ServerWebExchange",
              "ServerHttpRequest", "ServerHttpResponse", "RequestAuthorizationContext", "Cookie")
_READERS = frozenset((
    "getHeader", "getHeaders", "getHeaderNames", "getHeaderString", "getParameter",
    "getParameterMap", "getRequestURI", "getRequestURL", "getServletPath", "getPathInfo",
    "getContextPath", "getQueryString", "getMethod", "getCookies", "getAttribute",
    "getAttributes", "setAttribute", "getSession", "getRemoteAddr", "getRemoteUser",
    "getUserPrincipal", "getDispatcherType", "getContentType", "getLocale", "getFirst", "getPath",
    "value", "pathWithinApplication", "getURI", "getRequest", "getResponse", "getUriInfo",
    "getProperty", "setProperty", "getSecurityContext", "setSecurityContext", "getName",
    "getValue", "get"))
_WRITERS = frozenset((
    "getWriter", "getOutputStream", "write", "print", "println", "flush", "setContentType",
    "setHeader", "addHeader", "setCharacterEncoding", "setContentLength", "addCookie",
    "isCommitted", "getStatus", "getHeaders", "set", "add", "getResponse", "setStatus",
    "setStatusCode", "setComplete", "writeWith", "bufferFactory", "wrap"))
_STRING_READERS = frozenset((
    "equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "isEmpty", "isBlank",
    "trim", "toLowerCase", "toUpperCase", "length", "hashCode"))
_STRING_TESTS = frozenset(("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains",
                           "isEmpty", "isBlank"))
_OPTIONAL_READERS = frozenset(("isPresent", "isEmpty", "orElse"))
_AUTH_READERS = frozenset(("getName", "getPrincipal", "getAuthorities", "getCredentials",
                           "getDetails", "isAuthenticated"))
_CONTEXT_STATICS = frozenset(("getContext", "clearContext", "createEmptyContext", "setContext",
                              "getDeferredContext"))
_CONTEXT_CALLS = frozenset(("getAuthentication", "setAuthentication"))
_STATICS = {
    "MDC": None,  # every method
    "System": ("currentTimeMillis", "nanoTime"),
    "Objects": ("equals", "nonNull", "isNull", "hash", "toString", "hashCode"),
    "Optional": ("ofNullable", "empty"),
    "List": ("of",), "Set": ("of",),
    "Collections": ("emptyList", "emptySet", "emptyMap"),
    "Mono": ("just", "empty", "error"),
    "ReactiveSecurityContextHolder": ("withAuthentication", "withSecurityContext"),
}
_SAFE_NEW = frozenset((
    "UsernamePasswordAuthenticationToken", "AnonymousAuthenticationToken", "SimpleGrantedAuthority",
    "WebAuthenticationDetailsSource", "AuthorizationDecision", "ArrayList", "HashMap", "HashSet",
    "StringBuilder", "Object", "ContentCachingRequestWrapper", "ContentCachingResponseWrapper",
    "HttpServletRequestWrapper", "HttpServletResponseWrapper"))
# Reactor operators that run the upstream chain.filter(...) no matter what.
_OPERATORS = frozenset((
    "then", "thenEmpty", "contextWrite", "subscriberContext", "doOnSuccess", "doOnError",
    "doFinally", "doOnNext", "doOnTerminate", "doAfterTerminate", "onErrorResume", "onErrorMap",
    "log", "name", "tag", "tap", "checkpoint", "publishOn", "subscribeOn"))
_PLAIN_ANNOTATIONS = frozenset(("Override", "Deprecated", "SuppressWarnings", "Nullable",
                                "NonNull", "Nonnull", "SafeVarargs"))
_SECURITY_ANNOTATIONS = frozenset(("PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed",
                                   "DenyAll", "PreFilter", "PostFilter"))


# ---------------------------------------------------------------- IR helpers

def _walk(node):
    """Every dict below `node`, in source order. A lambda body is visited through the lambda."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def _values(body):
    """Every condition, returned value and value kept for later, outside lambda bodies."""
    keys = {"if": "c", "while": "c", "do": "c", "for": "c", "switch": "e", "return": "e",
            "yield": "e", "local": "init", "assign": "value", "foreach": "iter"}
    stack = [body]
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(reversed(n))
        elif isinstance(n, dict) and n.get("k") != "lambda":
            key = keys.get(n.get("k"))
            if key is not None and n.get(key) is not None:
                yield n[key]
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))


def _own(node):
    """Every dict below `node` that is not inside a lambda."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(reversed(n))
        elif isinstance(n, dict) and n.get("k") != "lambda":
            yield n
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))


def _case_values(case: dict) -> list:
    body = case.get("body")
    return [case.get("guard")] + (list(_values(body)) if isinstance(body, list) else [body])


def _dotted(e) -> str | None:
    if _name(e) is not None:
        return e["id"]
    if isinstance(e, dict) and e.get("k") == "field":
        base = _dotted(e.get("obj"))
        return f"{base}.{e['name']}" if base else None
    return None


def _strip(ty: str | None) -> str:
    return (ty or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip().rsplit(".", 1)[-1]


def _name(e) -> str | None:
    return e.get("id") if isinstance(e, dict) and e.get("k") == "name" else None


def _lit(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "lit"


def _int(e: dict) -> int | None:
    """The value of an integer literal, or None when it is not exactly known."""
    m = _INT_RE.fullmatch(str(e.get("text", "")).replace("_", ""))
    if m is None:
        return None
    digits, bits = m.group(1), 64 if m.group(2) else 32
    base = {"x": 16, "b": 2}.get(digits[1:2].lower(), 8 if digits.startswith("0") else 10)
    value = int(digits[2:] if base in (2, 16) else digits, base)
    if base == 10:       # a decimal literal has no sign bit
        return value if value < 2 ** (bits - 1) else None
    if value >= 2 ** bits:
        return None
    return value - 2 ** bits if value >= 2 ** (bits - 1) else value


def _same(a, b) -> bool:
    """Whether two expressions are written alike, lines apart."""
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(k == "line" or _same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(map(_same, a, b))
    return a == b


class _TooDeep(Exception):
    """The method is too large or too deeply nested to walk."""


def _memo(fn):
    """Cache a fact about the class being walked for the whole analysis."""
    def wrapper(self, *args):
        key = (fn.__name__, id(self.t), id(self.owner), id(self.m),
               *(a if isinstance(a, str) else id(a) for a in args))
        if key not in self.memo:
            self.memo[key] = fn(self, *args)
        return self.memo[key]
    return wrapper


def _capped(fn):
    def wrapper(self, *args):
        self.level += 1
        try:
            if self.level > _MAX_DEPTH:
                raise _TooDeep
            return fn(self, *args)
        finally:
            self.level -= 1
    return wrapper


# ---------------------------------------------------------------- one method

class _Method:
    """The walk of one method body as a guard of one kind (or as a helper it calls)."""

    def __init__(self, model, f: FileIR, t: TypeDecl, owner: TypeDecl, m: Method, kind: str,
                 body: list | None, params: list[tuple[str, str]], depth: int, stack: frozenset,
                 anon: bool, saw: list, doubt: list, memo: dict) -> None:
        self.model, self.index = model, model.index
        self.f, self.t, self.owner, self.m, self.kind = f, t, owner, m, kind
        self.body, self.depth, self.stack = body, depth, stack
        self.anon, self.saw, self.doubt = anon, saw, doubt
        self.memo = memo                    # helper walks and facts, shared by the whole analysis
        self.consts: dict[int, bool | None] = {}
        self.roles: dict[str, str | None] = {}   # what each parameter holds, for identity tests
        self.kinds: dict = {}
        self.tested: dict = {}
        self.truths: dict[int, str] = {}
        self.level = self.nesting = 0
        self.out: list[_Out] = []
        self.jumped: list[_State] = []      # states at `break` and `continue`
        self.params = dict(params)
        self.locals: dict[str, str] = {}
        self.assigned: dict[str, list] = {}
        declared: list[str] = []
        self.declared_at: dict[str, int] = {}
        for d in _walk(body or []):
            k = d.get("k")
            if k == "local":
                self.declared_at.setdefault(d["name"], d.get("line") or 0)
            names: list = []
            if k == "local":
                names = [d["name"]]
                self.locals[d["name"]] = _strip(d.get("type"))
                self.assigned.setdefault(d["name"], []).append(d.get("init"))
            elif k in ("foreach", "instanceof"):
                names = [d.get("name")] if k == "foreach" else \
                    [b[1] for b in d.get("binds") or []] or [d.get("bind")]
                for n in filter(None, names):
                    self.assigned.setdefault(n, []).extend([None, None])
            elif k is None and "types" in d and "body" in d:
                names = [d.get("name")]                              # a catch parameter
            elif k == "assign" and _name(d.get("target")):
                self.assigned.setdefault(d["target"]["id"], []).append(
                    d.get("value") if d.get("op") == "=" else None)
            declared += [n for n in names if n]
        self.declared = frozenset(declared)
        self.ambiguous = self._ambiguous(declared)
        self.chain = None
        if kind in _CHAIN_CALL:
            typed = [n for n, ty in params if ty.endswith("FilterChain")]
            pos = _CHAIN_POSITION[kind]
            self.chain = typed[0] if typed else (params[pos][0] if len(params) > pos else None)
        self.ctx = params[0][0] if kind == "jaxrs_filter" and params else None
        self.web = {n for n, ty in params if ty in _WEB_TYPES or (not ty and kind != "boolean")}
        # Names through which the request can be ended or handed on.
        self.sensitive = {n for n, ty in params
                          if "Response" in ty or ty.endswith("FilterChain")
                          or ty in ("ContainerRequestContext", "ServerWebExchange")}
        self.sensitive |= {self.chain} if self.chain else set()
        if kind in ("servlet_filter", "interceptor") and len(params) > 1 and not params[1][1]:
            self.sensitive.add(params[1][0])
        for name, inits in self.assigned.items():
            for init in inits:
                if name not in self.ambiguous and self._web_rooted(init):
                    self.web.add(name)
                if self._alias_of_sensitive(init):
                    self.sensitive.add(name)

    # -- names -----------------------------------------------------------

    def _ambiguous(self, declared: list[str]) -> frozenset:
        """Local names whose meaning at a use is not certain: locals have no scope here."""
        if not declared:
            return frozenset()
        top = {s.get("name") for s in self.body if s.get("k") == "local"}
        outside = self._external()
        counts = Counter(declared)
        return frozenset(
            n for n in declared
            if counts[n] > 1 or self._field(n) is not None
            or self.index._lookup_var(n, self.f, self.t, None)[0] is not None
            or (outside and n not in top))

    @_memo
    def _external(self) -> bool:
        """Whether a name could come from somewhere the repo does not have."""
        if self.f.static_imports:
            return True
        known = {n for names in _KIND_TYPES.values() for n in names}
        for t in [self.t, self.owner]:
            for scope in self.index._enclosing(t):
                for c in [scope] + self.index.supertypes(scope):
                    cf = self.index.file_of(c)
                    if any(_strip(n) not in known and self.index.resolve_type(n, cf) is None
                           for n in list(c.extends) + list(c.implements)):
                        return True
        return False

    def _written(self, name: str, declaring: TypeDecl) -> bool:
        """Whether any method or constructor around the guard assigns the field."""
        return name in self._writes(declaring)

    def _writes(self, declaring: TypeDecl) -> frozenset:
        """Every name assigned in the classes around the guard, their nested ones included."""
        key = ("writes", id(declaring), id(self.t), id(self.owner))
        if key not in self.memo:
            family = [declaring, self.t, self.owner] + self.index.supertypes(self.t)
            todo = [self.index._enclosing(c)[-1] for c in family] + family
            seen: dict[int, TypeDecl] = {}
            while todo:
                c = todo.pop()
                if id(c) not in seen:
                    seen[id(c)] = c
                    todo += c.inner
            names: set = set()
            for d in _walk([x.body for c in seen.values() for x in c.methods]):
                if d.get("k") == "assign":
                    target = d.get("target") or {}
                    names.update(filter(None, (target.get("id"), target.get("name"))))
            self.memo[key] = frozenset(names)
        return self.memo[key]

    def _value_names(self):
        """Every name read by a condition, a returned value or a value kept for later."""
        keys = {"if": "c", "while": "c", "do": "c", "for": "c", "cond": "c", "switch": "e",
                "return": "e", "yield": "e", "local": "init", "assign": "value"}
        for d in _walk(self.body):
            key = keys.get(d.get("k"))
            if key is not None:
                for x in _walk(d.get(key)):
                    if x.get("k") == "name":
                        yield x["id"]

    # -- what an expression is -------------------------------------------

    def _alias_of_sensitive(self, e) -> bool:
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "name":
            return e["id"] in self.sensitive
        if k == "cast":
            return self._alias_of_sensitive(e.get("e"))
        if k == "call" and e.get("name") in ("getResponse", "getWriter", "getOutputStream"):
            return self._alias_of_sensitive(e.get("obj"))
        return False

    def _web_rooted(self, e) -> bool:
        while isinstance(e, dict):
            k = e.get("k")
            if k == "name":
                return e["id"] in self.web
            if k == "cast" and _strip(e.get("type")) in _WEB_TYPES:
                e = e.get("e")
            elif k == "call" and e.get("name") in _READERS | _WRITERS:
                e = e.get("obj")
            else:
                return False
        return False

    @_memo
    def _field(self, name: str):
        for t in [self.t, self.owner]:
            found = self.index._find_field(t, name)
            if found is not None:
                return found
        return None

    def _type_of(self, e) -> str:
        name = _name(e)
        if name is not None:
            if name in self.ambiguous:
                return ""
            if name in self.locals:
                return self.locals[name]
            if name in self.params:
                return self.params[name]
            found = self._field(name)
            return _strip(found[0].type) if found else ""
        if isinstance(e, dict) and e.get("k") == "field" and e["obj"].get("k") == "this":
            found = self._field(e["name"])
            return _strip(found[0].type) if found else ""
        return ""

    @_memo
    def _scope_outside(self, name: str) -> str | None:
        return self.index._lookup_var(name, self.f, self.t, self.m)[0]

    def _scope(self, name: str) -> str | None:
        """"local", "field" or None; a lambda or local class also sees the enclosing scopes."""
        if name in self.locals or name in self.params:
            return "local"
        return self._scope_outside(name)

    def _auth_like(self, e) -> bool:
        if not isinstance(e, dict):
            return False
        if "Authentication" in self._type_of(e):
            return True
        return e.get("k") == "call" and (e.get("name") == "getAuthentication" or (
            e.get("name") == "get" and _name(e.get("obj")) in self.params))

    def _const(self, e) -> bool | None:
        """The value of a condition that is fixed, else None."""
        if not isinstance(e, dict):
            return None
        key = id(e)
        if key not in self.consts:
            self.consts[key] = self._fold(e)
        return self.consts[key]

    @_capped
    def _fold(self, e: dict) -> bool | None:
        k = e.get("k")
        if k == "lit":
            return e["v"] if e.get("t") == "bool" else None
        if k == "unary" and e.get("op") == "!":
            v = self._const(e.get("e"))
            return None if v is None else not v
        if k == "bin":
            op = e.get("op")
            if op in ("&&", "||"):
                left, right = self._const(e["l"]), self._const(e["r"])
                stop = op == "||"
                if left is stop or right is stop:
                    return stop
                return (not stop) if left is not None and right is not None else None
            if self.anon and op in ("==", "!="):
                for a, b in ((e["l"], e["r"]), (e["r"], e["l"])):
                    if _lit(a) and a.get("t") == "null" and self._auth_like(b):
                        return op == "!="
            if op in _COMPARE:
                a, b = self._constant(e["l"]), self._constant(e["r"])
                if a is not None and b is not None and a[0] == b[0] \
                        and (op in ("==", "!=") or a[0] == "int"):
                    return _COMPARE[op](a[1], b[1])
            return None
        if k == "call" and e.get("name") == "isAuthenticated" and not e.get("args"):
            self.saw.append(True)
            return True if self.anon else None
        if k == "name" and (e["id"] in self.ambiguous
                            or (e["id"] in self.assigned and e["id"] not in self.declared)):
            return None
        if k == "name" and e["id"] in self.assigned and e["id"] not in self.params:
            values = self.assigned[e["id"]]
            if values and all(_lit(v) and v.get("t") == "bool" and v["v"] is values[0].get("v")
                              for v in values):
                return values[0]["v"]
            return None
        if k == "name" and e["id"] not in self.params and self._scope(e["id"]) == "field" \
                and self._declared_field(e["id"]):
            found = self._field(e["id"])
            if found is not None:
                fld = found[0]
                if {"static", "final"} <= fld.modifiers and _lit(fld.init) and fld.init.get("t") == "bool":
                    return fld.init["v"]
        return None

    def _constant(self, e) -> tuple[str, object] | None:
        """(type, value) of a literal, or of a `static final` field holding one."""
        if _name(e) is not None and e["id"] not in self.declared and e["id"] not in self.params \
                and self._declared_field(e["id"]):
            found = self._field(e["id"])
            if found is None or not {"static", "final"} <= found[0].modifiers \
                    or _strip(found[0].type) not in ("boolean", "int", "long", "char"):
                return None
            e = found[0].init
        if _lit(e) and e.get("t") == "int":
            value = _int(e)
            return None if value is None else ("int", value)
        if _lit(e) and e.get("t") in ("bool", "null"):
            return e["t"], e["v"]
        value = self._const(e)
        return None if value is None else ("bool", value)

    def _fixed(self, e, seen: frozenset = frozenset()) -> bool:
        """Whether `e` is a compile-time constant: comparing two of them always ends the same way."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "lit":
            return True
        if k == "bin":
            return self._fixed(e.get("l"), seen) and self._fixed(e.get("r"), seen)
        if k in ("unary", "cast"):
            return self._fixed(e.get("e"), seen)
        if k == "cond":
            return all(self._fixed(e.get(x), seen) for x in ("c", "a", "b"))
        found = None
        if k == "name" and e["id"] not in self.declared and e["id"] not in self.params \
                and self._declared_field(e["id"]):
            found = self._field(e["id"])
        elif k == "field":
            owner = self.index.resolve_type(_dotted(e.get("obj")) or "", self.f)
            found = self.index._find_field(owner, e.get("name")) if owner is not None else None
        if found is None or id(found[0]) in seen or not {"static", "final"} <= found[0].modifiers:
            return False
        key = ("fixed", id(found[0]))
        if key not in self.memo:
            self.memo[key] = self._fixed(found[0].init, seen | {id(found[0])})
        return self.memo[key]

    def _unfolded(self, e: dict) -> bool:
        """Whether `e` compares constants only, with an outcome this walk cannot work out."""
        if e.get("k") == "bin" and e.get("op") in _COMPARE:
            operands = (e.get("l"), e.get("r"))
        elif e.get("k") == "call" and e.get("name") in _STRING_TESTS and e.get("obj") is not None:
            obj = e["obj"]
            operands = tuple(e.get("args") or []) + (() if _name(obj) == "Objects" else (obj,))
        else:
            return False
        return bool(operands) and all(self._fixed(x) for x in operands) and self._const(e) is None

    # -- what a name can be ------------------------------------------------

    @_memo
    def _external_parent(self, t: TypeDecl) -> bool:
        """Whether `t` inherits from a type the repo does not have and may get names from it."""
        known = {n for names in _KIND_TYPES.values() for n in names}
        for c in [t] + self.index.supertypes(t):
            cf = self.index.file_of(c)
            if any(_strip(n) not in known and self.index.resolve_type(n, cf) is None
                   for n in list(c.extends) + list(c.implements)):
                return True
        return False

    def _enclosing_scope(self, t: TypeDecl, m: Method | None):
        """(class, method) lexically around a lambda method or a local or anonymous class."""
        lambdas, classes = self.index._enclosing_maps()
        if m is not None and m.name.startswith("lambda$"):
            return t, lambdas.get((id(t), m.name))
        if t.qualified in classes:
            return classes[t.qualified] or (None, None)
        return next(iter(self.index._enclosing(t)[1:]), None), None

    @_memo
    def _declared_field(self, name: str) -> bool:
        """Whether `name` is surely a field the repo declares, seen from the code being walked."""
        t, m, seen = self.owner, self.m, set()
        while t is not None and (id(t), id(m)) not in seen:
            seen.add((id(t), id(m)))
            if m is None or not m.name.startswith("lambda$"):
                if any(x.name == name for x in t.fields + t.record_components) or any(
                        x.name == name and "private" not in x.modifiers
                        for s in self.index.supertypes(t) for x in s.fields):
                    return True
                if self._external_parent(t):
                    return False      # the name may be inherited from outside the repo
            t, m = self._enclosing_scope(t, m)
        return False

    def _external_supers(self, t: TypeDecl, classes_only: bool = False) -> bool:
        """Whether `t`, or anything it inherits from, extends (or implements) a type outside the repo."""
        for c in [t] + self.index.supertypes(t):
            cf = self.index.file_of(c)
            names = list(c.extends) if classes_only else list(c.extends) + list(c.implements)
            if classes_only and c.kind == "interface":
                continue
            if any(self.index.resolve_type(n, cf) is None for n in names):
                return True
        return False

    def _inherited_here(self, scope: TypeDecl, name: str, n: int, supers_only: bool) -> bool:
        """Whether a call of `name` in `scope` surely runs a method the repo has."""
        line = ([] if supers_only else [scope]) + self.index.supertypes(scope)
        interface_has = False
        for c in line:
            for _, x in self.index._methods_named(c, name, n):
                if c is not scope and "private" in x.modifiers:
                    continue
                if c is scope or c.kind != "interface":
                    return True
                interface_has = True
        # a superclass the repo does not have would win over an interface's method
        return interface_has and not self._external_supers(scope, classes_only=True)

    @_memo
    def _own_call(self, name: str, n: int, on_super: bool, bare: bool) -> bool:
        """Whether an unqualified, `this.` or `super.` call can be placed on a method of the repo."""
        if on_super:
            return self._inherited_here(self.owner, name, n, True)
        t, m, seen = self.owner, self.m, set()
        while t is not None and (id(t), id(m)) not in seen:
            seen.add((id(t), id(m)))
            if m is None or not m.name.startswith("lambda$"):
                if self._inherited_here(t, name, n, False):
                    return True
                if self._external_parent(t):
                    return False      # the method may be inherited from outside the repo
            t, m = self._enclosing_scope(t, m)
        return bare and any(self.index._methods_named(o, name, n)
                            for o in self.index._static_import_types(name, self.f))

    def _declarations(self, m: Method) -> tuple[dict, frozenset]:
        """(locals of `m` by name, ids of its top-level statements), read once per analysis."""
        key = ("declarations", id(m))
        if key not in self.memo:
            declared: dict[str, list] = {}
            for d in _walk(m.body or []):
                if d.get("k") in ("local", "foreach"):
                    declared.setdefault(d.get("name"), []).append(d)
            self.memo[key] = declared, frozenset(map(id, m.body or []))
        return self.memo[key]

    def _outer_local(self, name: str, line: int) -> bool:
        """Whether `name` is surely a parameter or local of a method around this one."""
        t, m, seen = self.owner, self.m, set()
        while m is not None and (id(t), id(m)) not in seen:
            seen.add((id(t), id(m)))
            t, m = self._enclosing_scope(t, m)
            if m is None:
                break
            if any(p.name == name for p in m.params):
                return True
            declared, top = self._declarations(m)
            hits = declared.get(name)
            if hits:
                return len(hits) == 1 and id(hits[0]) in top and hits[0].get("line", 0) <= (line or 0)
        return False

    def _placed(self, name: str, line: int, bound: frozenset, qualifier: bool) -> bool:
        if name in bound or name in self.params:
            return True
        if name in self.declared:
            return name in self.ambiguous or line >= self.declared_at.get(name, 0)
        if self._outer_local(name, line) or self._declared_field(name):
            return True
        if name in _VOTES and self.kind == "voter":
            return True
        if not qualifier:
            return False
        if self.index.resolve_type(name, self.f) is not None:
            return True
        named = ("GrantedAuthority",) if self.kind in _ANON_KINDS else ()   # `::getAuthority`
        return name in _JDK_QUALIFIERS + _FRAMEWORK_QUALIFIERS + _WEB_TYPES + named and not any(
            i.endswith("." + name) and not i.startswith(("java.", "javax.", "jakarta.",
                                                         "org.springframework.", "reactor."))
            for i in self.f.imports)

    def _member(self, path: str, name: str) -> bool | None:
        """Whether `path.name` is something the repo declares; None when `path` is not its type."""
        owner = self.index.resolve_type(path, self.f)
        if owner is None:
            return None
        return self.index._find_field(owner, name) is not None \
            or self.index.resolve_type(f"{path}.{name}", self.f) is not None

    def _foreign(self, value) -> str | None:
        """The first name or qualifier in `value` that this walk cannot place, else None."""
        stack = [(value, frozenset(), False)]
        while stack:
            e, bound, qualifier = stack.pop()
            if isinstance(e, list):
                stack.extend((x, bound, False) for x in reversed(e))
                continue
            if not isinstance(e, dict):
                continue
            k, line = e.get("k"), e.get("line") or 0
            if k == "name":
                if not self._placed(e["id"], line, bound, qualifier):
                    return e["id"]
                continue
            if k == "field":
                obj, name = e.get("obj") or {}, e.get("name")
                if obj.get("k") in ("this", "super"):
                    if not self._declared_field(name):
                        return name
                    continue
                path = _dotted(obj)
                root = (path or "").split(".", 1)[0]
                if path and root not in bound and root not in self.params \
                        and root not in self.declared and not self._declared_field(root):
                    member = self._member(path, name)
                    if member is False:
                        return f"{path}.{name}"
                    if member:
                        continue
                stack.append((obj, bound, True))
                continue
            if k == "class_lit":
                ty = _strip(e.get("type"))
                if ty not in _JDK_QUALIFIERS and self.index.resolve_type(ty, self.f) is None:
                    return ty
                continue
            if k == "new" and e.get("anon"):
                return "an anonymous class"
            if k == "lambda":
                bound = bound | frozenset(e.get("params") or [])
                body = e.get("body")
                if isinstance(body, list):
                    bound = bound | frozenset(d.get("name") for d in _walk(body)
                                              if d.get("k") in ("local", "foreach"))
                    stack.extend((v, bound, False) for v in _values(body))
                else:
                    stack.append((body, bound, False))
                continue
            if k == "mref":
                stack.append((e.get("obj"), bound, True))
                continue
            receiver = k == "call"
            if receiver:
                obj = e.get("obj")
                how = obj.get("k") if isinstance(obj, dict) else None
                if (obj is None or how in ("this", "super")) and not self._own_call(
                        e.get("name"), len(e.get("args") or []), how == "super", obj is None):
                    return f"{e.get('name')}()"
            for key, v in reversed(list(e.items())):
                if key != "labels" and isinstance(v, (dict, list)):
                    # a `case` of a switch expression holds statements, not values
                    if key == "cases":
                        stack.extend((x, bound, False) for c in v for x in _case_values(c))
                    else:
                        stack.append((v, bound, receiver and key == "obj"))
        return None

    # -- identity evidence -------------------------------------------------

    def _local_init(self, name: str) -> dict | None:
        """The value of a local that is given one exactly once."""
        if name in self.ambiguous or name in self.params or name not in self.declared:
            return None
        values = self.assigned.get(name) or []
        return values[0] if len(values) == 1 else None

    def _plain(self, e):
        """`e` without casts, and a local read as what it was given."""
        seen: set = set()
        while isinstance(e, dict):
            if e.get("k") == "cast":
                e = e.get("e")
            elif _name(e) is not None and e["id"] not in seen and self._local_init(e["id"]) is not None:
                seen.add(e["id"])
                e = self._local_init(e["id"])
            else:
                break
        return e

    def _string(self, e) -> str | None:
        """The text of a string literal or a `static final` string constant."""
        if not isinstance(e, dict):
            return None
        if _lit(e):
            return e["v"] if e.get("t") == "str" else None
        found = None
        name = _name(e)
        if name is not None and name not in self.declared and name not in self.params \
                and self._declared_field(name):
            found = self._field(name)
        elif e.get("k") == "field":
            if e["obj"].get("k") == "this":
                found = self._field(e["name"])
            else:
                owner = self.index.resolve_type(_dotted(e.get("obj")) or "", self.f)
                found = self.index._find_field(owner, e.get("name")) if owner is not None else None
        if found is None or not {"static", "final"} <= found[0].modifiers:
            return None
        init = found[0].init
        return init["v"] if _lit(init) and init.get("t") == "str" else None

    def _right(self, e) -> bool:
        """A role or authority name that an anonymous caller does not hold."""
        text = self._string(e)
        return text is not None and "ANONYMOUS" not in text.upper()

    @_capped
    def _holds(self, e) -> str | None:
        """What `e` is: "auth", "supplier", "holder", "identity", "userprincipal", one of the
        request's values (`_REQUESTS`), a value that is no evidence (`_BARRED`), or None."""
        if not isinstance(e, dict):
            return None
        key = id(e)
        if key not in self.kinds:
            self.kinds[key] = None          # a value built from itself is not known
            self.kinds[key] = self._what(e)
        return self.kinds[key]

    def _what(self, e: dict) -> str | None:
        k = e.get("k")
        if k == "name":
            name = e["id"]
            if name in self.params:
                return None if name in self.assigned else self.roles.get(name)
            return self._holds(self._local_init(name))
        if k == "cast":
            base = self._holds(e.get("e"))
            if base in (None,) + _REQUESTS and self._caller_typed(e.get("type")):
                return _BARRED
            return base
        if k in ("field", "index"):
            base = self._holds(e.get("obj"))
            if base == _BARRED:
                return base
            if base in _REQUESTS:
                return "request"
            return "identity" if base == "identity" and k == "field" else None
        if k != "call":
            return None
        obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
        if _name(obj) == "SecurityContextHolder" and name == "getContext" and not args \
                and self.index.resolve_type("SecurityContextHolder", self.f) is None:
            return "holder"
        base = self._holds(obj)
        given = [self._holds(a) for a in args]
        if base == "holder" and name == "getAuthentication" and not args:
            return "auth"
        if base == "supplier" and name == "get" and not args:
            return "auth"
        if base == _BARRED or _BARRED in given:
            return _BARRED
        if _BARRED_CALL.search(name):
            return _BARRED
        if base == "auth":
            return "identity" if name in ("getName", "getPrincipal") and not args else None
        if base == "identity":
            plain = name.startswith("get") or name in ("toString", "trim", "toLowerCase")
            return "identity" if plain and not args else None
        if base == "userprincipal":
            return "identity" if name == "getName" and not args else None
        if base == "servlet" and not args:
            if name == "getRemoteUser":
                return "identity"
            if name == "getUserPrincipal":
                return "userprincipal"
        if base == "ctx" and name == "getRequest" and not args:
            return "servlet"
        if any(g not in (None,) + _REQUESTS for g in given):
            return None
        if not (name.startswith("get") and not args) \
                and any(x.body is not None for _, x in self._targets(e)):
            return None      # a method of the repo may answer with the caller's own name
        # read from the request's own values, or an entity loaded by one of them
        return "request" if base in _REQUESTS or any(g in _REQUESTS for g in given) else None

    def _caller_typed(self, ty: str | None) -> bool:
        """Whether a type, a type argument or a supertype of one is the caller's (or a header's)."""
        for word in re.findall(r"\w+", ty or ""):
            if word.endswith(_CALLER_TYPES):
                return True
            found = self.index.resolve_type(word, self.f)
            if found is not None and any(
                    _strip(n).endswith(_CALLER_TYPES)
                    for c in [found] + self.index.supertypes(found)
                    for n in list(c.extends) + list(c.implements)):
                return True
        return False

    def _parameter_roles(self) -> dict:
        out: dict = {}
        marks = {p.name: {a.name.rsplit(".", 1)[-1] for a in p.annotations} for p in self.m.params}
        written = {p.name: p.type for p in self.m.params}       # with its type arguments
        for i, (name, ty) in enumerate(self.params.items()):
            if ty != "Authentication" and marks.get(name, set()) & _BARRED_ANNOTATIONS:
                role = _BARRED
            elif ty == "Authentication":
                role = "auth"
            elif ty == "Supplier" or (not ty and self.kind == "authorization_manager" and i == 0):
                role = "supplier"
            elif ty == "HttpServletRequest":
                role = "servlet"
            elif ty == "RequestAuthorizationContext" \
                    or (not ty and self.kind == "authorization_manager" and i == 1):
                role = "ctx"
            elif self._caller_typed(written.get(name)):
                role = _BARRED   # maybe the caller: neither side of a comparison
            elif self.kind == "voter" and i == 2:
                role = None      # configuration
            else:
                role = "request"
            out[name] = role
        return out

    def _identity_only(self) -> bool:
        """Whether every way this method can grant passes a test of identity or rights."""
        anon, consts = self.anon, self.consts
        self.anon, self.consts = False, {}   # `isAuthenticated()` and null checks are not folded here
        try:
            self.roles = self._parameter_roles()
            what = {"authorization_manager": "decision", "voter": "vote"}.get(self.kind, "bool")
            return self._guarded(self.body, True, what)
        finally:
            self.anon, self.consts = anon, consts

    def _never_grants(self, e, pos: bool, what: str) -> bool:
        """Whether the returned `e` is surely a denial."""
        if not isinstance(e, dict):
            return False
        key = ("never", id(e), pos, what)
        if key not in self.tested:
            self.tested[key] = False        # a value built from itself is not known
            self.tested[key] = self._denial(e, pos, what)
        return self.tested[key]

    @_capped
    def _denial(self, e: dict, pos: bool, what: str) -> bool:
        if e.get("k") == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._never_grants(e["a" if fixed else "b"], pos, what)
            return self._never_grants(e["a"], pos, what) and self._never_grants(e["b"], pos, what)
        name = _name(e)
        if name is not None and self._local_init(name) is not None:
            return self._never_grants(self._local_init(name), pos, what)
        if what == "bool":
            value = self._const(e)
            if value is None and e.get("k") == "field" and _name(e.get("obj")) == "Boolean":
                value = {"TRUE": True, "FALSE": False}.get(e.get("name"))
            return value is not None and value != pos
        if what == "vote":
            return self._vote(e) == _DENY
        if e.get("k") == "call" and _name(e.get("obj")) == "Mono":
            args = e.get("args") or []
            if e.get("name") in ("error", "empty"):
                return True
            return e.get("name") == "just" and len(args) == 1 \
                and self._never_grants(args[0], pos, what)
        return self._is_decision(e) and self._const(e["args"][0]) is False

    def _is_decision(self, e: dict) -> bool:
        return e.get("k") == "new" and not e.get("anon") and len(e.get("args") or []) == 1 \
            and _strip(e.get("type")) == "AuthorizationDecision" \
            and self.index.resolve_type("AuthorizationDecision", self.f) is None

    def _value_tested(self, e, pos: bool, what: str) -> bool:
        """Whether the returned `e` grants only past an identity test."""
        if not isinstance(e, dict):
            return False
        key = ("value", id(e), pos, what)
        if key not in self.tested:
            self.tested[key] = False        # a value built from itself is not evidence
            self.tested[key] = self._test_value(e, pos, what)
        return self.tested[key]

    @_capped
    def _test_value(self, e: dict, pos: bool, what: str) -> bool:
        if self._never_grants(e, pos, what):
            return True
        k = e.get("k")
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._value_tested(e["a" if fixed else "b"], pos, what)
            no_a = self._never_grants(e["a"], pos, what)
            no_b = self._never_grants(e["b"], pos, what)
            return (no_a or self._tested(e["c"], True) or self._value_tested(e["a"], pos, what)) \
                and (no_b or self._tested(e["c"], False) or self._value_tested(e["b"], pos, what))
        name = _name(e)
        if name is not None:
            return self._value_tested(self._local_init(name), pos, what)
        if k == "call" and self._targets(e):
            return self._helper_tested(e, pos, what)
        if what == "bool":
            return self._tested(e, pos)
        if what == "decision":
            if self._is_decision(e):
                return self._value_tested(e["args"][0], True, "bool")
            if k == "call" and _name(e.get("obj")) == "Mono" and e.get("name") == "just" \
                    and len(e.get("args") or []) == 1:
                return self._value_tested(e["args"][0], pos, what)
        return False

    def _tested(self, e, pos: bool) -> bool:
        """Whether `e` having the value `pos` implies an identity test was passed. A role or
        ownership test counts only when it holds: passing because it fails is no evidence."""
        if not isinstance(e, dict):
            return False
        key = (id(e), pos)
        if key not in self.tested:
            self.tested[key] = False        # a value built from itself is not evidence
            self.tested[key] = self._test(e, pos)
        return self.tested[key]

    @_capped
    def _test(self, e: dict, pos: bool) -> bool:
        value = self._const(e)
        if value is not None:
            return value != pos             # never comes out this way
        k = e.get("k")
        if k == "unary":
            return e.get("op") == "!" and self._tested(e.get("e"), not pos)
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._tested(e["a" if fixed else "b"], pos)
            return (self._tested(e["c"], True) or self._tested(e["a"], pos)) \
                and (self._tested(e["c"], False) or self._tested(e["b"], pos))
        if k == "name":
            return self._tested(self._local_init(e["id"]), pos)
        if k == "bin":
            op = e.get("op")
            if op in ("&&", "||"):
                if (op == "&&") == pos:     # both sides hold
                    return self._tested(e["l"], pos) or self._tested(e["r"], pos)
                return self._tested(e["l"], pos) and self._tested(e["r"], pos)
            if op in ("==", "!="):
                for a, b in ((e["l"], e["r"]), (e["r"], e["l"])):
                    if _lit(a) and a.get("t") == "null":
                        return (op == "!=") == pos and self._principal(b)
            return False
        if k == "instanceof":
            return not pos and _strip(e.get("type")) == "AnonymousAuthenticationToken" \
                and self.index.resolve_type("AnonymousAuthenticationToken", self.f) is None \
                and self._holds(e.get("e")) == "auth"
        if k == "call":
            return self._test_call(e, pos)
        return False

    def _principal(self, e) -> bool:
        """`request.getUserPrincipal()` or `request.getRemoteUser()` of a servlet request."""
        e = self._plain(e)
        return isinstance(e, dict) and e.get("k") == "call" and not e.get("args") \
            and e.get("name") in ("getUserPrincipal", "getRemoteUser") \
            and self._holds(e.get("obj")) == "servlet"

    def _test_call(self, e: dict, pos: bool) -> bool:
        obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
        if self._targets(e):
            # a method of the repo is judged by what it does, whatever it is called
            return self._helper_tested(e, pos, "bool")
        if obj is None:
            return False
        if (name in _ROLE_CALLS or name == "isUserInRole") and not self._framework(obj) \
                and name in self._repo_bodies():
            return False      # it may be the repo's own method, which answers anything
        if name in _ROLE_CALLS:
            return pos and bool(args) and all(map(self._right, args))
        if name == "isUserInRole":
            return pos and len(args) == 1 and self._right(args[0])
        if name in ("isAnonymous", "isAuthenticated") and len(args) == 1:
            made = obj.get("k") == "new" and not obj.get("anon") \
                and _strip(obj.get("type")) == "AuthenticationTrustResolverImpl"
            return (made or self._type_of(obj) in _RESOLVERS) and self._holds(args[0]) == "auth" \
                and pos == (name == "isAuthenticated") and not self._own_resolver()
        if name in ("anyMatch", "allMatch", "noneMatch") and len(args) == 1:
            return pos != (name == "noneMatch") and self._authorities(obj, True) and self._matches(args[0])
        if name == "contains" and len(args) == 1 and self._authorities(obj, False):
            a = args[0]
            if a.get("k") == "new" and _strip(a.get("type")) == "SimpleGrantedAuthority" \
                    and not a.get("anon") and len(a.get("args") or []) == 1:
                a = a["args"][0]
            return pos and self._right(a)
        if name in ("equals", "equalsIgnoreCase"):
            if _name(obj) == "Objects" and len(args) == 2:
                a, b = args
            elif len(args) == 1:
                a, b = obj, args[0]
            else:
                return False
            return pos and any(self._holds(x) == "identity" and self._holds(y) in _REQUESTS
                                  for x, y in ((a, b), (b, a)))
        return False

    def _framework(self, obj: dict) -> bool:
        """Whether `obj` is surely the framework's: the guard's `Authentication` or servlet request,
        or the expression root of a bean check."""
        return self._holds(obj) in ("auth", "servlet") or (
            self._type_of(obj) == "SecurityExpressionRoot"
            and self.index.resolve_type("SecurityExpressionRoot", self.f) is None)

    def _repo_bodies(self) -> frozenset:
        """The names of the methods the repo declares with a body, in any class."""
        cache = self.model.cache
        if "guard_bodies" not in cache:
            cache["guard_bodies"] = frozenset(
                x.name for f in self.model.files for t in iter_types(f) for x in t.methods
                if x.body is not None)
        return cache["guard_bodies"]

    def _own_resolver(self) -> bool:
        """Whether the repo has a trust resolver of its own, which may answer anything."""
        cache = self.model.cache
        if "guard_resolver" not in cache:
            cache["guard_resolver"] = any(
                _strip(n) in _RESOLVERS for f in self.model.files for t in iter_types(f)
                for n in list(t.implements) + list(t.extends))
        return cache["guard_resolver"]

    def _authorities(self, e, streamed: bool) -> bool:
        """`x.getAuthorities()` of the caller, or (when `streamed`) a stream of it."""
        e = self._plain(e)
        if streamed:
            while isinstance(e, dict) and e.get("k") == "call" and e.get("name") in ("stream", "map"):
                args = e.get("args") or []
                if e.get("name") == "map" and not (
                        len(args) == 1 and args[0].get("k") == "mref"
                        and args[0].get("name") == "getAuthority"):
                    return False
                e = self._plain(e.get("obj"))
        return isinstance(e, dict) and e.get("k") == "call" and e.get("name") == "getAuthorities" \
            and not e.get("args") and not self._targets(e) \
            and self._holds(e.get("obj")) in ("auth", "identity")

    def _matches(self, predicate: dict) -> bool:
        """A predicate true only of an authority equal to a named one."""
        if predicate.get("k") == "mref":
            return predicate.get("name") == "equals" and self._right(predicate.get("obj"))
        params, body = predicate.get("params") or [], predicate.get("body")
        if predicate.get("k") != "lambda" or len(params) != 1:
            return False
        if isinstance(body, list):
            if len(body) != 1 or body[0].get("k") != "return":
                return False
            body = body[0].get("e")
        element = params[0]

        def of_element(x) -> bool:
            return _name(x) == element or (
                isinstance(x, dict) and x.get("k") == "call" and x.get("name") == "getAuthority"
                and not x.get("args") and _name(x.get("obj")) == element)

        todo = [body]
        while todo:
            x = todo.pop()
            if not isinstance(x, dict):
                return False
            if x.get("k") == "bin" and x.get("op") == "||":
                todo += [x["l"], x["r"]]
                continue
            args = x.get("args") or []
            if x.get("k") != "call" or x.get("name") != "equals":
                return False
            if _name(x.get("obj")) == "Objects" and len(args) == 2:
                a, b = args
            elif len(args) == 1:
                a, b = x.get("obj"), args[0]
            else:
                return False
            if not any(of_element(p) and self._right(q) for p, q in ((a, b), (b, a))):
                return False
        return True

    def _helper_tested(self, e: dict, pos: bool, what: str) -> bool:
        """Every body an in-repo call may run is judged like the guard itself."""
        obj, args = e.get("obj"), e.get("args") or []
        if obj is not None and obj.get("k") not in ("this", "super") \
                and self._unwalked(obj, e.get("name"), len(args)):
            return False
        given = tuple(self._holds(a) for a in args)
        for owner, meth in self._targets(e):
            if not self._walkable(owner, meth) or len(meth.params) != len(args) \
                    or any(p.varargs for p in meth.params):
                return False
            key = ("tested", id(owner), id(meth), pos, what, given, self.depth)
            if key not in self.memo:
                sub = self._callee_walk(owner, meth, "boolean")
                sub.roles = dict(zip([p.name for p in meth.params], given))
                self.memo[key] = not any(d.get("k") == "unknown" for d in _walk(sub.body)) \
                    and sub._guarded(sub.body, pos, what)
            if not self.memo[key]:
                return False
        return True

    def _guarded(self, body: list, pos: bool, what: str) -> bool:
        """Whether every `return` of `body` that can grant is behind an identity test."""
        if not any(d.get("k") in ("return", "throw") for d in _own(body)):
            return False

        def exits(stmts: list) -> bool:
            return any(
                s.get("k") in ("return", "throw")
                or (s.get("k") == "if" and exits(s["then"]) and exits(s["else"] or []))
                or (s.get("k") in ("block", "sync") and exits(s["body"]))
                for s in stmts)

        def walk(stmts: list, tested: bool, level: int) -> bool:
            if level > _MAX_DEPTH:
                raise _TooDeep
            for s in stmts:
                k = s.get("k")
                if k == "return":
                    if not (tested or self._value_tested(s.get("e"), pos, what)):
                        return False
                elif k == "if":
                    then, other = s["then"], s["else"] or []
                    fixed = self._const(s["c"])
                    if fixed is not None:
                        live = then if fixed else other
                        if not walk(live, tested, level + 1):
                            return False
                        if exits(live):
                            break
                        continue
                    if not walk(then, tested or self._tested(s["c"], True), level + 1):
                        return False
                    if not walk(other, tested or self._tested(s["c"], False), level + 1):
                        return False
                    # past an early exit the condition is known
                    if exits(then) and not tested:
                        tested = self._tested(s["c"], False)
                    if exits(other) and not tested:
                        tested = self._tested(s["c"], True)
                elif k in ("block", "sync", "labeled"):
                    if not walk(s["body"], tested, level + 1):
                        return False
                elif k == "try":
                    inner = [s.get("resources") or [], s["body"], s.get("fin") or []]
                    inner += [c["body"] for c in s.get("catches") or []]
                    if not all(walk(x, tested, level + 1) for x in inner):
                        return False
                elif k in ("while", "do", "for", "foreach"):
                    if not walk(s["body"], tested, level + 1):
                        return False
                elif k == "switch":
                    if not all(walk(c["body"], tested, level + 1)
                               for c in s["cases"] if isinstance(c.get("body"), list)):
                        return False
                elif k not in ("expr", "local", "throw", "break", "continue", "assert", "yield",
                               "local_class"):
                    return False
            return True

        return walk(body, False, 0)

    # -- calls -------------------------------------------------------------

    def _targets(self, call: dict) -> list[tuple[TypeDecl, Method]]:
        hits = self.index.resolve_call(self.f, self.t, self.m, call)
        obj = call.get("obj")
        if self.owner is not self.t and (obj is None or obj.get("k") == "this"):
            hits = hits + self.index.resolve_call(self.index.file_of(self.owner), self.owner,
                                                  self.m, call)
        out, seen = [], set()
        for owner, meth in hits:
            more = [(owner, meth)]
            if obj is None or obj.get("k") != "super":
                for sub in self.index.implementations(owner):
                    more += [(sub, x) for x in sub.methods
                             if x.name == meth.name and len(x.params) == len(meth.params)]
            for o, x in more:
                if id(x) not in seen:
                    seen.add(id(x))
                    out.append((o, x))
        return out

    def _walkable(self, owner: TypeDecl, meth: Method) -> bool:
        return not (self.depth >= _MAX_CALL_DEPTH or id(meth) in self.stack or meth.body is None
                    or meth.partial
                    or any(a.name not in _PLAIN_ANNOTATIONS for a in meth.annotations)
                    or any(a.name in _SECURITY_ANNOTATIONS for a in owner.annotations))

    def _callee(self, owner: TypeDecl, meth: Method, kind: str) -> tuple[bool, str]:
        """(it cannot deny, `_PASS`/`_DENY`/`_UNK` for what it returns) for an in-repo method."""
        if not self._walkable(owner, meth):
            return False, _UNK
        key = (id(owner), id(meth), kind, self.depth, self.anon)
        if key not in self.memo:
            self.memo[key] = self._walk_callee(owner, meth, kind)
        return self.memo[key]

    def _callee_walk(self, owner: TypeDecl, meth: Method, kind: str) -> "_Method":
        """The walk of a called method."""
        sub = _Method(self.model, self.index.file_of(owner), owner, owner, meth, kind, meth.body,
                      [(p.name, _strip(p.type)) for p in meth.params], self.depth + 1,
                      self.stack | {id(meth)}, self.anon, self.saw, self.doubt, self.memo)
        sub.level, sub.nesting = self.level, self.nesting
        return sub

    def _walk_callee(self, owner: TypeDecl, meth: Method, kind: str) -> tuple[bool, str]:
        sub = self._callee_walk(owner, meth, kind)
        verdict, _ = sub.run()
        if kind != "boolean":
            return verdict == NEVER, _UNK
        returns = [sub._judge(o) for o in sub.out if o.kind == "ret"]
        if _DENY in returns:
            return False, _DENY
        return verdict == NEVER, _PASS if verdict == NEVER else _UNK

    def _literal_override(self, owner: TypeDecl, meth: Method) -> bool:
        if not any(x.name == meth.name and len(x.params) == len(meth.params)
                   for s in self.index.supertypes(owner) for x in s.methods):
            return False
        return any(d.get("k") == "return" and _lit(d.get("e")) for d in _walk(meth.body or []))

    def _unwalked(self, obj: dict, name: str, n: int) -> bool:
        """Whether a lambda, method reference or bean factory may stand behind an interface call."""
        recv = self.index._receiver_type(obj, self.f, self.t, self.m)
        if recv is None or recv.kind != "interface":
            return False
        line = [recv] + self.index.supertypes(recv)
        declared = any(x.name == name and len(x.params) == n and "static" not in x.modifiers
                       for c in line for x in c.methods)
        if not declared and any(
                self.index.resolve_type(p, self.index.file_of(c)) is None
                for c in line for p in c.extends + c.implements):
            return True      # the method comes from a library type: anything may implement it
        if any(sub.kind != "interface" and "abstract" not in sub.modifiers and not any(
                x.name == name and len(x.params) == n and x.body is not None
                for c in [sub] + self.index.supertypes(sub) for x in c.methods)
               for sub in self.index.implementations(recv)):
            return True      # an implementation inherits the method from outside the repo
        arities, mref, beans = _closures(self.model)
        if any(self.index.resolve_type(ty, f) is recv for ty, f in beans):
            return True
        abstract = {(x.name, len(x.params)) for c in line
                    for x in c.methods if x.body is None and "static" not in x.modifiers}
        abstract -= {("equals", 1), ("hashCode", 0), ("toString", 0)}
        return abstract == {(name, n)} and (mref or n in arities)

    def _closes_safely(self, resource: dict) -> bool:
        """Whether closing a `try` resource is known not to run code of the repo that may deny."""
        if resource.get("k") != "local":
            ty = self._type_of(resource.get("e"))
            return bool(ty) and self.index.resolve_type(ty, self.f) is None
        init = resource.get("init") or {}
        if init.get("k") == "new" and not init.get("anon"):
            made = self.index.resolve_type(init.get("type") or "", self.f)
            if made is not None:
                close = [x for x in made.methods if x.name == "close" and not x.params]
                return len(close) == 1 and self._callee(made, close[0], "helper")[0]
        elif any(self._targets(d) for d in _walk(init) if d.get("k") == "call"):
            return False
        return self.index.resolve_type(resource.get("type") or "", self.f) is None

    def _harmless(self, call: dict) -> bool:
        obj, name, n = call.get("obj"), call.get("name"), len(call.get("args") or [])
        if obj is None:
            return False
        recv = _name(obj)
        if obj.get("k") == "field" and obj["obj"].get("k") == "this":
            recv = obj["name"]
        if recv is not None:
            if recv.lower() in ("log", "logger"):
                return True
            declared = recv in self.locals or recv in self.params or self._field(recv) is not None
            if not declared and self.index.resolve_type(recv, self.f) is None:
                if recv in _STATICS and (_STATICS[recv] is None or name in _STATICS[recv]):
                    return True
                if recv == "SecurityContextHolder" and name in _CONTEXT_STATICS:
                    return True
        if name in _CONTEXT_CALLS:
            if self._type_of(obj) == "SecurityContext":
                return True
            if (obj.get("k") == "call" and _name(obj.get("obj")) == "SecurityContextHolder"
                    and obj.get("name") in ("getContext", "createEmptyContext")):
                return True
        if self._web_rooted(obj) and (name in _READERS or name in _WRITERS):
            # `get` is a reader on headers and attributes, or on the authentication supplier
            return True
        if name == "buildDetails" and obj.get("k") == "new" and obj.get("type") == "WebAuthenticationDetailsSource":
            return True
        if self.kind in _ANON_KINDS:
            if name == "get" and n == 0 and self._type_of(obj) == "Supplier":
                return True
            if name in _AUTH_READERS and n == 0 and self._auth_like(obj):
                return True
        if name in _STRING_READERS:
            if _lit(obj) and obj.get("t") == "str":
                return True
            if self._type_of(obj) == "String":
                return True
            if obj.get("k") == "call" and self._web_rooted(obj):
                return True
        if name in _OPTIONAL_READERS:
            if self._type_of(obj) == "Optional":
                return True
            if obj.get("k") == "call" and _name(obj.get("obj")) == "Optional" \
                    and obj.get("name") in ("ofNullable", "empty"):
                return True
        return False

    def _mentions_sensitive(self, args: list) -> bool:
        return any(d.get("k") == "name" and d["id"] in self.sensitive for d in _walk(args))

    def _risk(self, state: _State, reason: str) -> None:
        if not state.passed:
            self.out.append(_Out("risk", state, reason))

    def _call(self, e: dict, state: _State) -> _State:
        obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
        line = e.get("line")
        if obj is not None and _name(obj) != self.chain:
            state = self._expr(obj, state)
        for a in args:
            state = self._expr(a, state)
        if self.chain is not None and _name(obj) == self.chain:
            self.out.append(_Out("unk", state, f"line {line}: the chain is used in an unusual way"))
            return state._replace(escaped=True)
        if name == "abortWith":
            if _name(obj) == self.ctx and self.kind == "jaxrs_filter":
                self.out.append(_Out("deny", state, f"line {line}: abortWith"))
            else:
                self.out.append(_Out("unk", state, f"line {line}: abortWith"))
            return state
        if name in ("sendError", "sendRedirect", "setStatus", "setStatusCode", "setRawStatusCode") \
                and (self._web_rooted(obj) or self._alias_of_sensitive(obj)):
            if name in ("sendError", "sendRedirect") or not self._success_status(args):
                if self.kind == "helper":
                    self.out.append(_Out("unk", state, f"line {line}: {name}"))
                if not state.passed:
                    state = state._replace(flagged=True)
            if name in ("sendError", "sendRedirect"):
                return state
        if name in ("forward", "include", "getRequestDispatcher"):
            self.out.append(_Out("unk", state, f"line {line}: the request is dispatched elsewhere"))
            return state._replace(escaped=True)
        targets = self._targets(e)
        if id(e) not in self.statements and (
                sum(x.body is not None for _, x in targets) > 1
                or any(self._literal_override(o, x) for o, x in targets)):
            # which body answers is not known, and one of them may always let the request through
            self.doubt.append(f"line {line}: {name}() is overridden")
        open_interface = targets and obj is not None and self._unwalked(obj, name, len(args))
        if targets:
            safe = all([self._callee(o, x, "helper")[0] for o, x in targets]) and not open_interface
            if open_interface:
                reason = f"line {line}: {name}() has implementations that are not walked"
                self.doubt.append(reason)
                self._risk(state, reason)
            elif not safe:
                self._risk(state, f"line {line}: {name}() may deny")
        elif not self._harmless(e):
            safe = False
            self._risk(state, f"line {line}: {name}() is not resolved")
        else:
            safe = True
        if any(a.get("k") in ("lambda", "mref") for a in args):
            safe = False
            self._risk(state, f"line {line}: a function is passed to {name}()")
        if not safe and self._mentions_sensitive(args + ([obj] if obj is not None else [])):
            # it holds the response or context: it may already have refused the request
            return state if state.passed else state._replace(flagged=True)
        return state

    def _success_status(self, args: list) -> bool:
        if len(args) != 1:
            return False
        a = args[0]
        if _lit(a) and a.get("t") == "int":
            return 200 <= a["v"] < 300 if isinstance(a["v"], int) else False
        last = a.get("name") if a.get("k") == "field" else _name(a)
        return last in ("OK", "SC_OK", "CREATED", "NO_CONTENT", "SC_NO_CONTENT", "ACCEPTED")

    # -- expressions -------------------------------------------------------

    @_capped
    def _expr(self, e, state: _State) -> _State:
        """Walk an expression for calls and other ways to fail."""
        if not isinstance(e, dict):
            return state
        k = e.get("k")
        if k == "call":
            return self._call(e, state)
        if k == "name":
            if e["id"] in self.sensitive and e["id"] == self.chain:
                return state._replace(escaped=True)
            return state
        if k == "lambda":
            if self._mentions_sensitive([e.get("body")]):
                self.out.append(_Out("unk", state, f"line {e.get('line')}: a lambda holds the request"))
                return state._replace(escaped=True)
            return state
        if k == "mref":
            if _name(e.get("obj")) in self.sensitive:
                return state._replace(escaped=True)
            return state
        if k == "new":
            for a in (e.get("args") or []):
                state = self._expr(a, state)
            state = self._expr(e.get("outer"), state)
            if e.get("anon"):
                self.out.append(_Out("unk", state, f"line {e.get('line')}: anonymous class"))
                return state._replace(escaped=True)
            if not self._safe_new(e):
                self._risk(state, f"line {e.get('line')}: new {e.get('type')} may throw")
                if self._mentions_sensitive(e.get("args") or []):
                    return state._replace(flagged=True)
            return state
        if k == "switch":
            return self._switch(e, state)
        if k == "index" or (k == "bin" and e.get("op") in ("/", "%")):
            self._risk(state, f"line {e.get('line')}: may throw")
        for v in e.values():
            if isinstance(v, dict):
                state = self._expr(v, state)
            elif isinstance(v, list):
                for item in v:
                    state = self._expr(item, state)
        return state

    def _safe_new(self, e: dict) -> bool:
        name = _strip(e.get("type"))
        decl = self.index.resolve_type(e.get("type") or "", self.f)
        if decl is None:
            return name in _SAFE_NEW or name.endswith(("Exception", "Error"))
        if self.depth >= _MAX_CALL_DEPTH:
            return False
        for t in [decl] + self.index.supertypes(decl):
            if any(fl.partial or (fl.init is not None and "static" not in fl.modifiers
                                  and any(d.get("k") in ("call", "new") for d in _walk(fl.init)))
                   for fl in t.fields):
                return False
            for x in t.methods:
                if (x.is_constructor or (x.name == "<init>" and x.synthetic == "init")) \
                        and not self._callee(t, x, "helper")[0]:
                    return False
        return True

    # -- statements --------------------------------------------------------

    def _block(self, stmts: list, states: set) -> set:
        for s in stmts:
            if not states:
                break
            nxt: set = set()
            for st in sorted(states):
                nxt |= self._stmt(s, st)
            states = set(sorted(nxt)[:_MAX_STATES])
        return states

    @_capped
    def _stmt(self, s: dict, state: _State) -> set:
        k, line = s.get("k"), s.get("line")
        if k == "expr":
            e = s["e"]
            if e.get("k") == "call" and self._is_pass_call(e):
                for a in e["args"]:
                    state = self._expr(a, state)
                return {state._replace(passed=True)}
            if e.get("k") == "assign" and _name(e.get("target")) == self.chain and self.chain:
                state = state._replace(escaped=True)
            return {self._expr(e, state)}
        if k == "local":
            return {self._expr(s.get("init"), state)}
        if k == "return":
            expr = s.get("e")
            if not (self.kind == "web_filter" and expr is not None):
                state = self._expr(expr, state)
            self.out.append(_Out("ret", state, f"line {line}: returns", expr))
            return set()
        if k == "throw":
            e = s["e"]
            state = self._expr(e, state)
            thrown = e.get("type") if e.get("k") == "new" and not e.get("anon") else None
            self.out.append(_Out("throw", state, f"line {line}: throws", {"thrown": thrown}))
            return set()
        if k == "if":
            state = self._expr(s["c"], state)
            value = self._const(s["c"])
            out: set = set()
            if value is not False:
                out |= self._block(s["then"], {state})
            if value is not True:
                out |= self._block(s["else"] or [], {state})
            if not state.passed and any(x.passed for x in out):
                # a second conditional pass may well be the complement of the first
                out = {x if x.passed else x._replace(half=True, escaped=x.escaped or state.half)
                       for x in out}
            elif state.half and any(self._is_pass_call(d) for d in _walk([s["then"], s["else"]])
                                    if d.get("k") == "call"):
                out = {x._replace(escaped=True) for x in out}
            elif state.half and any(d.get("k") == "return" for d in _walk([s["then"], s["else"]])):
                # the way past this `if` may be the one that had already passed
                out = {x if x.passed or x.flagged else x._replace(escaped=True) for x in out}
            return out
        if k in ("block", "sync"):
            if k == "sync":
                state = self._expr(s.get("lock"), state)
            return self._block(s["body"], {state})
        if k in ("try", "while", "do", "for", "foreach"):
            self.nesting += 1
            try:
                if self.nesting > _MAX_NESTING:
                    raise _TooDeep
                return self._try(s, state) if k == "try" else self._loop(s, state)
            finally:
                self.nesting -= 1
        if k == "switch":
            return {self._switch(s, state)}
        if k == "labeled":
            mark = len(self.jumped)
            return self._block(s["body"], {state}) | set(self.jumped[mark:])
        if k in ("break", "continue"):
            self.jumped.append(state)
            return set()
        if k == "yield":
            return {self._expr(s["e"], state)}
        if k == "assert":
            return {self._expr(s.get("msg"), self._expr(s["c"], state))}
        if k == "local_class":
            self.out.append(_Out("unk", state, f"line {line}: local class"))
            return {state._replace(escaped=True)}
        self.out.append(_Out("unk", state, f"line {line}: statement not understood"))
        return {state}

    def _is_pass_call(self, e: dict) -> bool:
        if self.kind != "servlet_filter" or self.chain is None:
            return False
        name, n = _CHAIN_CALL[self.kind]
        return e.get("name") == name and len(e.get("args") or []) == n \
            and _name(e.get("obj")) == self.chain

    def _loop(self, s: dict, state: _State) -> set:
        k = s["k"]
        for d in s.get("init") or []:
            state = next(iter(self._stmt(d, state)), state)
        state = self._expr(s.get("iter"), state)
        cond = s.get("c")
        state = self._expr(cond, state)
        value = self._const(cond) if cond is not None else (True if k == "for" else None)
        if value is False and k != "do":
            return {state}
        body = s["body"]
        mark = len(self.jumped)
        first = self._block(body, {state})
        again = self._block(body, first - {state}) if first - {state} else set()
        for u in s.get("update") or []:
            state = self._expr(u, state)
        jumped = set(self.jumped[mark:])
        del self.jumped[mark:]
        kinds = {d.get("k") for d in _walk(body)}
        if value is True:
            if "break" not in kinds:
                if not kinds & {"return", "throw"}:
                    self.out.append(_Out("unk", state, f"line {s.get('line')}: loop may not end"))
                return set()
            out = jumped
        else:
            out = first | again | jumped
            if k != "do":
                out |= {state}
        if any(self._is_pass_call(d) for d in _walk(body) if d.get("k") == "call") \
                and any(x.passed for x in first | again | jumped):
            # how often the chain ran is not known
            out = {x._replace(escaped=True) for x in out}
        return out

    def _switch(self, s: dict, state: _State) -> _State:
        state = self._expr(s.get("e"), state)
        mark = len(self.out)
        jumps = len(self.jumped)
        ends: set = set()
        for case in s["cases"]:
            state = self._expr(case.get("guard"), state)
            body = case["body"]
            if isinstance(body, list):
                ends |= self._block(body, {state})
            else:
                ends.add(self._expr(body, state))
        ends |= set(self.jumped[jumps:])
        del self.jumped[jumps:]
        inner = self.out[mark:]
        leaves = any(o.kind in ("ret", "end") for o in inner) or any(x.passed for x in ends if not state.passed)
        for i, o in enumerate(inner, mark):
            if o.kind in ("ret", "throw", "deny"):
                self.out[i] = _Out("unk", o.state, f"line {s.get('line')}: a switch case decides")
        flagged = state.flagged or any(x.flagged for x in ends)
        escaped = state.escaped or leaves or any(x.escaped for x in ends)
        return state._replace(flagged=flagged, escaped=escaped)

    def _ancestors(self, name: str | None, f: FileIR) -> list[str] | None:
        """The class and its superclasses up to `Throwable`, or None when a link is not known."""
        out: list[str] = []
        while name:
            decl = self.index.resolve_type(name, f)
            if decl is None:
                break
            if decl.qualified in out or not decl.extends:
                return None
            out.append(decl.qualified)
            name, f = decl.extends[0], self.index.file_of(decl)
        simple = _strip(name)
        if simple not in _JDK_THROWABLES or ("." in name and not name.startswith("java.")) \
                or any(i.endswith("." + simple) and not i.startswith("java.") for i in f.imports):
            return None
        while simple:
            out.append(simple)
            simple = _JDK_THROWABLES[simple]
        return out

    def _takes(self, types: list, thrown: list[str] | None) -> str:
        """Whether a catch of `types` takes the thrown type: "yes", "no" or "maybe"."""
        got = set()
        for name in types:
            anc = self._ancestors(name, self.f)
            if anc is not None and anc[0] == "Throwable":
                got.add("yes")
            elif anc is None or thrown is None:
                got.add("maybe")
            else:
                got.add("yes" if anc[0] in thrown else "no")
        return "yes" if "yes" in got else "no" if got == {"no"} else "maybe"

    def _doubtful(self, body: list, states: set) -> set:
        """Walk a catch that may or may not be entered: nothing in it is a proven denial."""
        mark = len(self.out)
        got = self._block(body, states)
        for j in range(mark, len(self.out)):
            o = self.out[j]
            if o.kind in ("throw", "deny") or (o.kind == "ret" and self._judge(o) != _PASS):
                self.out[j] = _Out("unk", o.state, o.reason + " (in a catch)")
        return {x._replace(escaped=True) if x.flagged or not x.passed else x for x in got}

    def _try(self, s: dict, state: _State) -> set:
        mark = len(self.out)
        entry = self._block(s.get("resources") or [], {state})
        falls = self._block(s["body"], entry)
        if not all([self._closes_safely(r) for r in s.get("resources") or []]):
            self._risk(state, f"line {s.get('line')}: closing a resource may deny")
        inner = self.out[mark:]
        del self.out[mark:]
        catches = s.get("catches") or []
        caught: list[set] = [set() for _ in catches]      # entered for certain, or by an unread call
        maybe: list[set] = [set() for _ in catches]       # entered by a throw, if the types fit
        thrown_here: set = set()      # catches entered by a `throw` written in the guard
        for o in inner:
            if o.kind == "throw" and catches:
                thrown = self._ancestors(o.expr["thrown"], self.f)
                unsure = False
                for i, c in enumerate(catches):
                    got = self._takes(c["types"], thrown)
                    if got == "yes":
                        if unsure:
                            maybe[i].add(o.state)
                        else:
                            caught[i].add(o.state)
                            thrown_here.add(i)
                        break
                    if got == "maybe":
                        unsure = True
                        maybe[i].add(o.state)
                else:
                    self.out.append(_Out("unk", o.state, o.reason + " (a catch may take it)")
                                    if unsure else o)
            elif o.kind == "risk" and catches:
                broad = False
                for i, c in enumerate(catches):
                    caught[i].add(o.state)
                    types = set(c["types"])
                    broad = broad or bool(types & {"Exception", "RuntimeException", "Throwable"})
                    if types & {"Exception", "Throwable"}:
                        break
                if not broad:
                    self.out.append(o)
            else:
                self.out.append(o)
        # A catch may also be reached from a call on the list above, which is not proof of anything.
        weak = any(d.get("k") in ("call", "new") and not self._is_pass_call(d)
                   for d in _walk([s.get("resources") or [], s["body"]]))
        for i, c in enumerate(catches):
            if caught[i]:
                got = self._block(c["body"], caught[i])
                if i not in thrown_here:
                    # swallowing what an unread call may throw is not a denial written here
                    got = {x if x.passed or x.flagged else x._replace(escaped=True) for x in got}
                falls |= got
            if maybe[i]:
                falls |= self._doubtful(c["body"], maybe[i])
            elif weak and not caught[i]:
                falls |= self._doubtful(c["body"], {state})
        if s.get("fin") and any(d.get("k") in ("break", "continue")
                                for d in _walk([s["body"], catches, s["fin"]])):
            reason = f"line {s.get('line')}: `break` or `continue` beside a `finally`"
            self.doubt.append(reason)
            self.out.append(_Out("unk", state, reason))
        fin = s.get("fin")
        if not fin:
            return falls
        # `finally` runs after every way out; what it does itself replaces that way out.
        pending = self.out[mark:]
        del self.out[mark:]
        if len(pending) > _MAX_PENDING:
            raise _TooDeep
        for o in pending:
            after = self._block(fin, {o.state})
            if after:
                self.out.append(o._replace(state=_State(
                    o.state.passed or all(a.passed for a in after),
                    o.state.flagged or any(a.flagged for a in after),
                    o.state.escaped or any(a.escaped for a in after))))
            elif o.kind in ("deny", "unk"):
                self.out.append(o)
        out: set = set()
        for st in sorted(falls):
            out |= self._block(fin, {st})
        return out

    # -- verdicts ----------------------------------------------------------

    def _judge(self, o: _Out) -> str:
        """Whether one way out of the method passes the request."""
        state, kind = o.state, self.kind
        # after a pass on one side of a condition, an early exit may be the other side only
        half = state.half and not state.flagged
        if o.kind == "throw":
            if state.passed:
                return _PASS
            return _UNK if state.escaped or half else _DENY
        if kind == "servlet_filter":
            if state.passed:
                # an error written before the request went on: neither a denial nor a clean pass
                return _UNK if state.flagged else _PASS
            return _UNK if state.escaped or (o.kind == "ret" and half) else _DENY
        if kind in ("jaxrs_filter", "helper"):
            return _UNK if state.flagged or state.escaped else _PASS
        if o.kind == "end" or o.expr is None:
            return _UNK
        if kind == "web_filter":
            got = self._mono(o.expr, state)
        elif kind == "authorization_manager":
            got = self._decision(o.expr)
        elif kind == "voter":
            got = self._vote(o.expr)
        else:
            got = self._truth(o.expr)
        return _UNK if got == _PASS and state.flagged else got

    @staticmethod
    def _either(a: str, b: str) -> str:
        """Two alternative results: a plain denial on either side stands."""
        if _DENY in (a, b):
            return _DENY
        return _PASS if a == b == _PASS else _UNK

    def _truth(self, e: dict, seen: frozenset = frozenset()) -> str:
        """`_PASS` when always true, `_DENY` when plainly able to be false."""
        key = id(e)
        if key not in self.truths:
            self.truths[key] = self._evaluate(e, seen)
        return self.truths[key]

    @_capped
    def _evaluate(self, e: dict, seen: frozenset) -> str:
        value = self._const(e)
        if value is not None:
            return _PASS if value else _DENY
        k = e.get("k")
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._truth(e["a" if fixed else "b"], seen)
            return self._either(self._truth(e["a"], seen), self._truth(e["b"], seen))
        if k == "unary" and e.get("op") == "!":
            inner = e.get("e")
            if inner.get("k") == "instanceof":
                return _DENY
            if inner.get("k") == "bin" and inner.get("op") in ("==", "!="):
                # a comparison that can be either way; a fixed one was folded above
                return _DENY if self._truth(inner, seen) == _DENY else _UNK
            return _UNK
        if k == "instanceof":
            return _DENY
        if k == "bin":
            op = e.get("op")
            if op in ("==", "!=", "<", ">", "<=", ">="):
                left, right = e["l"], e["r"]
                if (self._fixed(left) and self._fixed(right)) or left == right:
                    return _UNK
                for a, b in ((left, right), (right, left)):
                    if _lit(a) and a.get("t") == "null" and _name(b) in self.params:
                        return _UNK
                return _DENY
            if op == "&&":
                a, b = self._truth(e["l"], seen), self._truth(e["r"], seen)
                return self._either(a, b)
            if op == "||":
                a, b = self._truth(e["l"], seen), self._truth(e["r"], seen)
                if _PASS in (a, b):
                    return _PASS
                return _DENY if a == b == _DENY else _UNK
            return _UNK
        if k == "field" and _name(e.get("obj")) == "Boolean":
            return {"TRUE": _PASS, "FALSE": _DENY}.get(e.get("name"), _UNK)
        if k == "name":
            name = e["id"]
            if name in self.params or name in self.ambiguous \
                    or (name not in self.assigned and self._scope(name) == "local"):
                return _UNK
            if name in self.declared:
                values = self.assigned[name]
                if name in seen or any(v is None for v in values):
                    return _UNK
                got = [self._truth(v, seen | {name}) for v in values]
                if all(g == _PASS for g in got):
                    return _PASS
                return got[0] if len(got) == 1 else _UNK
            found = self._field(name)
            if found is None or name in self.assigned:
                return _UNK      # declared nowhere in the repo, or assigned on the way
            fld = found[0]
            if "final" not in fld.modifiers and (self._written(name, found[1]) or any(
                    a.name not in _PLAIN_ANNOTATIONS for a in fld.annotations)):
                return _UNK
            if _lit(fld.init) and fld.init.get("v") is False:
                return _DENY if "final" in fld.modifiers or _strip(fld.type) in ("boolean", "Boolean") \
                    else _UNK
            if "final" not in fld.modifiers and fld.init is None \
                    and _strip(fld.type) in ("boolean", "Boolean"):
                return _DENY
            return _UNK
        if k == "call":
            targets = self._targets(e)
            if targets:
                got = [self._callee(o, x, "boolean")[1] for o, x in targets]
                if all(g == _DENY for g in got):
                    return _DENY
                return _PASS if all(g == _PASS for g in got) else _UNK
            obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
            if name in _STRING_TESTS and obj is not None and _name(obj) != "Objects" and self._harmless(e) \
                    and not (self._fixed(obj) and all(self._fixed(a) for a in args)):
                return _DENY
            if _name(obj) == "Objects" and name in ("equals", "nonNull", "isNull") \
                    and self._harmless(e) and not all(self._fixed(a) for a in args):
                return _DENY
        return _UNK

    @_capped
    def _vote(self, e: dict) -> str:
        k = e.get("k")
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._vote(e["a" if fixed else "b"])
            return self._either(self._vote(e["a"]), self._vote(e["b"]))
        if k == "lit" and e.get("t") == "int":
            return _PASS if e["v"] == 1 else _UNK
        if k == "unary" and e.get("op") == "-" and _lit(e.get("e")) and e["e"].get("v") == 1:
            return _DENY
        name = e.get("name") if k == "field" else _name(e)
        if name in ("ACCESS_GRANTED", "ACCESS_DENIED"):
            found = self._field(name) if k == "name" else None
            if found is not None or name in self.locals or name in self.params:
                return _UNK
            return _PASS if name == "ACCESS_GRANTED" else _DENY
        return _UNK

    @_capped
    def _decision(self, e: dict) -> str:
        k = e.get("k")
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._decision(e["a" if fixed else "b"])
            return self._either(self._decision(e["a"]), self._decision(e["b"]))
        if k == "new" and not e.get("anon") and _strip(e.get("type")) == "AuthorizationDecision" \
                and len(e.get("args") or []) == 1 \
                and self.index.resolve_type("AuthorizationDecision", self.f) is None:
            return self._truth(e["args"][0])
        if k == "call" and _name(e.get("obj")) == "Mono":
            name, args = e.get("name"), e.get("args") or []
            if name == "just" and len(args) == 1:
                return self._decision(args[0])
            if name in ("error", "empty"):
                return _DENY
        return _UNK

    @_capped
    def _mono(self, e: dict, state: _State) -> str:
        """The return value of a `WebFilter.filter`; also walks it."""
        if e.get("k") == "cond":
            state = self._expr(e["c"], state)
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._mono(e["a" if fixed else "b"], state)
            return self._either(self._mono(e["a"], state), self._mono(e["b"], state))
        operators: list[dict] = []
        cur = e
        while cur.get("k") == "call" and cur.get("obj") is not None:
            if _name(cur["obj"]) == self.chain and cur.get("name") == "filter" and len(cur["args"]) == 1:
                after = state
                for a in cur["args"]:
                    after = self._expr(a, after)
                for op in operators:
                    for a in op["args"]:
                        if a.get("k") != "lambda":
                            after = self._expr(a, after)
                return _PASS
            if cur.get("name") not in _OPERATORS:
                break
            operators.append(cur)
            cur = cur["obj"]
        after = self._expr(e, state)
        if after.escaped:
            return _UNK
        obj, name = e.get("obj"), e.get("name")
        if e.get("k") == "call":
            if _name(obj) == "Mono" and name in ("error", "empty"):
                return _DENY
            if name in ("setComplete", "writeWith") and self._web_rooted(obj):
                return _DENY
        if _lit(e) and e.get("t") == "null":
            return _DENY
        return _UNK

    def run(self) -> tuple[str, str]:
        if self.body is None:
            return UNKNOWN, "the method has no body"
        if self.m.partial:
            return UNKNOWN, "the method has syntax errors"
        if any(d.get("k") == "unknown" for d in _walk(self.body)):
            return UNKNOWN, "the method has code that was not understood"
        if self.kind in _CHAIN_CALL and self.chain is None:
            return UNKNOWN, "no chain parameter"
        unsure = next((n for n in self._value_names() if n in self.ambiguous), None)
        foreign = next(filter(None, map(self._foreign, _values(self.body))), None)
        if foreign is not None:
            self.doubt.append(f"a value reads {foreign!r}, which is not declared where it can be seen")
        if any(self._unfolded(d) for d in _walk(self.body)):
            # a branch that may never be taken must not count as a denial
            self.doubt.append("a comparison of constants whose outcome is not known")
        self.statements = {id(d.get("e")) for d in _walk(self.body) if d.get("k") == "expr"}
        if unsure is not None:
            self.doubt.append(f"which {unsure!r} a value reads is not certain")
        for st in sorted(self._block(self.body, {_State()})):
            self.out.append(_Out("end", st, "the end of the method is reached"))
        denies, unknowns, ways = [], [], 0
        for o in list(self.out):
            if o.kind == "deny":
                denies.append(o.reason)
            elif o.kind in ("risk", "unk"):
                unknowns.append(o.reason)
            else:
                ways += 1
                got = self._judge(o)
                if got == _DENY:
                    denies.append(f"{o.reason} without passing the request on")
                elif got == _UNK:
                    unknowns.append(f"{o.reason}; whether that passes is not known")
        # walking a returned value can add entries
        known = set(unknowns)
        unknowns += [o.reason for o in self.out if o.kind in ("risk", "unk") and o.reason not in known]
        if self.kind in _ANON_KINDS and not self.depth:
            # seeing that it can fail is not enough: every way to grant must test identity or rights
            if (denies or unknowns) and self._identity_only():
                return MAY, denies[0] if denies else "every way to grant tests identity or rights"
            if denies and not unknowns:
                return UNKNOWN, "no role, anonymous, principal or ownership test decides every grant"
        elif denies:
            return MAY, denies[0]
        if unknowns:
            return UNKNOWN, unknowns[0]
        if not ways:
            return UNKNOWN, "no way out of the method was found"
        return NEVER, "every path passes the request on"


# ---------------------------------------------------------------- entry points

def _closures(model) -> tuple[frozenset, bool, list]:
    """(parameter counts of every lambda, whether there is a method reference, `@Bean` return types)."""
    cached = model.cache.get("guard_closures")
    if cached is None:
        arities, mref, beans = set(), False, []
        for f in model.files:
            for t in iter_types(f):
                roots: list = [x.init for x in t.fields]
                for x in t.methods:
                    if x.synthetic == "lambda":
                        arities.add(len(x.params))
                    else:
                        roots.append(x.body)
                    if x.return_type and any(a.name == "Bean" for a in x.annotations):
                        beans.append((x.return_type, f))
                mref = mref or any(d.get("k") == "mref" for d in _walk(roots))
        cached = model.cache["guard_closures"] = (frozenset(arities), mref, beans)
    return cached


def _skips_requests(model, t: TypeDecl) -> bool:
    """Whether the filter may be switched off per request by `shouldNotFilter`."""
    for c in [t] + model.index.supertypes(t):
        hits = [x for x in c.methods if x.name == "shouldNotFilter" and len(x.params) == 1]
        if hits:
            body = hits[0].body
            return not (len(hits) == 1 and not hits[0].partial and body is not None and len(body) == 1
                        and body[0].get("k") == "return" and _lit(body[0].get("e"))
                        and body[0]["e"].get("v") is False)
    return False


def _failed(exc: Exception) -> tuple[str, str]:
    return UNKNOWN, f"analysis error: {type(exc).__name__}"


def _analyse(model, f: FileIR, t: TypeDecl, owner: TypeDecl, m: Method, kind: str,
             body: list | None, params: list[tuple[str, str]]) -> tuple[str, str]:
    saw: list = []
    doubt: list = []

    def walk(anon: bool) -> tuple[str, str]:
        return _Method(model, f, t, owner, m, kind, body, params, 0, frozenset((id(m),)),
                       anon, saw, doubt, {}).run()

    try:
        result = walk(False)
        if kind in _ANON_KINDS and saw:
            # an anonymous token is "authenticated": judge again with that taken as true
            result = walk(True)
            if result[0] == NEVER:
                return UNKNOWN, "the only denial depends on isAuthenticated(), true for anonymous users"
    except (_TooDeep, RecursionError):
        return UNKNOWN, "too deep or too large to analyse"
    except Exception as exc:  # noqa: BLE001 -- one guard must never fail a scan
        return _failed(exc)
    if doubt and result[0] == MAY:
        # a denial that rests on a value this walk cannot read is not proof of one
        return UNKNOWN, doubt[0]
    return result


def _owner_of(model, t: TypeDecl, m: Method) -> TypeDecl:
    for cand in [t] + model.index.supertypes(t):
        if any(x is m for x in cand.methods):
            return cand
    return t


def check_method(model, f: FileIR, t: TypeDecl, m: Method, kind: str) -> tuple[str, str]:
    """(verdict, reason) for method `m`, run on an instance of `t`, as a guard of `kind`."""
    try:
        owner = _owner_of(model, t, m)
        return _analyse(model, model.index.file_of(owner), t, owner, m, kind, m.body,
                        [(p.name, _strip(p.type)) for p in m.params])
    except Exception as exc:  # noqa: BLE001
        return _failed(exc)


def check_lambda(model, f: FileIR, t: TypeDecl, m: Method, lam: dict, kind: str) -> tuple[str, str]:
    """(verdict, reason) for the lambda `lam`, written in method `m` of `t`."""
    try:
        closure = next((x for x in t.methods if x.name == lam.get("method")), None)
        if closure is None:
            return UNKNOWN, "the lambda was not lowered"
        body = closure.body
        if kind == "servlet_filter" and not isinstance(lam.get("body"), list) and body:
            body = [{**body[0], "k": "expr"}]     # `Filter` is void: the expression returns nothing
        return _analyse(model, f, t, t, closure, kind, body,
                        [(p.name, _strip(p.type)) for p in closure.params])
    except Exception as exc:  # noqa: BLE001
        return _failed(exc)


def _find(model, t: TypeDecl, kind: str) -> list[tuple[TypeDecl, Method]]:
    """The implementations of the kind's method: the nearest one with a body."""
    index = model.index
    chain = [t] + index.supertypes(t)
    chain = [c for c in chain if c.kind != "interface"] + [c for c in chain if c.kind == "interface"]
    specs = _KIND_METHODS[kind]
    if kind == "servlet_filter" and "OncePerRequestFilter" not in _type_names(model, t):
        specs = tuple(reversed(specs))
    for name, counts in specs:
        groups = [(n,) for n in counts] if kind == "permission_evaluator" else [counts]
        found: list[tuple[TypeDecl, Method]] = []
        for group in groups:
            for c in chain:
                hits = [(c, x) for x in c.methods
                        if x.name == name and len(x.params) in group and x.body is not None
                        and not x.is_constructor and "static" not in x.modifiers]
                if hits:
                    found += hits
                    break
        if found:
            return found
    return []


def _type_names(model, t: TypeDecl) -> set[str]:
    """Framework type names among the supertypes of `t` (a name the repo declares is not one)."""
    out: set[str] = set()
    for c in [t] + model.index.supertypes(t):
        cf = model.index.file_of(c)
        for n in list(c.extends) + list(c.implements):
            if model.index.resolve_type(n, cf) is None:
                out.add(_strip(n))
    return out


def _facts(declarations: list[TypeDecl]) -> tuple[bool, bool]:
    """(auth_related, populates_context) from the names and string literals of the types."""
    auth = populates = False
    for t in declarations:
        texts = [t.name] + [fl.name for fl in t.fields] + [fl.type for fl in t.fields]
        roots: list = [fl.init for fl in t.fields]
        for m in t.methods:
            texts += [p.type for p in m.params] + [p.name for p in m.params]
            roots.append(m.body)
        for d in _walk(roots):
            texts += [v for key in ("id", "name", "type", "v") if isinstance(v := d.get(key), str)]
            if d.get("k") == "call":
                name = d.get("name")
                if name in ("setAuthentication", "setContext", "setSecurityContext"):
                    populates = True
                elif name in ("withAuthentication", "withSecurityContext"):
                    recv = d.get("obj") or {}
                    populates = populates or "ContextHolder" in str(recv.get("id") or recv.get("name"))
        auth = auth or any(_AUTH_RE.search(x) for x in texts)
    return auth, populates


def classify(model, f: FileIR, t: TypeDecl, kind: str) -> Guard | None:
    """The guard `t` is as `kind`, or None when no type in its line declares the method."""
    found = _find(model, t, kind)
    line_of_types = [t] + model.index.supertypes(t)
    if not found:
        broken = any(overlaps(model.index.file_of(c).error_regions, c.line, c.end_line)
                     for c in line_of_types)
        if not broken:
            return None
        auth, populates = _facts(line_of_types)
        return Guard(kind, t.name, t.qualified, _KIND_METHODS[kind][0][0], t.file, t.line, UNKNOWN,
                     auth, populates, "the type has syntax errors and the method was not found")
    results = [(check_method(model, f, t, m, kind), owner, m) for owner, m in found]
    if kind == "permission_evaluator":
        order = {NEVER: 0, UNKNOWN: 1, MAY: 2}
        (verdict, reason), owner, m = min(results, key=lambda r: order[r[0][0]])
    else:
        (verdict, reason), owner, m = results[0]
        if len(results) > 1:
            verdict, reason = UNKNOWN, f"several {m.name} methods"
    if kind == "servlet_filter" and verdict == MAY and _skips_requests(model, t):
        verdict, reason = UNKNOWN, "shouldNotFilter can let requests past the filter"
    owners = [owner for _, owner, _ in results]
    auth, populates = _facts([t] + [o for o in owners if o is not t])
    name = t.name
    if name.startswith("$"):
        outer = [x for x in (t.outer or "").split(".") if x and not x.startswith("$")]
        name = f"{outer[-1]} anonymous" if outer else "anonymous"
    return Guard(kind, name, t.qualified, m.name, owner.file, m.line, verdict, auth, populates,
                 reason)


_ASYNC = ("Uni", "CompletionStage", "CompletableFuture", "Multi", "Publisher")


def _server_filters(model, f: FileIR, t: TypeDecl) -> list[Guard]:
    """The `@ServerRequestFilter` methods of a class. They pass by returning nothing; a returned
    value is a response, which ends the request."""
    out = []
    for m in t.methods:
        if m.body is None or not any(a.name.rsplit(".", 1)[-1] == "ServerRequestFilter"
                                     and model.index.resolve_type(a.name, f) is None for a in m.annotations):
            continue
        verdict, reason = check_method(model, f, t, m, "jaxrs_filter")
        nothing = all(e is None or _lit(e) and e.get("t") == "null"
                      or e.get("k") == "call" and e.get("name") == "empty"
                      and _name(e.get("obj")) == "Optional" for e in _returns(m.body))
        if any(word in _ASYNC for word in re.findall(r"\w+", m.return_type or "")):
            verdict, reason = UNKNOWN, "it returns an asynchronous result, which may refuse the request"
        elif not nothing and verdict == NEVER:
            verdict, reason = UNKNOWN, "it returns a value, which ends the request with that response"
        auth, populates = _facts([t])
        out.append(Guard("jaxrs_filter", t.name, t.qualified, m.name, t.file, m.line, verdict, auth,
                         populates, reason, True))
    return out


def discover(model) -> list[Guard]:
    """Every guard in the project, sorted by file and line."""
    cached = model.cache.get("guards")
    if cached is None:
        cached = []
        for f in model.files:
            for t in iter_types(f):
                if t.kind in ("interface", "annotation") or "abstract" in t.modifiers:
                    continue
                names = _type_names(model, t)
                cached.extend(_server_filters(model, f, t))
                for kind, types in _KIND_TYPES.items():
                    if names.intersection(types):
                        try:
                            guard = classify(model, f, t, kind)
                        except Exception as exc:  # noqa: BLE001 -- the other guards are still reported
                            # whether it concerns access cannot be read, so it is taken that it does
                            guard = Guard(kind, t.name, t.qualified, _KIND_METHODS[kind][0][0], t.file,
                                          t.line, _failed(exc)[0], True, False, _failed(exc)[1])
                        if guard is not None:
                            cached.append(guard)
        cached.sort(key=lambda g: (g.file, g.line, g.qualified, g.kind))
        model.cache["guards"] = cached
    return list(cached)


# ---------------------------------------------------------------- registrations and references
# Which requests a filter or interceptor sees, and which implementation a bean check or an
# `access(...)` manager names. Nothing here judges a guard: that is the walk above.

_STEREOTYPES = frozenset(("Component", "Service", "Repository", "Controller", "RestController",
                          "Configuration", "Named"))
_FILTER_KINDS = ("servlet_filter", "web_filter")
_ADD_FILTER = ("addFilter", "addFilterBefore", "addFilterAfter", "addFilterAt")
_MANAGER_TYPES = ("AuthorizationManager", "ReactiveAuthorizationManager")


@dataclass
class Registration:
    guard: Guard
    patterns: list[str] | None    # None: every path
    excludes: list[str]
    resolved: bool                # False: it may or may not apply
    reason: str                   # how it is registered
    module: str
    how: str = ""                 # JAX-RS filters: provider / server / listed / dynamic / external


class Check(NamedTuple):
    """The verdict on one bean check method or one `access(...)` manager."""
    verdict: str
    reason: str
    label: str = ""
    file: str = ""
    line: int = 0
    populates: bool = False


def _sources(model):
    """(file, type, method) for every written method; lambda bodies are part of their method."""
    for f in model.files:
        for t in iter_types(f):
            for m in t.methods:
                if m.synthetic is None and m.body is not None:
                    yield f, t, m


def _by_qualified(model) -> dict:
    out = model.cache.get("guard_qualified")
    if out is None:
        out = model.cache["guard_qualified"] = {}
        for f in model.files:
            for t in iter_types(f):
                out.setdefault(t.qualified, t)
    return out


def _ann_names(model, annotations, f: FileIR) -> set[str]:
    return {n.rsplit(".", 1)[-1] for a in annotations for n in model.index.annotation_names(a, f)}


def _conditional(model, t: TypeDecl, m: Method | None = None) -> bool:
    names = _ann_names(model, list(t.annotations) + list(m.annotations if m else []),
                       model.index.file_of(t))
    return any(n == "Profile" or n.startswith("Conditional") for n in names)


def _concrete(t: TypeDecl | None) -> bool:
    return t is not None and t.kind not in ("interface", "annotation") and "abstract" not in t.modifiers


def _returns(body) -> list:
    """The values returned by a method body itself (lambda and anonymous class bodies apart)."""
    out, todo = [], [body or []]
    while todo:
        n = todo.pop()
        if isinstance(n, list):
            todo.extend(reversed(n))
        elif isinstance(n, dict) and n.get("k") != "lambda":
            if n.get("k") == "return":
                out.append(n.get("e"))
            else:
                todo.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))
    return out


def _new_type(model, e, f: FileIR) -> TypeDecl | None:
    """The exact in-repo type a `new` expression creates."""
    if not isinstance(e, dict) or e.get("k") != "new":
        return None
    if e.get("anon"):
        return _by_qualified(model).get(e["anon"])
    return model.index.resolve_type(e.get("type") or "", f)


def _written_type(model, e, f: FileIR, t: TypeDecl, m: Method, depth: int = 0):
    """(type text, in-repo type | None) of the object `e` stands for, as far as it is written."""
    if not isinstance(e, dict) or depth > 3:
        return "", None
    k = e.get("k")
    if k == "new":
        return _strip(e.get("type")), _new_type(model, e, f)
    if k == "cast":
        return _written_type(model, e.get("e"), f, t, m, depth + 1)
    name = e.get("id") if k == "name" else None
    if k == "field" and (e.get("obj") or {}).get("k") == "this":
        name = e.get("name")
    if name:
        for d in _walk(m.body or []):
            if d.get("k") == "local" and d.get("name") == name:
                got = _written_type(model, d.get("init"), f, t, m, depth + 1)
                if got[1] is not None:
                    return got
                ty = _strip(d.get("type"))
                return (got if ty in ("", "var") else (ty, model.index.resolve_type(ty, f)))
        ty = next((p.type for p in m.params if p.name == name), None)
        ty = ty or next((x.type for x in t.fields if x.name == name), None)
        ty = _strip(ty)
        return ty, model.index.resolve_type(ty, f) if ty else None
    if k == "call" and (e.get("obj") is None or e["obj"].get("k") == "this"):
        hits = [x for x in t.methods if x.name == e.get("name") and x.synthetic is None]
        if len(hits) == 1:
            made = [_new_type(model, r, f) for r in _returns(hits[0].body)]
            if len(made) == 1 and made[0] is not None:
                return made[0].name, made[0]
            ty = _strip(hits[0].return_type)
            return ty, model.index.resolve_type(ty, f)
    return "", None


def _produced(model, f: FileIR, m: Method) -> list[TypeDecl]:
    """The in-repo types a `@Bean` method may hand out."""
    out = [_new_type(model, r, f) for r in _returns(m.body)]
    out.append(model.index.resolve_type(_strip(m.return_type), f))
    return [x for x in out if x is not None]


def _bean_methods(model) -> list:
    out = model.cache.get("guard_bean_methods")
    if out is None:
        out = model.cache["guard_bean_methods"] = [
            (f, t, m) for f, t, m in _sources(model)
            if "Bean" in _ann_names(model, m.annotations, f)]
    return out


def _is_component(model, t: TypeDecl) -> bool:
    return bool(_ann_names(model, t.annotations, model.index.file_of(t)) & _STEREOTYPES)


def is_bean(model, t: TypeDecl) -> bool:
    made = model.cache.get("guard_beans")
    if made is None:
        made = model.cache["guard_beans"] = {id(x) for f, _, m in _bean_methods(model)
                                             for x in _produced(model, f, m)}
    return id(t) in made or _is_component(model, t)


def referenced(model, t: TypeDecl) -> bool:
    """Whether the type is a bean or is created somewhere in the project."""
    news = model.cache.get("guard_news")
    if news is None:
        news = model.cache["guard_news"] = set()
        for f, _, m in _sources(model):
            news |= {id(x) for d in _walk(m.body) if (x := _new_type(model, d, f)) is not None}
        for f in model.files:
            for x in iter_types(f):
                for fl in x.fields:
                    news |= {id(y) for d in _walk(fl.init) if (y := _new_type(model, d, f)) is not None}
    return id(t) in news or is_bean(model, t)


# -- interceptors

def interceptor_calls(model) -> list[dict]:
    """Every `addInterceptor(...)` in an `addInterceptors` method, with the builder calls on it."""
    cached = model.cache.get("interceptor_calls")
    if cached is not None:
        return cached
    cached = model.cache["interceptor_calls"] = []
    for f, t, m in _sources(model):
        if m.name != "addInterceptors":
            continue
        calls = [d for d in _walk(m.body) if d.get("k") == "call"]
        above: dict[int, list] = {}
        for c in calls:
            cur = c.get("obj")
            while isinstance(cur, dict) and cur.get("k") == "call":
                if cur.get("name") == "addInterceptor":
                    above.setdefault(id(cur), []).append(c)
                cur = cur.get("obj")
        statements = {id(d.get("e")) for d in _walk(m.body) if d.get("k") == "expr"}
        top = {id(s.get("e")) for s in m.body if s.get("k") == "expr"}
        for c in calls:
            if c.get("name") != "addInterceptor" or not c.get("args"):
                continue
            chain = above.get(id(c), [])
            outer = next((u for u in chain if id(u) in statements), None) or (c if not chain else None)
            cached.append({"target": c["args"][0], "chain": chain, "f": f, "t": t, "m": m,
                           "held": outer is None or id(outer) not in statements,
                           "conditional": outer is None or id(outer) not in top})
    return cached


def _texts(model, args: list, f: FileIR, t: TypeDecl, m: Method) -> tuple[list[str], bool]:
    """(the path patterns written in `args`, whether all of them could be read)."""
    out, ok = [], True
    for a in args:
        if a.get("k") == "call" and a.get("name") in ("of", "asList") \
                and _name(a.get("obj")) in ("List", "Set", "Arrays"):
            got, good = _texts(model, a.get("args") or [], f, t, m)
            out += got
            ok = ok and good
            continue
        values = model.index.string_values(a, f, t, m=m)
        if values is None:
            ok = False
        else:
            out += values
    return out, ok


def _unread_guard(kind: str, name: str, f: FileIR, line: int) -> Guard | None:
    """A registered guard whose code is not in the repository, when its name is about access."""
    if not name or not _AUTH_RE.search(name):
        return None
    return Guard(kind, name, name, _KIND_METHODS[kind][0][0], f.path, line, UNKNOWN, True, False,
                 "its code is not in the scan")


def _guards_of(model, kinds: tuple, name: str, target: TypeDecl | None, f: FileIR, line: int) -> list:
    if target is not None:
        found = [g for g in discover(model) if g.qualified == target.qualified and g.kind in kinds]
        if found:
            return found
        name = target.name
    got = _unread_guard(kinds[0], name, f, line)
    return [got] if got else []


def _interceptor_registrations(model) -> list[Registration]:
    out = []
    for c in interceptor_calls(model):
        f, t, m = c["f"], c["t"], c["m"]
        name, target = _written_type(model, c["target"], f, t, m)
        line = c["target"].get("line") or m.line
        include = [a for u in c["chain"] if u["name"] == "addPathPatterns" for a in u.get("args") or []]
        exclude = [a for u in c["chain"] if u["name"] == "excludePathPatterns" for a in u.get("args") or []]
        patterns, ok = _texts(model, include, f, t, m)
        excludes, ok_excluded = _texts(model, exclude, f, t, m)
        resolved = ok and ok_excluded and not c["held"] and not c["conditional"] \
            and not _conditional(model, t, m) \
            and all(u["name"] in ("addPathPatterns", "excludePathPatterns", "order") for u in c["chain"])
        every = not include or not ok or c["held"]
        if c["held"] or any(u["name"] == "pathMatcher" for u in c["chain"]):
            every, excludes = True, []
        for g in _guards_of(model, ("interceptor",), name, target, f, line):
            out.append(Registration(g, None if every else patterns, excludes, resolved,
                                    f"addInterceptor in {t.name}.addInterceptors ({f.path}:{line})",
                                    model.module_of(f.path).dir))
    return out


# -- filters

_REGISTERING = ("setEnabled", "addUrlPatterns", "setUrlPatterns", "setFilter", "addServletNames",
                "setServletNames", "addServletRegistrationBeans", "setServletRegistrationBeans")


def _changes_in_closures(model, m: Method, targets: list) -> bool:
    """Whether a lambda or anonymous class, other than a filter value, changes a registration:
    the change is then conditional."""
    values = {id(v) for v in (_closure_value(model, e, m) or e for e in targets)}
    stack, closures = [m.body], []
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(n)
        elif isinstance(n, dict) and id(n) not in values:
            if n.get("k") == "lambda":
                closures.append(n)
            elif n.get("anon"):   # its methods are lowered into a type of their own
                anon = _by_qualified(model).get(n["anon"])
                closures += [x.body for x in anon.methods] if anon else []
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
    return any(d.get("k") == "call" and d.get("name") in _REGISTERING
               for x in closures for d in _walk(x))


def _registration_beans(model) -> list[dict]:
    """What each method that builds a `FilterRegistrationBean` does with it."""
    out = []
    for f, t, m in _sources(model):
        nodes = list(_walk(m.body))
        news = [d for d in nodes if d.get("k") == "new"
                and _strip(d.get("type")).endswith("FilterRegistrationBean")]
        calls: dict[str, list] = {}
        for d in nodes:
            if d.get("k") == "call":
                calls.setdefault(d.get("name"), []).append(d)
        returned = _strip(m.return_type).endswith("FilterRegistrationBean")
        if not news and not (returned and "setFilter" in calls):
            continue
        targets = [d["args"][0] for d in news if d.get("args")]
        targets += [c["args"][0] for c in calls.get("setFilter", []) if c.get("args")]
        adds = calls.get("addUrlPatterns", []) + calls.get("setUrlPatterns", [])
        patterns, ok = _texts(model, [a for c in adds for a in c.get("args") or []], f, t, m)
        enabled = [c["args"][0] for c in calls.get("setEnabled", []) if c.get("args")]
        off = [a for a in enabled if _lit(a) and a.get("v") is False]
        # several beans in one method, or a condition around a call, cannot be told apart
        branches = any(d.get("k") in ("if", "for", "foreach", "while", "do", "switch", "try", "cond")
                       for d in _own(m.body))   # a filter lambda may branch
        sure = len(news) <= 1 and not branches and not _conditional(model, t, m) \
            and not _changes_in_closures(model, m, targets)
        by_name = any(n in calls for n in ("addServletNames", "setServletNames",
                                           "addServletRegistrationBeans",
                                           "setServletRegistrationBeans"))
        out.append({"f": f, "t": t, "m": m, "targets": targets,
                    "patterns": patterns if adds and ok and sure else None,
                    "resolved": ok and sure and not by_name and len(off) == len(enabled) == 0,
                    "disabled": sure and bool(off) and len(off) == len(enabled)})
    return out


# -- filters written as a lambda or a method reference

def _closure_value(model, e, m: Method) -> dict | None:
    """The lambda or method reference `e` stands for in `m`."""
    if isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    if isinstance(e, dict) and e.get("k") == "name":
        e = next((d.get("init") for d in _walk(m.body or [])
                  if d.get("k") == "local" and d.get("name") == e.get("id")), None)
    return e if isinstance(e, dict) and e.get("k") in ("lambda", "mref") else None


def _passes_only(method: Method, kind: str) -> bool:
    """Whether the whole body hands the request on: a filter with no other purpose."""
    body, pos = method.body or [], _CHAIN_POSITION[kind]
    if len(body) != 1 or len(method.params) <= pos or body[0].get("k") not in ("expr", "return"):
        return False
    e = body[0].get("e") or {}
    return e.get("k") == "call" and e.get("name") == _CHAIN_CALL[kind][0] \
        and _name(e.get("obj")) == method.params[pos].name \
        and [_name(a) for a in e.get("args") or []] == [x.name for x in method.params[:pos]]


def _closure_guard(model, f: FileIR, t: TypeDecl, m: Method, e: dict, kind: str) -> Guard:
    line = e.get("line") or m.line
    run, verdict, reason = None, UNKNOWN, "its code is not in the scan"
    if e["k"] == "lambda":
        run = next((x for x in t.methods if x.name == e.get("method")), None)
        verdict, reason = check_lambda(model, f, t, m, e, kind)
    else:
        obj = e.get("obj")
        target = t if isinstance(obj, dict) and obj.get("k") == "this" else None
        if target is None:
            written = e.get("type") or _dotted(obj)
            target = model.index.resolve_type(written, f) if written else None
        if target is None and obj is not None:
            target = _written_type(model, obj, f, t, m)[1]
        if target is not None:
            hits = [x for c in [target] + model.index.supertypes(target) for x in c.methods
                    if x.name == e.get("name") and x.body is not None
                    and len(x.params) == _CHAIN_POSITION[kind] + 1]
            if len(hits) == 1:
                run = hits[0]
                verdict, reason = check_method(model, model.index.file_of(target), target, run, kind)
    # the facts of the written code and of the name it is declared under
    seen = TypeDecl(name=m.name, kind="class", package=t.package, qualified=t.qualified,
                    annotations=[], modifiers=set(), extends=[], implements=[], fields=[],
                    methods=[run] if run else [], inner=[], file=t.file, line=line, end_line=line)
    auth, populates = _facts([seen])
    auth = auth or (run is not None and _passes_only(run, kind))
    return Guard(kind, m.name, f"{t.qualified}#{m.name}:{line}", m.name, t.file, line, verdict,
                 auth, populates, reason)


def _closure_kind(model, ty: str | None, f: FileIR) -> str | None:
    name = _strip(ty)
    if not name or model.index.resolve_type(name, f) is not None:
        return None
    short = name.rsplit(".", 1)[-1]
    return next((k for k in _FILTER_KINDS if short in _KIND_TYPES[k]), None)


def _closure_beans(model) -> list:
    """(guard, type, method) for every `@Bean` filter written as a lambda or method reference."""
    out = []
    for f, t, m in _bean_methods(model):
        kind = _closure_kind(model, m.return_type, f)
        if kind is None:
            continue
        for value in _returns(m.body):
            e = _closure_value(model, value, m)
            if e is not None:
                out.append((_closure_guard(model, f, t, m, e, kind), t, m))
    return out


def _closure_target(model, e, f: FileIR, t: TypeDecl, m: Method, beans: list,
                    kind: str = "servlet_filter") -> tuple[list[Guard], bool]:
    """(the closure guards `e` hands to a registration, whether they are beans of their own)."""
    value = _closure_value(model, e, m)
    if value is not None:
        return [_closure_guard(model, f, t, m, value, kind)], False
    name = None
    if isinstance(e, dict) and e.get("k") == "call" and (e.get("obj") is None or e["obj"].get("k") == "this"):
        name = e.get("name")
        return [g for g, x, y in beans if x is t and y.name == name], True
    if isinstance(e, dict) and e.get("k") == "name":
        ty = _written_type(model, e, f, t, m)[0]
        if not ty or _closure_kind(model, ty, f):     # `AuthFilter f` is not the `Filter` bean `f`
            name = e.get("id")
    return [g for g, _, y in beans if y.name == name], True


def _filter_registrations(model) -> list[Registration]:
    from checks.javaengine import auth_servlet, security_spring      # import this module in turn

    found = [g for g in discover(model) if g.kind in _FILTER_KINDS]
    built: dict[str, list] = {}
    external: list = []
    beans = _closure_beans(model)
    inline: list = []
    for b in _registration_beans(model):
        for target in b["targets"]:
            closures, own_bean = _closure_target(model, target, b["f"], b["t"], b["m"], beans)
            for g in closures:
                if own_bean:
                    built.setdefault(g.qualified, []).append(b)
                else:
                    inline.append((g, b))
            if closures:
                continue
            name, t = _written_type(model, target, b["f"], b["t"], b["m"])
            if t is not None:
                built.setdefault(t.qualified, []).append(b)
            if t is None or not any(g.qualified == t.qualified for g in found):
                external.append((b, name or (t.name if t else ""), t))
    out = []

    def add(g, patterns, resolved, reason, path):
        out.append(Registration(g, patterns, [], resolved, reason, model.module_of(path).dir))

    def from_bean(g, b):
        line = b["m"].line
        add(g, b["patterns"], b["resolved"],
            f"FilterRegistrationBean in {b['t'].name}.{b['m'].name} ({b['f'].path}:{line})", b["f"].path)

    types = _by_qualified(model)
    for g in found:
        t = types.get(g.qualified)
        if t is None:
            continue
        if g.qualified in built:
            for b in built[g.qualified]:
                if not b["disabled"]:
                    from_bean(g, b)
        elif is_bean(model, t):
            add(g, None, True, "a filter bean", t.file)
        for a in t.annotations:
            if a.name.rsplit(".", 1)[-1] != "WebFilter" or model.index.resolve_type(a.name, model.index.file_of(t)):
                continue
            f = model.index.file_of(t)
            exprs = [a.args[k] for k in ("value", "urlPatterns") if k in a.args]
            values = [model.index.string_values(e, f, t) for e in exprs]
            ok = bool(exprs) and all(v is not None for v in values)
            add(g, [p for v in values for p in v] if ok else None,
                ok and auth_servlet.web_filter_certain(model, t), "@WebFilter", t.file)
        if g.kind == "servlet_filter":
            for patterns, certain, reason, module in auth_servlet.web_registrations(model, g, t):
                out.append(Registration(g, patterns, [], certain, reason, module))
    for g, _, m in beans:
        if g.qualified not in built:
            add(g, None, True, "a filter bean", g.file)
        for b in built.get(g.qualified, []):
            if not b["disabled"]:
                from_bean(g, b)
    for g, b in inline:
        if not b["disabled"]:
            from_bean(g, b)
    for b, name, t in external:
        if not b["disabled"]:
            for g in _guards_of(model, ("servlet_filter",), name, t, b["f"], b["m"].line):
                if t is None or g.qualified not in built or not any(x.guard is g for x in out):
                    from_bean(g, b)
    chains = security_spring.build(model).chains
    for f, t, m in _sources(model):
        for d in _walk(m.body):
            if d.get("k") != "call" or d.get("name") not in _ADD_FILTER or not d.get("args"):
                continue
            name, target = _written_type(model, d["args"][0], f, t, m)
            line = d.get("line") or m.line
            anything = any(c.file == f.path and c.line == m.line and c.matchers is None
                           and c.matchers_resolved for c in chains)
            closures = _closure_target(model, d["args"][0], f, t, m, beans)[0]
            for g in closures or _guards_of(model, _FILTER_KINDS, name, target, f, line):
                add(g, None, anything, f"{d['name']} in {t.name}.{m.name} ({f.path}:{line})", f.path)
    return out


# -- JAX-RS request filters

_JAXRS_REGISTER = ("register", "registerClasses", "registerInstances")


def _jaxrs_registrations(model) -> list[Registration]:
    """Where JAX-RS request filters are registered. Whether one certainly applies depends on the
    deployment unit and is decided by `auth_jaxrs`."""
    types = _by_qualified(model)
    out: dict[tuple, Registration] = {}

    def add(g: Guard, how: str, reason: str, path: str) -> None:
        module = model.module_of(path).dir
        out.setdefault((g.qualified, g.method, g.line, how, module),
                       Registration(g, None, [], how in ("provider", "server"), reason, module, how))

    mine = [g for g in discover(model) if g.kind == "jaxrs_filter"]
    for g in mine:
        t = types.get(g.qualified)
        if t is None:
            continue
        if g.server:
            add(g, "server", "@ServerRequestFilter", g.file)
        elif any(a.name.rsplit(".", 1)[-1] == "Provider" and model.index.resolve_type(
                a.name, model.index.file_of(t)) is None for a in t.annotations):
            add(g, "provider", "@Provider", t.file)
    for f, t, m in _sources(model):
        dynamic = "DynamicFeature" in _type_names(model, t)
        listing = m.name in ("getClasses", "getSingletons") and not m.params
        for d in _walk(m.body):
            if d.get("k") == "call" and d.get("name") in _JAXRS_REGISTER:
                written = d.get("args") or []
            elif listing and d.get("k") in ("class_lit", "new"):
                written = [d]
            else:
                continue
            line = d.get("line") or m.line
            how = "dynamic" if dynamic else "listed"
            reason = f"{'DynamicFeature' if dynamic else 'registration'} in {t.name}.{m.name} ({f.path}:{line})"
            for e in written:
                if not isinstance(e, dict):
                    continue
                if e.get("k") == "class_lit":
                    name = _strip(e.get("type"))
                    target = model.index.resolve_type(name, f)
                else:
                    name, target = _written_type(model, e, f, t, m)
                found = [g for g in mine if target is not None and g.qualified == target.qualified
                         and not g.server]
                for g in found:
                    add(g, how, reason, f.path)
                # a filter whose code is not in the scan; the role feature is not a filter of its own
                unread = target is None or bool(target.extends) and not found and any(
                    model.index.resolve_type(x, model.index.file_of(target)) is None
                    and _AUTH_RE.search(x) for x in target.extends)
                if unread and name.rsplit(".", 1)[-1] != "RolesAllowedDynamicFeature":
                    label = name if target is None else target.extends[0]
                    g = _unread_guard("jaxrs_filter", label.rsplit(".", 1)[-1], f, line)
                    if g is not None:
                        add(g, "external", reason, f.path)
    return list(out.values())


def registrations(model) -> list[Registration]:
    """Every registration of a filter or interceptor, in a fixed order."""
    cached = model.cache.get("guard_registrations")
    if cached is None:
        cached = _interceptor_registrations(model) + _filter_registrations(model) \
            + _jaxrs_registrations(model)
        cached.sort(key=lambda r: (r.guard.file, r.guard.line, r.guard.qualified, r.guard.kind,
                                   r.module, r.reason))
        model.cache["guard_registrations"] = cached
    return list(cached)


def _servlet_match(pattern: str, path: str) -> bool:
    if pattern == "/*":
        return True
    if pattern.endswith("/*"):
        return path == pattern[:-2] or path.startswith(pattern[:-1])
    if pattern.startswith("*."):
        return path.endswith(pattern[1:])
    return path == pattern


def _reaches(r: Registration, path: str, kind: str | None = None) -> tuple[bool, bool]:
    """(may apply, surely applies) for one registration and path."""
    from checks.javaengine import security_spring as sec

    if r.guard.kind == "servlet_filter":
        if r.patterns is None:
            return True, True
        if kind in ("prefix", "extension", "default"):   # the route is a set of paths
            from checks.javaengine import auth_servlet

            got = [auth_servlet.relation(p, path, kind) for p in r.patterns]
            return any(x != "none" for x in got), "full" in got
        # a route template may stand for a path that the pattern names: it then only may apply
        hit = any(_servlet_match(p, path) for p in r.patterns)
        maybe = "{" in path or any(not p.startswith(("/", "*.")) for p in r.patterns)
        return hit or maybe, hit
    best = sec._YES if r.patterns is None else max((sec._ant(p, path) for p in r.patterns), default=sec._NO)
    out = max((sec._ant(p, path) for p in r.excludes), default=sec._NO)
    if best == sec._NO or out == sec._YES:
        return False, False
    return True, best == sec._YES and out == sec._NO


def applying(model, route, unit_dirs: list[str] | None, kinds: set[str]) -> list[tuple[Registration, bool]]:
    """(registration, whether it surely applies) for the guards a route's requests may pass."""
    path = route.meta.get("security_path", route.path)
    unread = path == "<unresolved>" or bool(route.meta.get("path_unresolved"))
    out = []
    for r in registrations(model):
        if r.guard.kind not in kinds or (unit_dirs is not None and r.module not in unit_dirs):
            continue
        may, sure = (True, False) if unread else _reaches(r, path, route.meta.get("pattern_kind"))
        if may:
            out.append((r, sure and r.resolved))
    return out


# -- bean checks

def _decapitalize(name: str) -> str:
    return name if len(name) > 1 and name[:2].isupper() else name[:1].lower() + name[1:]


def _named_beans(model, name: str, unit_dirs) -> tuple[list[TypeDecl], str]:
    """(the classes a bean called `name` may be, why that cannot be told)."""
    out: list[TypeDecl] = []

    def here(path: str) -> bool:
        return unit_dirs is None or model.module_of(path).dir in unit_dirs

    for f in model.files:
        for t in iter_types(f):
            if not _concrete(t) or not here(f.path) or not _is_component(model, t):
                continue
            values = [a.args["value"] for a in t.annotations if "value" in a.args
                      and _ann_names(model, [a], f) & _STEREOTYPES]
            names = [model.index.string_values(v, f, t) for v in values]
            if any(n is None for n in names):
                return [], f"the bean name of {t.name} could not be read"
            if name in ([x for n in names for x in n] or [_decapitalize(t.name)]):
                out.append(t)
    for f, t, m in _bean_methods(model):
        if not here(f.path):
            continue
        anns = [a for a in m.annotations if a.name.rsplit(".", 1)[-1] == "Bean"]
        exprs = [a.args[k] for a in anns for k in ("value", "name") if k in a.args]
        names = [model.index.string_values(e, f, t) for e in exprs]
        if any(n is None for n in names):
            return [], f"a bean name of {t.name}.{m.name} could not be read"
        if name not in ([x for n in names for x in n] or [m.name]):
            continue
        made = _returns(m.body)
        x = _new_type(model, made[0], f) if len(made) == 1 else None
        if not _concrete(x):
            return [], f"the class of bean {name} ({t.name}.{m.name}) is not written"
        out.append(x)
    out = list({id(x): x for x in out}.values())
    return out, "" if out else f"no bean named {name} in the scan"


def bean_check(model, bean: str, method: str, arity: int, unit_dirs=None) -> list[Check] | str:
    """The verdict of every method `@bean.method(...)` may run, or why that cannot be told."""
    types, why = _named_beans(model, bean, unit_dirs)
    if why:
        return why
    out = []
    for t in types:
        chain = [t] + model.index.supertypes(t)
        for c in chain:
            cf = model.index.file_of(c)
            if c.kind != "interface" and any(model.index.resolve_type(n, cf) is None for n in c.extends):
                return f"{c.name} extends a class that is not in the scan"
        chain = [c for c in chain if c.kind != "interface"] + [c for c in chain if c.kind == "interface"]
        found: dict[tuple, tuple] = {}
        for c in chain:
            for x in c.methods:
                if x.name != method or x.is_constructor or x.synthetic is not None:
                    continue
                if any(p.varargs for p in x.params):
                    return f"{c.name}.{method} takes a variable number of arguments"
                if len(x.params) == arity:
                    key = tuple(_strip(p.type) for p in x.params)
                    if key not in found or found[key][1].body is None:
                        found[key] = (c, x)
        if not found:
            return f"{t.name} has no method {method} with {arity} arguments"
        for c, x in found.values():
            if x.body is None or _strip(x.return_type) not in ("boolean", "Boolean"):
                return f"{c.name}.{method} has no body that returns a boolean"
            verdict, reason = check_method(model, model.index.file_of(t), t, x, "boolean")
            out.append(Check(verdict, reason, f"{t.name}.{method}", c.file, x.line,
                             _facts([c])[1]))
    return out


# -- `access(...)` managers

def _manager_class(model, t: TypeDecl) -> Check:
    f = model.index.file_of(t)
    if not _type_names(model, t).intersection(_MANAGER_TYPES):
        return Check(UNKNOWN, f"{t.name} is not seen to be an authorization manager")
    chain = [t] + model.index.supertypes(t)
    for c in chain:
        cf = model.index.file_of(c)
        if c.kind != "interface" and any(model.index.resolve_type(n, cf) is None for n in c.extends):
            return Check(UNKNOWN, f"{c.name} extends a class that is not in the scan")
    chain = [c for c in chain if c.kind != "interface"] + [c for c in chain if c.kind == "interface"]
    results = []
    for name, counts in _KIND_METHODS["authorization_manager"]:   # which one runs depends on the version
        for c in chain:
            hits = [x for x in c.methods if x.name == name and len(x.params) in counts
                    and x.body is not None and "static" not in x.modifiers]
            if hits:
                results += [(check_method(model, f, t, x, "authorization_manager"), c, x) for x in hits]
                break
    if not results:
        return Check(UNKNOWN, f"{t.name} has no authorization method with a body")
    (verdict, reason), c, x = results[0]
    if any(r[0][0] != verdict for r in results):
        verdict, reason = UNKNOWN, f"the authorization methods of {t.name} do not agree"
    return Check(verdict, reason, t.name, c.file, x.line, _facts(chain)[1])


def _injected(model, t: TypeDecl, name: str) -> bool:
    """Whether the field `name` only ever receives the constructor parameter of the same name."""
    fl = next((x for x in t.fields if x.name == name), None)
    if fl is None or fl.init is not None or _ann_names(model, fl.annotations, model.index.file_of(t)) - {"Autowired"}:
        return False
    for m in t.methods:
        for d in _walk(m.body or []):
            if d.get("k") != "assign":
                continue
            target = d.get("target") or {}
            if name in (target.get("id"), target.get("name")):
                value = d.get("value") or {}
                if not (m.is_constructor and value.get("k") == "name" and value.get("id") == name
                        and any(p.name == name and not p.annotations for p in m.params)):
                    return False
    return True


def _manager_bean(model, wanted: TypeDecl | None, depth: int) -> Check:
    """The one bean that can be injected as an authorization manager."""
    def fits(t: TypeDecl | None) -> bool:
        if t is None:
            return False
        if wanted is not None:
            return wanted is t or wanted in model.index.supertypes(t)
        return bool(_type_names(model, t).intersection(_MANAGER_TYPES))

    found: list = [(None, t, None) for f in model.files for t in iter_types(f)
                   if _concrete(t) and fits(t) and _is_component(model, t)]
    for f, t, m in _bean_methods(model):
        ret = _strip(m.return_type)
        resolved = model.index.resolve_type(ret, f)
        if (wanted is None and resolved is None and ret.endswith("AuthorizationManager")) or fits(resolved):
            found.append((f, t, m))
    if len(found) != 1:
        return Check(UNKNOWN, "not exactly one authorization manager bean is in the scan")
    f, t, m = found[0]
    if _conditional(model, t, m):
        return Check(UNKNOWN, "the authorization manager bean is conditional")
    if m is None:
        return _manager_class(model, t)
    made = _returns(m.body)
    if len(made) != 1:
        return Check(UNKNOWN, f"{t.name}.{m.name} does not return one manager")
    return access_manager(model, f, t, m, made[0], depth + 1)


def access_manager(model, f: FileIR, t: TypeDecl, m: Method, e, depth: int = 0) -> Check:
    """The verdict on the manager object `e`, written in method `m` of `t`."""
    unread = Check(UNKNOWN, "the authorization manager could not be identified")
    if not isinstance(e, dict) or depth > 3:
        return unread
    k = e.get("k")
    if k == "lambda":
        if len(e.get("params") or []) != 2:
            return unread
        verdict, reason = check_lambda(model, f, t, m, e, "authorization_manager")
        closure = next((x for x in t.methods if x.name == e.get("method")), None)
        populates = closure is not None and any(
            d.get("name") in ("setAuthentication", "setContext") for d in _walk(closure.body)
            if d.get("k") == "call")
        return Check(verdict, reason, f"lambda in {t.name}.{m.name}", t.file, e.get("line") or m.line,
                     populates)
    if k == "new":
        made = _new_type(model, e, f)
        return _manager_class(model, made) if _concrete(made) else unread
    if k == "call":
        if not (e.get("obj") is None or e["obj"].get("k") == "this") or e.get("args") \
                or model.index.implementations(t):
            return unread
        hits = [x for x in t.methods if x.name == e.get("name") and x.synthetic is None]
        made = _returns(hits[0].body) if len(hits) == 1 else []
        return access_manager(model, f, t, hits[0], made[0], depth + 1) if len(made) == 1 else unread
    this = k == "field" and (e.get("obj") or {}).get("k") == "this"
    name = e.get("name") if this else e.get("id") if k == "name" else None
    if not name or any(d.get("k") == "local" and d.get("name") == name for d in _walk(m.body or [])):
        return unread                            # a local that is not a plain alias
    param = None if this else next((p for p in m.params if p.name == name), None)
    fl = None if param else next((x for x in t.fields if x.name == name), None)
    if param is None and fl is None:
        return unread
    if fl is not None and "final" in fl.modifiers and isinstance(fl.init, dict) and fl.init.get("k") == "new":
        return access_manager(model, f, t, m, fl.init, depth + 1)
    text = _strip(param.type if param else fl.type)
    declared = model.index.resolve_type(text, f)
    if _concrete(declared):
        if model.index.implementations(declared):
            return Check(UNKNOWN, f"{declared.name} has subclasses")
        return _manager_class(model, declared)
    injected = (not param.annotations and "Bean" in _ann_names(model, m.annotations, f)) if param \
        else _injected(model, t, name)
    if injected and (declared is not None and declared.kind == "interface"
                     or declared is None and text in _MANAGER_TYPES):
        return _manager_bean(model, declared, depth)
    return unread
