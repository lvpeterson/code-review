"""Can a guard (filter, interceptor, voter or similar) ever deny a request?

`may_deny` is claimed only for a plain denial written in the guard itself, `never_denies` only when
every path passes and everything on the way is on a short list of forms. All else is `unknown`.
An authorization manager, voter, boolean or bean check, or permission evaluator may deny only on
positive evidence: what it decides on is built from the request or the caller, or is an exactly known
constant.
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

# Where a value comes from: the request or caller, constants only, or anything else.
_REQUEST, _CONSTANT, _OTHER = "request", "constant", "other"
_TESTS = ("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "containsAll",
          "containsKey", "matches", "isEmpty", "isBlank", "name")
_JDK_FACTORIES = (("Objects", "equals"), ("Objects", "nonNull"), ("Objects", "isNull"),
                  ("List", "of"), ("Set", "of"), ("Arrays", "asList"),
                  ("Optional", "of"), ("Optional", "ofNullable"))
# Results that are never null by contract: comparing one with null decides nothing.
_NEVER_NULL = frozenset((
    "getClass", "toString", "stream", "getAuthorities", "valueOf", "trim", "toLowerCase",
    "toUpperCase", "of", "ofNullable", "map", "filter", "getContext", "getRequest", "getVariables"))
_SIZES = ("size", "length", "count")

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


def _combine(origins) -> str:
    got = set(origins)
    if _OTHER in got:
        return _OTHER
    return _REQUEST if _REQUEST in got else _CONSTANT


def _trivial_call(e: dict) -> bool:
    """A test that ends the same way whatever the value is: `x.equals(x)`, `s.startsWith("")`."""
    obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
    if name == "equals" and _name(obj) == "Objects" and len(args) == 2:
        return _same(args[0], args[1])
    if obj is None or len(args) != 1 or name not in _STRING_TESTS:
        return False
    a = args[0]
    return _same(obj, a) or (_lit(a) and (a.get("t") == "null" or a.get("v") == ""))


def _same(a, b) -> bool:
    """Whether two expressions are written alike, lines apart."""
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(k == "line" or _same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(map(_same, a, b))
    return a == b


def _bool(v: bool) -> dict:
    return {"k": "lit", "t": "bool", "v": v, "line": 0}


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
        self.strict = kind in _ANON_KINDS   # a denial needs positive evidence
        self.origins: dict = {}
        self.given: dict[str, str] = {}     # origin of a parameter that is not the request's own
        self.sources: dict[str, list] = {}  # what a name is given; None when that cannot be read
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
            if k == "local" and d.get("init") is not None:
                self.sources.setdefault(d["name"], []).append(d["init"])
            elif k == "assign" and _name(d.get("target")):
                self.sources.setdefault(d["target"]["id"], []).append(
                    d.get("value") if d.get("op") == "=" else None)
            elif k == "foreach":
                self.sources.setdefault(d.get("name"), []).append(d.get("iter"))
            elif k == "instanceof":
                for n in [b[1] for b in d.get("binds") or []] or [d.get("bind")]:
                    self.sources.setdefault(n, []).append(d.get("e"))
            elif k == "unary" and d.get("op") != "!" and d.get("op", "").strip("post") in ("++", "--"):
                self.sources.setdefault(_name(d.get("e")), []).append(None)
            elif k is None and "types" in d and "body" in d:
                self.sources.setdefault(d.get("name"), []).append(None)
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
        return self._fixed(found[0].init, seen | {id(found[0])})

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
        return name in _JDK_QUALIFIERS + _FRAMEWORK_QUALIFIERS + _WEB_TYPES and not any(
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

    # -- where a value comes from --------------------------------------------

    @_capped
    def _origin(self, e, bound: frozenset = frozenset()) -> str:
        """`_REQUEST` only when `e` is built from the request or caller, with constants at most."""
        if not isinstance(e, dict):
            return _OTHER
        if bound:
            return self._trace(e, bound)
        key = id(e)
        if key not in self.origins:
            self.origins[key] = _OTHER      # while it is being worked out
            self.origins[key] = self._trace(e, bound)
        return self.origins[key]

    def _trace(self, e: dict, bound: frozenset) -> str:
        k = e.get("k")
        if k in ("lit", "class_lit"):
            return _CONSTANT
        if k == "name":
            return self._name_origin(e["id"], bound)
        if k == "field":
            return self._field_origin(e, bound)
        if k == "call":
            return self._call_origin(e, bound)
        if k == "cast":
            return self._origin(e.get("e"), bound)
        if k == "unary":
            return self._origin(e.get("e"), bound) if e.get("op") in ("!", "-") else _OTHER
        if k == "instanceof":
            declared = self.params.get(_name(e.get("e")))
            if _strip(e.get("type")) in ("Object", declared):
                return _OTHER
            return self._origin(e.get("e"), bound)
        if k == "cond":
            return _combine(self._origin(e.get(x), bound) for x in ("c", "a", "b"))
        if k == "index":
            got = self._origin(e.get("obj"), bound)
            return got if _combine((got, self._origin(e.get("idx"), bound))) == got else _OTHER
        if k == "new" and not e.get("anon") and _strip(e.get("type")) == "SimpleGrantedAuthority" \
                and self.index.resolve_type("SimpleGrantedAuthority", self.f) is None:
            return _combine(self._origin(a, bound) for a in e.get("args") or [])
        if k == "bin":
            return self._bin_origin(e, bound)
        return _OTHER

    def _bin_origin(self, e: dict, bound: frozenset) -> str:
        op, left, right = e.get("op"), e.get("l"), e.get("r")
        got = _combine((self._origin(left, bound), self._origin(right, bound)))
        if got != _REQUEST or op not in _COMPARE:
            return got
        if _same(left, right):
            return _OTHER
        for a, b, trivial in ((left, right, ("<=", ">")), (right, left, (">=", "<"))):
            if op in ("==", "!=") and _lit(a) and a.get("t") == "null" and (
                    b.get("k") in ("new", "lit") or (b.get("k") == "bin" and b.get("op") == "+")
                    or (b.get("k") == "call" and (b.get("name") in _NEVER_NULL or (
                        b.get("name") == "orElse"
                        and not any(_lit(x) and x.get("t") == "null" for x in b.get("args") or []))))):
                return _OTHER
            # a size is never below zero
            if b.get("k") == "call" and b.get("name") in _SIZES and (
                    (_lit(a) and a.get("t") == "int" and a.get("v") == 0 and op in trivial)
                    or (a.get("k") == "unary" and a.get("op") == "-")):
                return _OTHER
        return got

    def _name_origin(self, name: str, bound: frozenset) -> str:
        if name in bound:
            return _REQUEST
        key = ("name", name)
        if key not in self.origins:
            self.origins[key] = _OTHER      # a value built from itself is not known
            self.origins[key] = self._trace_name(name)
        return self.origins[key]

    def _trace_name(self, name: str) -> str:
        if name in self.ambiguous:
            return _OTHER
        if name in self.declared or name in self.params:
            got = [self.given.get(name, _REQUEST)] if name in self.params else []
            got += [_OTHER if s is None else self._origin(s) for s in self.sources.get(name, [])]
            # given a constant on one way and the request on another: not known which is read
            return got[0] if got and got.count(got[0]) == len(got) else _OTHER
        if self._declared_field(name):
            found = self._field(name)
            return self._member_origin(found[0]) if found else _OTHER
        if name in _VOTES and self.kind == "voter":
            return _CONSTANT
        return _OTHER

    def _member_origin(self, fld) -> str:
        """A field is a constant when it is `final` and holds one; else it is not evidence."""
        if "final" not in fld.modifiers:
            return _OTHER
        if _lit(fld.init) or ("static" in fld.modifiers and self._fixed(fld.init)):
            return _CONSTANT
        return _OTHER

    def _field_origin(self, e: dict, bound: frozenset) -> str:
        obj, name = e.get("obj") or {}, e.get("name")
        if obj.get("k") in ("this", "super"):
            found = self._field(name)
            return self._member_origin(found[0]) if found else _OTHER
        path = _dotted(obj)
        root = (path or "").split(".", 1)[0]
        if path and self._is_type_name(root, bound):
            owner = self.index.resolve_type(path, self.f)
            if owner is None:
                framework = (path == "AccessDecisionVoter" and name in _VOTES) \
                    or (path == "Boolean" and name in ("TRUE", "FALSE"))
                return _CONSTANT if framework else _OTHER
            found = self.index._find_field(owner, name)
            if found is None:
                return _CONSTANT if owner.kind == "enum" else _OTHER
            return self._member_origin(found[0])
        return _REQUEST if self._origin(obj, bound) == _REQUEST else _OTHER

    def _is_type_name(self, name: str, bound: frozenset) -> bool:
        """Whether `name` before a `.` is no variable, so it names a type."""
        return name not in bound and name not in self.params and name not in self.declared \
            and name not in ("this", "super") and not self._declared_field(name)

    def _call_origin(self, e: dict, bound: frozenset) -> str:
        obj, name, args = e.get("obj"), e.get("name"), e.get("args") or []
        if _trivial_call(e):
            return _OTHER
        targets = self._targets(e)
        if obj is None or obj.get("k") in ("this", "super"):
            if not targets:
                return _OTHER
            return self._results(targets, [self._origin(a, bound) for a in args])
        recv = _name(obj)
        static = recv is not None and self._is_type_name(recv, bound)
        if static and self.index.resolve_type(recv, self.f) is None:
            if recv == "SecurityContextHolder" and name == "getContext" and not args:
                return _REQUEST
            if (recv, name) in _JDK_FACTORIES:
                return _combine(self._origin(a, bound) for a in args)
            return _OTHER
        base = _OTHER if static else self._origin(obj, bound)
        given = [self._argument_origin(a, base, bound) for a in args]
        if targets:
            if not static and self._unwalked(obj, name, len(args)):
                return _OTHER
            got = self._results(targets, given)
            if base != _REQUEST:
                return got
            # read from the request's own object, unless every body returns a constant
            return _OTHER if _OTHER in given else _CONSTANT if got == _CONSTANT else _REQUEST
        if base == _OTHER or _OTHER in given:
            return _OTHER
        if base == _REQUEST:
            return _REQUEST
        if name in _TESTS:
            return _combine(given)
        return _OTHER if _REQUEST in given else _CONSTANT

    def _argument_origin(self, a: dict, base: str, bound: frozenset) -> str:
        """An argument; a function counts when it works on what the receiver holds."""
        k = a.get("k")
        if k == "lambda":
            body = a.get("body")
            if base != _REQUEST or not isinstance(body, dict):
                return _OTHER
            got = self._origin(body, bound | frozenset(a.get("params") or []))
            return got if got == _REQUEST else _OTHER
        if k == "mref":
            obj = a.get("obj")
            if obj is None:
                return _CONSTANT
            recv = _name(obj)
            if recv is not None and self._is_type_name(recv, bound):
                in_repo = self.index.resolve_type(recv, self.f) is not None
                return _OTHER if in_repo or recv == "Objects" else _CONSTANT
            return self._origin(obj, bound)
        return self._origin(a, bound)

    def _results(self, targets: list, given: list) -> str:
        got = [self._result(o, x, given) for o, x in targets]
        return got[0] if got.count(got[0]) == len(got) else _OTHER

    def _result(self, owner: TypeDecl, meth: Method, given: list) -> str:
        """Where the value an in-repo method returns comes from, for these arguments."""
        if not self._walkable(owner, meth):
            return _OTHER
        key = ("result", id(owner), id(meth), tuple(given), self.depth, self.anon)
        if key not in self.memo:
            self.memo[key] = self._callee_walk(owner, meth, "boolean", given)._returned()
        return self.memo[key]

    def _returned(self) -> str:
        if any(d.get("k") == "unknown" for d in _walk(self.body)) or not self._sound_conditions():
            return _OTHER
        returns, stack = [], [self.body]
        while stack:
            n = stack.pop()
            if isinstance(n, list):
                stack.extend(n)
            elif isinstance(n, dict) and n.get("k") != "lambda":
                if n.get("k") == "return":
                    returns.append(n.get("e"))
                stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        got = _combine(self._origin(r) for r in returns) if returns else _OTHER
        if got != _CONSTANT:
            return got
        # constants chosen by conditions on the request depend on it, if they differ
        if all(_lit(r) for r in returns) and len({(r["t"], str(r["v"])) for r in returns}) > 1 \
                and (all(r["t"] == "bool" for r in returns) or any(r["t"] == "null" for r in returns)) \
                and any(self._const(c) is None for c in self._conditions()):
            return _REQUEST
        return _CONSTANT

    def _conditions(self):
        """Everything that decides which way the method goes."""
        stack = [self.body]
        while stack:
            n = stack.pop()
            if isinstance(n, list):
                stack.extend(reversed(n))
            elif isinstance(n, dict) and n.get("k") != "lambda":
                k = n.get("k")
                if k in ("if", "while", "do", "for", "cond"):
                    yield n.get("c")
                elif k == "foreach":
                    yield n.get("iter")
                elif k == "switch":
                    yield n.get("e")
                    yield from (c.get("guard") for c in n.get("cases") or [])
                stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))

    def _sound_conditions(self) -> bool:
        return all(c is None or self._const(c) is not None or self._origin(c) == _REQUEST
                   for c in self._conditions())

    def _sound(self, e: dict) -> bool:
        """Whether a decision that can deny rests on the request or on an exactly known constant."""
        k = e.get("k")
        if k == "cond":
            fixed = self._const(e["c"])
            if fixed is not None:
                return self._sound(e["a" if fixed else "b"])
            return self._sound(e["a"]) and self._sound(e["b"])   # `c` is among the conditions
        if self.kind == "authorization_manager":
            if k == "new" and len(e.get("args") or []) == 1:
                return self._sound(e["args"][0])
            if k == "call" and _name(e.get("obj")) == "Mono":
                args = e.get("args") or []
                return e.get("name") in ("error", "empty") or (len(args) == 1 and self._sound(args[0]))
        if self.kind == "voter":
            # `_vote` denies only on -1 or ACCESS_DENIED
            return True
        if self._const(e) is not None or self._origin(e) == _REQUEST:
            return True
        name = _name(e)
        found = self._field(name) if name is not None and name not in self.declared else None
        return found is not None and "final" in found[0].modifiers and _lit(found[0].init)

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

    def _callee(self, owner: TypeDecl, meth: Method, kind: str,
                given: tuple = ()) -> tuple[bool, str]:
        """(it cannot deny, `_PASS`/`_DENY`/`_UNK` for what it returns) for an in-repo method."""
        if not self._walkable(owner, meth):
            return False, _UNK
        key = (id(owner), id(meth), kind, given, self.depth, self.anon)
        if key not in self.memo:
            self.memo[key] = self._walk_callee(owner, meth, kind, given)
        return self.memo[key]

    def _callee_walk(self, owner: TypeDecl, meth: Method, kind: str, given) -> "_Method":
        """The walk of a called method; `given` holds the origin of each argument."""
        sub = _Method(self.model, self.index.file_of(owner), owner, owner, meth, kind, meth.body,
                      [(p.name, _strip(p.type)) for p in meth.params], self.depth + 1,
                      self.stack | {id(meth)}, self.anon, self.saw, self.doubt, self.memo)
        sub.level, sub.nesting, sub.strict = self.level, self.nesting, self.strict
        names = [p.name for p in meth.params]
        if len(given) != len(names) or any(p.varargs for p in meth.params):
            given = [_OTHER] * len(names)
        sub.given = dict(zip(names, given))
        return sub

    def _walk_callee(self, owner: TypeDecl, meth: Method, kind: str, given: tuple) -> tuple[bool, str]:
        sub = self._callee_walk(owner, meth, kind, given)
        verdict, _ = sub.run()
        if kind != "boolean":
            return verdict == NEVER, _UNK
        returns = [sub._judge(o) for o in sub.out if o.kind == "ret"]
        if _DENY in returns and (not sub.strict or sub._sound_conditions()):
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
        if got == _DENY and self.strict and not self._sound(o.expr):
            return _UNK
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
                given = tuple(self._origin(a) for a in e.get("args") or []) if self.strict else ()
                if not self.strict:
                    given = (_REQUEST,) * len(e.get("args") or [])
                got = [self._callee(o, x, "boolean", given)[1] for o, x in targets]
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
            # a test on the request's own values, by whatever method, can come out false
            return _DENY if self.strict and self._origin(e) == _REQUEST else _UNK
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
        if self.strict and not self.depth and not self._sound_conditions():
            self.doubt.append("a condition does not depend on the request or the caller alone")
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
        if denies:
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
        return _analyse(model, f, t, t, closure, kind, closure.body,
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
    return Guard(kind, t.name, t.qualified, m.name, owner.file, m.line, verdict, auth, populates,
                 reason)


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
