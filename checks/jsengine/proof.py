"""What counts as proof of authentication (terms and conditions) for flow.py.

A TERM is an expression whose truthiness proves the request is authenticated; it is decided by
where the value comes from, never by its name alone:

1. server-set state on the request or context parameter, matched exactly, and anything below it,
2. a local variable with exactly one definition whose value is a term,
3. `a && b` when either side is a term, `a || b` and `a ?? b` only when both are,
4. a first-party function whose every completion is proven or returns a falsy literal.

Everything else (raw request data, imported values, config, environment variables, lookups) is
not a term. A condition IMPLIES a state when that state of the condition proves authentication.
"""
from __future__ import annotations

import re

from checks.jsengine import assumptions, verifiers
from checks.jsengine.bindings import origins
from checks.jsengine.exprs import chain, is_name, is_null, is_undefined, literal_bool, nodes, prop_of, text

SESSION_KEYS = {"user", "userId", "user_id", "uid", "accountId", "authenticated", "isAuthenticated",
                "loggedIn", "isLoggedIn"}
AUTH_KEYS = {"userId", "sub", "id", "user"}
CONTEXT_KEYS = {"user", "userId", "jwtPayload"}
# A secret comparison proves authentication only when the request side is a credential field and
# the other side is an environment variable named like a secret (never a public one).
_SECRET_ENV = re.compile(r"(?i)secret|token|password|passwd|credential|api_?key|access_?key|auth_?key|private_?key")
_PUBLIC_ENV = re.compile(r"(?i)public|publishable|site_?key")
_CREDENTIAL = re.compile(r"(?i)auth|api[-_]?key|token|secret|signature|password|credential")
_FIELD_HOLDERS = {"headers", "cookies", "signedCookies", "query", "body"}
_FIELD_METHODS = {("get",), ("header",), ("req", "header"), ("req", "query"), ("req", "cookie")}
_CMP_WRAPPERS = {"String", "decodeURIComponent", "atob"}
# State that is a plain flag: only `=== true` says anything about it (`loggedIn === 'false'` is truthy)
_FLAGS = {"authenticated", "isAuthenticated", "loggedIn", "isLoggedIn"}
# Strings that name an empty or non-authenticated value: equal to one of them proves nothing
_NO_PROOF_STRINGS = {"false", "0", "null", "undefined", "guest", "anonymous", "public"}
# A property that says the user IS a guest: a user object that has it truthy is not authenticated
_GUEST = re.compile(r"(?i)guest|anonymous")


def request_paths(path: tuple, style: str) -> bool:
    """Is `path` (below the request or context parameter) server-set authentication state?"""
    express, context = style in ("express", "any"), style in ("context", "any")
    if express and (path == ("user",) or (len(path) == 2 and path[0] == "auth" and path[1] in AUTH_KEYS)):
        return True
    if path[:1] == ("session",) and (
            (len(path) == 2 and path[1] in SESSION_KEYS) or path == ("session", "passport", "user")):
        return True
    if context and ((len(path) == 2 and path[0] == "var" and path[1] in CONTEXT_KEYS) or path == ("state", "user")):
        return True
    return False


def response_paths(path: tuple, style: str) -> bool:
    return style in ("express", "any") and path in {("locals", "user"), ("locals", "userId"),
                                                    ("locals", "session", "user")}


def _good_literal(e) -> bool:
    k = e.get("k") if isinstance(e, dict) else None
    if k == "str":
        return e.get("v", "") != "" and e["v"].lower() not in _NO_PROOF_STRINGS
    if k == "num":
        return isinstance(e.get("v"), (int, float)) and not isinstance(e.get("v"), bool) and e.get("v") != 0
    return k == "bool" and bool(e.get("v"))


def _literal(e) -> bool:
    return isinstance(e, dict) and e.get("k") in ("str", "num", "bool", "null") or is_undefined(e)


def _empty_string(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "str" and e.get("v") == ""


def _both(a, b):
    return f"{a} and {b}" if a and b else None


class Prover:
    """Proof rules, evaluated in the scope (request names, shadowing, callback facts) of the
    flow `f` that owns it."""

    def __init__(self, f):
        self.f = f

    @property
    def scope(self):
        return self.f.scope

    # -- server-set state ----------------------------------------------------------------

    def _is(self, n, names) -> bool:
        return is_name(n) and n.get("id") in names

    def registered(self, e, allow_call=True):
        """Description when `e` itself is an exact server-set state chain or call."""
        k = e.get("k")
        style = self.f.env.style
        if k == "member":
            base, props = chain(e)
            if None in props or not is_name(base):
                return None
            if self._is(base, self.scope.req) and request_paths(props, style):
                path = props
            elif self._is(base, self.scope.res) and response_paths(props, style):
                path = props
            else:
                return None
        elif k == "call" and allow_call:
            callee = e.get("callee") or {}
            if callee.get("k") != "member":
                return None
            base, props = chain(callee)
            if not self._is(base, self.scope.req) or None in props:
                return None
            args = e.get("args") or []
            if props == ("isAuthenticated",):
                path = ("isAuthenticated",)
            elif (props == ("get",) and style in ("context", "any") and len(args) == 1
                  and args[0].get("k") == "str" and args[0].get("v") in CONTEXT_KEYS):
                path = ("var", args[0]["v"])
            else:
                return None
        else:
            return None
        if not assumptions.server_state_trusted():
            self.f.res.refused.add(assumptions.STATE_REASON)
            return None
        return text(e) if self.f.usable_state(path) else None

    def state_info(self, e, allow_call=True):
        """(description, depth below the registered chain, is a call, name of the registered state) for
        server-set state. A property below the state that says the user is a guest or anonymous
        (`req.user.isGuest`) is never a term: when it is truthy the user IS a guest."""
        cur, depth, below = e, 0, []
        for _ in range(16):
            d = self.registered(cur, allow_call)
            if d:
                if any(_GUEST.search(p or "") for p in below):
                    return None
                leaf = prop_of(cur) if cur.get("k") == "member" else prop_of(cur.get("callee") or {})
                return d, depth, e.get("k") == "call", leaf
            k = cur.get("k")
            if k == "member":
                below.append(prop_of(cur))
                cur = cur.get("obj")
            elif k == "call" and allow_call:
                cur = cur.get("callee")
            else:
                return None
            depth += 1
            if not isinstance(cur, dict):
                return None
        return None

    # -- terms -----------------------------------------------------------------------------

    def term_info(self, e, awaited=False, seen=(), allow_call=True):
        """(description, depth, is a call, state name) when `e` is a term, else None."""
        if not isinstance(e, dict):
            return None
        if self.f.env.guard is not None:
            got = self.f.env.guard.term(self, e, awaited, seen, allow_call)
            if got is not None:
                return got or None
        k = e.get("k")
        if k == "await":
            return self.term_info(e.get("e"), True, seen, allow_call)
        if k == "unary" and e.get("op") == "!" and (e.get("e") or {}).get("k") == "unary" \
                and e["e"].get("op") == "!":
            inner = self.term_info(e["e"].get("e"), awaited, seen, allow_call)
            return (inner[0], 0, True, None) if inner and allow_call else None
        if k == "name":
            if e.get("id") in self.scope.terms:
                return e["id"], 0, False, None
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            if d is None or sym in seen:
                return None
            return self.term_info(d, False, seen + (sym,), allow_call)
        if k in ("member", "call"):
            got = self.state_info(e, allow_call)
            if got or k == "member" or not allow_call:
                return got
            d = self.helper_term(e, awaited)
            return (d, 0, True, None) if d else None
        if k == "bin" and allow_call:
            op = e.get("op")
            left = self.term_info(e.get("l"), False, seen)
            right = self.term_info(e.get("r"), False, seen)
            if op == "&&" and (left or right):
                return (left or right)[0], 0, True, None
            if op in ("||", "??") and left and right:
                return left[0], 0, True, None
        return None

    def term(self, e):
        got = self.term_info(e)
        return got[0] if got else None

    def helper_term(self, call, awaited):
        runs = self.f.helper_runs(call)
        if not runs:
            return None
        for h, res in runs:
            if h.generator or not res.completes or res.unproven_completion \
                    or awaited != (h.is_async or res.returns_promise):
                return None
        return f"{text(call.get('callee'))}(...) returning a value"

    # -- request-derived values ------------------------------------------------------------

    def contains_request(self, e) -> bool:
        names = self.scope.req | self.scope.derived
        return any(n.get("k") == "name" and n.get("id") in names for n in nodes(e))

    def derived(self, e, mode, seen=()) -> bool:
        """Does the value of `e` come from the request? `mode` "token" lets any call of the
        request data count; "cmp" (secret comparison) allows only plain wrappers and literal
        fallbacks, so a constant cannot pass for request data."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "name":
            if e.get("id") in self.scope.req or e.get("id") in self.scope.derived:
                return True
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return d is not None and sym not in seen and self.derived(d, mode, seen + (sym,))
        if k == "member":
            return self.derived(e.get("obj"), mode, seen)
        if k in ("await", "spread"):
            return self.derived(e.get("e"), mode, seen)
        if k == "assignx":
            return self.derived(e.get("value"), mode, seen)
        if k == "seq":
            return bool(e.get("items")) and self.derived(e["items"][-1], mode, seen)
        if k == "cond":
            return self.derived(e.get("then"), mode, seen) and self.derived(e.get("else"), mode, seen)
        if k == "tpl":
            return any(self.derived(p, mode, seen) for p in e.get("parts") or [] if isinstance(p, dict))
        if k == "unary":
            return e.get("op") in ("+", "-") and self.derived(e.get("e"), mode, seen)
        if k == "bin":
            return self._derived_bin(e, mode, seen)
        if k == "call":
            callee = e.get("callee") or {}
            args = e.get("args") or []
            if callee.get("k") == "member" and self.derived(callee.get("obj"), mode, seen):
                return True
            if mode == "token":
                return any(self.derived(a, mode, seen) for a in args)
            wrapper = (callee.get("k") == "name" and callee.get("id") in _CMP_WRAPPERS) or self._buffer_from(e)
            return bool(wrapper and args and self.derived(args[0], mode, seen))
        return False

    def _derived_bin(self, e, mode, seen) -> bool:
        op, left, right = e.get("op"), e.get("l"), e.get("r")
        dl, dr = self.derived(left, mode, seen), self.derived(right, mode, seen)
        if op == "+":
            return dl or dr if mode == "token" else (dl and (dr or _literal(right))) or (dr and _literal(left))
        if op in ("||", "??"):
            # `x || ''` as a token: an empty token makes the verifier throw, so the fallback proves nothing
            fallback = (mode == "cmp" and _literal(right)) or (mode == "token" and _empty_string(right))
            return dl and (dr or fallback)
        return op == "&&" and dl and dr

    def request_reaches(self, e, seen=()) -> bool:
        """May the value of `e` come from the request? Any mention of the request (or of a name marked
        as derived) counts. Locals are followed through every definition, and a local whose
        definitions cannot all be listed counts as yes. A function literal counts when its body
        mentions the request (a closure over it)."""
        names = self.scope.req | self.scope.derived
        for n in nodes(e):
            k = n.get("k")
            if k == "name":
                if n.get("id") in names:
                    return True
                sym = n.get("sym")
                got = self.f.locals.values(n) if sym and sym not in seen else None
                if got is not None:
                    vals, complete = got
                    if not complete or any(self.request_reaches(v, seen + (sym,)) for v in vals):
                        return True
            elif k == "func" and self.f.function_reads(n.get("ref"), names):
                return True
        return False

    @staticmethod
    def _buffer_from(e) -> bool:
        callee = e.get("callee") or {}
        return (callee.get("k") == "member" and callee.get("prop") == "from"
                and is_name(callee.get("obj"), "Buffer"))

    # -- secrets ---------------------------------------------------------------------------

    def secret_env(self, e, seen=()):
        """The `process.env` variables a string or template is made of (literals allowed);
        None when it contains anything else."""
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "str":
            return []
        if k == "tpl" and not e.get("tag"):
            out: list[str] = []
            for p in e.get("parts") or []:
                sub = [] if isinstance(p, str) else self.secret_env(p, seen)
                if sub is None:
                    return None
                out += sub
            return out
        if k == "bin" and e.get("op") == "+":
            a, b = self.secret_env(e.get("l"), seen), self.secret_env(e.get("r"), seen)
            return None if a is None or b is None else a + b
        if k == "member":
            base, props = chain(e)
            if (is_name(base, "process") and len(props) == 2 and props[0] == "env" and props[1]
                    and _SECRET_ENV.search(props[1]) and not _PUBLIC_ENV.search(props[1])):
                return [props[1]]
            return None
        if k == "call" and self._buffer_from(e) and e.get("args"):
            return self.secret_env(e["args"][0], seen)
        if k == "name":
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return self.secret_env(d, seen + (sym,)) if d is not None and sym not in seen else None
        return None

    def credential(self, e, seen=()) -> bool:
        """Does the value of `e` come from a credential field of the request: a header, cookie,
        query or body field whose literal name looks like one (`req.headers['x-api-key']`,
        `req.get('authorization')`, `c.req.header('x-token')`), read directly, through a
        single-definition local, or through plain wrappers (`.split(' ')[1]`, `String(x)`, `x || ''`)?
        `req.hostname`, `req.ip`, `req.url`, `req.headers.host` and the like never count."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "name":
            if e.get("id") in self.f.env.credentials and e.get("id") in self.scope.derived:
                return True
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return d is not None and sym not in seen and self.credential(d, seen + (sym,))
        if k == "member":
            base, props = chain(e)
            if is_name(base) and base.get("id") in self.scope.req | self.scope.derived:
                props = props[1:] if props[:1] == ("request",) else props
                return len(props) >= 2 and props[0] in _FIELD_HOLDERS and isinstance(props[1], str)                     and bool(_CREDENTIAL.search(props[1]))
            return self.credential(e.get("obj"), seen)
        if k in ("await", "assignx"):
            return self.credential(e.get("e") if k == "await" else e.get("value"), seen)
        if k == "bin" and e.get("op") in ("||", "??"):
            return self.credential(e.get("l"), seen) and (self.credential(e.get("r"), seen) or _literal(e.get("r")))
        if k == "call":
            callee, args = e.get("callee") or {}, e.get("args") or []
            wrapper = (callee.get("k") == "name" and callee.get("id") in _CMP_WRAPPERS) or self._buffer_from(e)
            if wrapper:
                return bool(args) and self.credential(args[0], seen)
            if callee.get("k") == "member":
                base, props = chain(callee)
                if (is_name(base) and base.get("id") in self.scope.req | self.scope.derived
                        and props in _FIELD_METHODS):
                    return bool(args) and args[0].get("k") == "str" and bool(_CREDENTIAL.search(args[0].get("v", "")))
                return self.credential(callee.get("obj"), seen)  # a method of a credential: .trim(), .split()
            return False
        return False

    def _secret_pair(self, a, b):
        envs = self.secret_env(b)
        if envs and self.credential(a) and not self.derived(b, "cmp"):
            return f"{text(a)} matching process.env.{envs[0]} (assumed to be set)"
        return None

    def secret_compare(self, a, b):
        got = self._secret_pair(a, b) or self._secret_pair(b, a)
        if got and not assumptions.env_secrets_assumed():
            self.f.res.refused.add(assumptions.ENV_REASON)
            return None
        return got

    def timing_safe(self, c):
        found = origins(self.f.model, self.f.rel, c.get("callee") or {}, self.scope.fn)
        if not found or not all(o.kind == "npm" and verifiers.key_in(verifiers.TIMING_SAFE, o.key) for o in found):
            return None
        args = c.get("args") or []
        if len(args) < 2:
            return None
        return self.secret_compare(args[0], args[1])

    # -- conditions ------------------------------------------------------------------------

    def imp(self, c, want: bool):
        """Description when the condition `c` being `want` (true or false) proves authentication."""
        if not isinstance(c, dict):
            return None
        k = c.get("k")
        if k == "await":
            t = self.term(c) if want else None  # an awaited helper call is a term only as a whole
            return t or self.imp(c.get("e"), want)
        if k == "name" and c.get("id") in self.scope.falsy_err:
            return None if want else "an empty callback error"
        if want:
            t = self.term(c)
            if t:
                return t
        if k == "unary" and c.get("op") == "!":
            return self.imp(c.get("e"), not want)
        if k == "bin":
            op, left, right = c.get("op"), c.get("l"), c.get("r")
            if op == "&&":
                return (self.imp(left, True) or self.imp(right, True)) if want else \
                    _both(self.imp(left, False), self.imp(right, False))
            if op == "||":
                return _both(self.imp(left, True), self.imp(right, True)) if want else \
                    (self.imp(left, False) or self.imp(right, False))
            if op in ("==", "===", "!=", "!=="):
                return self._compare(c, want)
        if k == "call" and want:
            return self.timing_safe(c)
        return None

    def _compare(self, c, want: bool):
        op, left, right = c["op"], c["l"], c["r"]
        equal = op in ("==", "===")
        strict = op in ("===", "!==")
        for a, b in ((left, right), (right, left)):
            if strict and self.f.env.guard is not None and is_null(b) and equal != want:
                d = self.f.env.guard.strict_null(self.f, a)
                if d:
                    return d
            if self._nullish(b, strict):
                if is_name(a) and a.get("id") in self.scope.falsy_err:
                    return "an empty callback error" if equal == want else None
                # `term != null` proves; `term == null` is false for authenticated requests. Only plain
                # state counts: a call such as isAuthenticated() returns false, which is not null.
                if self.term_info(a, allow_call=False) and equal != want:
                    return self.term_info(a, allow_call=False)[0]
                return None
        for a, b in ((left, right), (right, left)):
            d = self._equals_literal(a, b, strict)
            if d and equal == want:
                return d
        if equal == want:
            return self.secret_compare(left, right)
        return None

    @staticmethod
    def _nullish(e, strict: bool) -> bool:
        return (not strict) and (is_null(e) or is_undefined(e))

    def _equals_literal(self, a, b, strict: bool):
        """`P === L` with P a property below a term (or a term call compared with `true`) and L a
        non-empty string, non-zero number or `true`: P is not undefined, so the term exists.
        A plain flag (`loggedIn`, `authenticated`, ...) is compared with `true` only; strings that
        mean "no" or "guest" (`'false'`, `'0'`, `'guest'`, ...) prove nothing."""
        if not _good_literal(b):
            return None
        info = self.term_info(a)
        if info is None:
            return None
        desc, depth, is_call, leaf = info
        if depth == 0 and is_call:
            return desc if literal_bool(b) is True else None
        if depth == 0 and leaf in _FLAGS:
            return desc if literal_bool(b) is True else None
        if depth > 0 or strict:
            return desc
        return None
