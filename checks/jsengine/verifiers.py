"""Verification: a call that, when it completes normally, proves the request carries a valid token.

Only the library calls in the tables below throw (or reject) on an invalid token. Calls that
return a result instead (`getUser`, `getSession`, `authenticate`, `authorize`, `argon2.verify`,
`totp.verify`, ...) are never verifiers, and neither is `decode`. A call counts only when:

* its token argument is request data (not a constant, not a fallback to a constant),
* its key argument is present and is a non-empty literal; with the env switch on (assumptions.py) any
  value that is not empty and does not come from the request,
* every option object can be read, does not set `ignoreExpiration` and does not allow the
  `none` algorithm,
* an asynchronous verifier is awaited (or its promise is returned to a caller that awaits it),
* it is the whole statement, variable initialiser, assigned value or returned value, with no
  `.then`, `.catch`, `.finally` and no optional chaining on it.

A first-party helper is a verification when every normal completion of the helper is proven.
"""
from __future__ import annotations

from dataclasses import dataclass

from checks.jsengine import assumptions
from checks.jsengine.auth_tables import _variants, key_in
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import (is_name, is_null, is_undefined, literal_bool, optional_chain, prop_of, text,
                                   unwrap_await)
from checks.jsengine.options import UNREADABLE, option_sets

_SWALLOWERS = {"catch", "then", "finally"}


@dataclass(frozen=True)
class Spec:
    name: str
    asynchronous: bool
    token: int
    key: int | None = None  # index of the key argument, when the call takes one
    opts: int | None = None  # index of the options object
    token_prop: str | None = None  # the token is this property of an object argument
    alg_arg: int | None = None  # index of an algorithm string (hono/jwt)


_JWT = Spec("jwt.verify", False, 0, 1, 2)
_FUNCS = {
    "npm:jsonwebtoken#verify": _JWT,
    "npm:jose#jwtVerify": Spec("jwtVerify", True, 0, 1, 2),
    "npm:jose#compactVerify": Spec("compactVerify", True, 0, 1, 2),
    "npm:hono/jwt#verify": Spec("verify", True, 0, 1, None, alg_arg=2),
    "npm:@clerk/backend#verifyToken": Spec("verifyToken", True, 0, 1, 1),
}
_ID_TOKEN = Spec("verifyIdToken", True, 0)
_METHODS = {
    ("npm:firebase-admin#auth", "verifyIdToken"): _ID_TOKEN,
    ("npm:firebase-admin/auth#getAuth", "verifyIdToken"): _ID_TOKEN,
    ("npm:google-auth-library#OAuth2Client", "verifyIdToken"): Spec("verifyIdToken", True, 0, token_prop="idToken"),
    ("npm:aws-jwt-verify#CognitoJwtVerifier.create", "verify"): Spec("verify", True, 0, None, 1),
}
TIMING_SAFE = {"npm:crypto#timingSafeEqual", "npm:node:crypto#timingSafeEqual"}


@dataclass
class Verif:
    desc: str
    promise: bool = False  # an asynchronous verifier whose promise is returned, not awaited


def _lookup(table: dict, key: str):
    for v in _variants(key):
        if v in table:
            return table[v]
    return None


def spec_of(model, rel, fn, call) -> Spec | None:
    """The verifier a call is, when every origin of its callee is the same table entry."""
    found = origins(model, rel, call, fn)  # the call itself: a call of a library function, or a method
    specs = set()
    for o in found:
        spec = None
        if o.kind == "call" and o.key.startswith("npm:"):
            spec = _lookup(_FUNCS, o.key)
        elif o.kind == "method" and o.base is not None and o.base.key.startswith("npm:"):
            for v in _variants(o.base.key):
                spec = spec or _METHODS.get((v, o.key))
        if spec is None:
            return None
        specs.add(spec)
    return next(iter(specs)) if len(specs) == 1 else None


def _is_callback(f, a) -> bool:
    if a.get("k") == "func":
        return True
    if a.get("k") == "name":
        return any(o.kind == "func" for o in origins(f.model, f.rel, a, f.scope.fn))
    return False


def _strings(f, e) -> list[str] | None:
    """The string literals of an array expression (variables followed); None when unreadable."""
    r = resolve_value(f.model, f.rel, e, f.scope.fn)
    if r is None or r[0].get("k") != "arr":
        return None
    out = []
    for it in r[0].get("items") or []:
        if it.get("k") != "str":
            return None
        out.append(it.get("v", ""))
    return out


# The only options a verification may carry. Anything else (`ignoreExpiration`, `ignoreNotBefore`,
# `clockTolerance`, `currentDate`, ...) can widen what the verifier accepts, so it is not one.
ALLOWED_OPTIONS = frozenset({"algorithms", "algorithm", "issuer", "audience", "subject", "jwtid", "nonce",
                             "maxAge", "complete", "typ"})


def _options_ok(f, e) -> bool:
    sets = option_sets(f.model, f.rel, e, f.scope.fn)
    if not sets:
        return False
    for opts in sets:
        if opts is None or UNREADABLE in opts or any(key not in ALLOWED_OPTIONS for key in opts):
            return False
        if "algorithms" in opts:
            algs = _strings(f, opts["algorithms"])
            if not algs or any(a.lower() == "none" for a in algs):
                return False
        if "algorithm" in opts:
            alg = resolve_value(f.model, f.rel, opts["algorithm"], f.scope.fn)
            if alg is None or alg[0].get("k") != "str" or alg[0].get("v", "").lower() in ("", "none"):
                return False
    return True


def _token_expr(f, spec: Spec, arg):
    if spec.token_prop is None:
        return arg
    r = resolve_value(f.model, f.rel, arg, f.scope.fn)
    if r is None or r[0].get("k") != "obj":
        return None
    found = None
    for pr in r[0].get("props") or []:
        if pr.get("spread") or pr.get("key") is None:
            return None  # a spread or computed key may set the token
        if pr["key"] == spec.token_prop:
            found = pr.get("value")
    return found


def literal_key(f, a, depth=0) -> bool:
    """A key that is a non-empty literal in the code: a string, a name with that single definition, or
    `new TextEncoder().encode(..)` / `Buffer.from(..)` of one."""
    if not isinstance(a, dict) or depth > 4:
        return False
    k = a.get("k")
    if k == "str":
        return a.get("v", "") != ""
    if k == "name":
        r = resolve_value(f.model, f.rel, a, f.scope.fn)
        return r is not None and r[0] is not a and literal_key(f, r[0], depth + 1)
    if k == "call":
        callee, args = a.get("callee") or {}, a.get("args") or []
        if callee.get("k") != "member" or len(args) != 1:
            return False
        obj = callee.get("obj") or {}
        encode = (callee.get("prop") == "encode" and obj.get("k") == "new"
                  and is_name(obj.get("callee"), "TextEncoder"))
        buffer = callee.get("prop") == "from" and is_name(obj, "Buffer")
        return (encode or buffer) and literal_key(f, args[0], depth + 1)
    return False


def _bad_key(f, a) -> bool:
    """A key that is empty, may come from the request, or (with the env switch off) is not a literal."""
    k = a.get("k")
    if k == "str" and a.get("v") == "":
        return True
    if is_null(a) or is_undefined(a) or literal_bool(a) is False:
        return True
    if f.pr.request_reaches(a):
        return True
    if assumptions.env_secrets_assumed() or literal_key(f, a):
        return False
    f.res.refused.add(assumptions.ENV_REASON)
    return True


def _conditions(f, spec: Spec, args: list) -> bool:
    """Token, key and option checks for a call with the arguments `args` (no callback)."""
    if len(args) <= spec.token or any(a.get("k") == "spread" for a in args):
        return False
    tok = _token_expr(f, spec, args[spec.token])
    if tok is None or not f.pr.derived(tok, "token"):
        return False
    if spec.key is not None and (len(args) <= spec.key or _bad_key(f, args[spec.key])):
        return False
    if spec.opts is not None and len(args) > spec.opts and not _options_ok(f, args[spec.opts]):
        return False
    if spec.alg_arg is not None and len(args) > spec.alg_arg:
        a = args[spec.alg_arg]
        if a.get("k") != "str" or a.get("v", "").lower() == "none":
            return False
    return True


def _library(f, call, awaited: bool, ret: bool) -> Verif | None:
    spec = spec_of(f.model, f.rel, f.scope.fn, call)
    if spec is None:
        return None
    args = call.get("args") or []
    if any(_is_callback(f, a) for a in args):
        return None  # callback form: see `callback_form`
    promise = False
    if spec.asynchronous and not awaited:
        if not ret:
            return None
        promise = True
    if not _conditions(f, spec, args):
        return None
    return Verif(f"{spec.name}(...) completing without error", promise)


def _helper(f, call, awaited: bool, ret: bool) -> Verif | None:
    runs = f.helper_runs(call)
    if not runs:
        return None
    promise = False
    for h, res in runs:
        if not res.completes or res.unproven_completion or res.falsy_completion or res.term_completion:
            return None
        need = h.is_async or res.returns_promise
        if need and not awaited:
            if not ret:
                return None
            promise = True
        elif awaited and not need:
            return None
    return Verif(f"{text(call.get('callee'))}(...) completing without error", promise)


def verification(f, e, ret: bool = False) -> Verif | None:
    """Is expression `e` (a whole statement, initialiser, assigned or returned value) a
    verification? `ret` allows an un-awaited promise to be handed back to the caller."""
    call, awaited = unwrap_await(e)
    if not isinstance(call, dict) or call.get("k") != "call" or optional_chain(call):
        return None
    callee = call.get("callee") or {}
    if callee.get("k") == "member" and prop_of(callee) in _SWALLOWERS:
        return None
    return _library(f, call, awaited, ret) or _helper(f, call, awaited, ret)


def library_verification(f, e) -> Verif | None:
    """Like `verification`, but only for a library verifier call (not a first-party helper): the
    value such a call returns is what the verified token says."""
    call, awaited = unwrap_await(e)
    if not isinstance(call, dict) or call.get("k") != "call" or optional_chain(call):
        return None
    callee = call.get("callee") or {}
    if callee.get("k") == "member" and prop_of(callee) in _SWALLOWERS:
        return None
    return _library(f, call, awaited, False)


def callback_form(f, call) -> int | None:
    """Index of the callback of `jwt.verify(token, key, [options], (err, decoded) => ...)` when
    the rest of the call satisfies the verification conditions."""
    spec = spec_of(f.model, f.rel, f.scope.fn, call)
    if spec is not _JWT or optional_chain(call):
        return None
    args = call.get("args") or []
    if not args or args[-1].get("k") != "func":
        return None
    head = args[:-1]
    # the key position may hold a resolver function (a literal or a first-party function)
    if any(_is_callback(f, a) for i, a in enumerate(head) if i != spec.key) or not _conditions(f, spec, head):
        return None
    return len(args) - 1

