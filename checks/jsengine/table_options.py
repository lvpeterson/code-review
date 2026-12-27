"""The options a protective table middleware may carry. Anything else (another key, a spread, an
object that cannot be read, a function as any value) means the middleware is not known to deny.

Value kinds:
  PLAIN  data: literals, arrays and objects of data, `process.env.X`, never a function or a call result
  KEY    a signing key or secret (keys.py); an array or object of them is checked element by element
  ALGS   PLAIN that does not name the `none` algorithm
  TRUE / FALSE  the literal that keeps the check on

express-jwt throws when it is built with a missing or empty `secret`, so for that option alone a
plain `process.env.X` is accepted without the env switch: unset, the app does not start.
"""
from __future__ import annotations

from checks.jsengine import keys
from checks.jsengine.auth_tables import _variants
from checks.jsengine.bindings import resolve_value
from checks.jsengine.exprs import chain, is_name, literal_bool, nodes
from checks.jsengine.options import UNREADABLE, option_sets

PLAIN, KEY, ALGS, TRUE, FALSE = "plain", "key", "algs", "true", "false"

_PASSPORT = dict.fromkeys((
    # passport.authenticate: what happens after success or failure, and what is asked of the provider
    "session", "failureRedirect", "failureMessage", "failureFlash", "failWithError", "successRedirect",
    "successReturnToOrRedirect", "successMessage", "successFlash", "scope", "prompt", "keepSessionInfo"), PLAIN)
_EXPRESS_JWT = {"secret": KEY, "algorithms": ALGS, "audience": PLAIN, "issuer": PLAIN,
                "requestProperty": PLAIN,  # where the payload is put on the request
                "credentialsRequired": TRUE}
_HONO_TOKEN = {"cookie": PLAIN, "headerName": PLAIN}  # where the token is read from

OPTIONS: dict[str, dict] = {
    "npm:passport#default.authenticate": _PASSPORT,
    "npm:koa-passport#default.authenticate": _PASSPORT,
    "npm:express-jwt#expressjwt": _EXPRESS_JWT,
    "npm:express-jwt#default": _EXPRESS_JWT,
    "npm:express-openid-connect#auth": {
        "authRequired": TRUE, "secret": KEY,  # signs the session cookie
        "baseURL": PLAIN, "clientID": PLAIN, "clientSecret": PLAIN, "issuerBaseURL": PLAIN,
        "idpLogout": PLAIN, "auth0Logout": PLAIN, "authorizationParams": PLAIN, "routes": PLAIN},
    "npm:express-openid-connect#requiresAuth": {},
    "npm:connect-ensure-login#ensureLoggedIn": {"redirectTo": PLAIN, "setReturnTo": PLAIN},
    "npm:@clerk/express#requireAuth": {"signInUrl": PLAIN, "signUpUrl": PLAIN},
    "npm:express-basic-auth#default": {"users": KEY, "challenge": PLAIN, "realm": PLAIN,
                                       "unauthorizedResponse": PLAIN},
    "npm:hono/jwt#jwt": {"secret": KEY, "alg": ALGS, **_HONO_TOKEN},
    "npm:hono/jwk#jwk": {"jwks_uri": KEY, "alg": ALGS, "allow_anon": FALSE, **_HONO_TOKEN},
    "npm:hono/basic-auth#basicAuth": {"username": PLAIN, "password": KEY, "realm": PLAIN},
    "npm:hono/bearer-auth#bearerAuth": {"token": KEY, "realm": PLAIN, "prefix": PLAIN, "headerName": PLAIN},
}
# the option a library refuses to be built without (checked in its source)
_REQUIRED_KEY = {"npm:express-jwt#expressjwt": "secret", "npm:express-jwt#default": "secret"}
_EVERY_ARGUMENT = {"npm:hono/basic-auth#basicAuth"}  # basicAuth(user, ...moreUsers)
_STRING_ARGUMENT = {"npm:connect-ensure-login#ensureLoggedIn"}  # ensureLoggedIn('/login')
_WEAK_WHEN = {"credentialsRequired": False, "passthrough": True, "authRequired": False, "allow_anon": True}


def _entry(key: str):
    return next(((v, OPTIONS[v]) for v in _variants(key) if v in OPTIONS), (None, None))


def _data(model, file, fn, e, depth=0) -> bool:
    if not isinstance(e, dict) or depth > 5:
        return False
    k = e.get("k")
    if k in ("str", "num", "bool", "null", "regex"):
        return True
    if k == "tpl":
        return not e.get("tag") and all(isinstance(p, str) or _data(model, file, fn, p, depth + 1)
                                        for p in e.get("parts") or [])
    if k == "member":
        base, props = chain(e)
        return is_name(base, "process") and len(props) == 2 and props[0] == "env" and bool(props[1])
    if k == "bin":
        return _data(model, file, fn, e.get("l"), depth + 1) and _data(model, file, fn, e.get("r"), depth + 1)
    if k == "arr":
        return all(_data(model, file, fn, i, depth + 1) for i in e.get("items") or [])
    if k == "obj":
        return all(not p.get("spread") and p.get("key") is not None
                   and _data(model, file, fn, p.get("value"), depth + 1) for p in e.get("props") or [])
    if k == "name":
        if e.get("id") == "undefined":
            return True
        r = resolve_value(model, file, e, fn)
        return r is not None and r[0] is not e and _data(model, r[1], r[2], r[0], depth + 1)
    return False


def _plain_env(model, file, fn, e) -> bool:
    """`process.env.X` itself, or a const holding exactly that."""
    r = resolve_value(model, file, e, fn)
    if r is None:
        return False
    base, props = chain(r[0])
    # the helper leaves the sym of a first-party require null, so the imports are checked too
    shadowed = any(n.get("local") == "process" for i in model.ir[r[1]].imports for n in i.names)
    return (is_name(base, "process") and not base.get("sym") and not shadowed
            and len(props) == 2 and props[0] == "env" and bool(props[1]))


def _key_refusal(model, file, fn, e, depth=0) -> str | None:
    """Why the key value `e` is not accepted, else None."""
    if depth < 3 and e.get("k") == "arr":
        items = e.get("items") or []
        if not items:
            return "a key list is empty"
        return next((w for i in items if (w := _key_refusal(model, file, fn, i, depth + 1))), None)
    if depth < 3 and e.get("k") == "obj":
        props = e.get("props") or []
        if any(p.get("spread") or p.get("key") is None for p in props):
            return "options could not be read"
        return next((w for p in props if (w := _key_refusal(model, file, fn, p["value"], depth + 1))), None)
    ok, reason = keys.accepted(model, file, fn, e)
    return None if ok else reason or "a key or secret is empty, a function or cannot be read"


def _value_refusal(model, file, fn, name, kind, e) -> str | None:
    if kind == KEY:
        return _key_refusal(model, file, fn, e)
    if kind in (TRUE, FALSE):
        return None if literal_bool(e) is (kind == TRUE) else f"the option {name} could not be read"
    if not _data(model, file, fn, e):
        return f"the option {name} is a function or a value that cannot be read"
    if kind == ALGS and any(n.get("k") == "str" and n.get("v", "").lower() == "none" for n in nodes(e)):
        return f"the option {name} allows the none algorithm"
    return None


def refusal(model, origin, fn) -> str | None:
    """Why the options of the table call `origin` keep it from being protective, else None."""
    entry, allowed = _entry(origin.key)
    if entry is None:
        return None
    args = origin.site.get("args") or []
    if entry.endswith(".authenticate"):
        args = args[1:2]  # the strategy name and a callback are judged by the caller
    elif not allowed and args:
        return "it is called with an argument the engine does not read"
    elif len(args) > 1 and entry not in _EVERY_ARGUMENT:
        return "it is called with more arguments than the engine reads"
    for a in args:
        if a.get("k") == "spread":
            return "options could not be read"
        if a.get("k") == "str" and entry in _STRING_ARGUMENT:
            continue
        for opts in option_sets(model, origin.file, a, fn):
            if opts is None:
                return "options could not be read"
            if UNREADABLE in opts:
                return "an options variable is changed after it is defined or handed to other code"
            for name, value in opts.items():
                if literal_bool(value) is not None and _WEAK_WHEN.get(name) is literal_bool(value):
                    return f"{name} is {str(literal_bool(value)).lower()}, so requests without credentials pass"
                if name not in allowed:
                    return f"the option {name} is not one the engine reads"
                if _REQUIRED_KEY.get(entry) == name and _plain_env(model, origin.file, fn, value):
                    continue
                why = _value_refusal(model, origin.file, fn, name, allowed[name], value)
                if why:
                    return why
    return None
