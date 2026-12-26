"""Known middleware, by npm symbol, for the three-state auth resolution.

Keys are `npm:<spec>#<export>`; a member of a default or namespace import is
`npm:<spec>#default.<prop>` here and `npm:<spec>#<prop>` in the bindings (which
drop the `default.` head), so lookups try both spellings (`table_class`).
A package in neither table is `unknown`, never auth and never non-auth.
"""
from __future__ import annotations

import re

AUTH_MIDDLEWARE: frozenset[str] = frozenset({
    "npm:passport#default.authenticate",
    "npm:koa-passport#default.authenticate",
    "npm:express-jwt#expressjwt",
    "npm:express-jwt#default",
    "npm:express-openid-connect#requiresAuth",
    "npm:express-openid-connect#auth",
    "npm:connect-ensure-login#ensureLoggedIn",
    "npm:@clerk/express#requireAuth",
    "npm:express-basic-auth#default",
    "npm:hono/jwt#jwt",
    "npm:hono/jwk#jwk",
    "npm:hono/basic-auth#basicAuth",
    "npm:hono/bearer-auth#bearerAuth",
    "npm:@hono/clerk-auth#clerkMiddleware",
    "npm:@auth/express#ExpressAuth",
})

# Protective only because they read login state that something else set on the request
STATE_READERS: frozenset[str] = frozenset({
    "npm:connect-ensure-login#ensureLoggedIn",
    "npm:express-openid-connect#requiresAuth",
    "npm:@clerk/express#requireAuth",
})

NON_AUTH_MIDDLEWARE: frozenset[str] = frozenset({
    "npm:cors#default",
    "npm:helmet#default",
    "npm:morgan#default",
    "npm:compression#default",
    "npm:cookie-parser#default",
    "npm:body-parser#*",
    "npm:body-parser#json",
    "npm:body-parser#urlencoded",
    "npm:express#default.json",
    "npm:express#default.urlencoded",
    "npm:express#default.static",
    "npm:express#json",
    "npm:express#urlencoded",
    "npm:express#static",
    "npm:express-rate-limit#default",
    "npm:express-rate-limit#rateLimit",
    "npm:multer#default",
    "npm:express-session#default",
    "npm:passport#default.initialize",
    "npm:passport#default.session",
    "npm:hono/cors#cors",
    "npm:hono/logger#logger",
    "npm:hono/secure-headers#secureHeaders",
    "npm:hono/compress#compress",
    "npm:hono/etag#etag",
    "npm:hono/pretty-json#prettyJSON",
    "npm:hono/csrf#csrf",
    "npm:hono/body-limit#bodyLimit",
})

# `passport.authenticate(<name>)` fails closed (answers 401, or redirects to the provider) for these
# strategies. `session` and `anonymous` pass requests without credentials on, and any other name
# is whatever the project registered under it.
FAIL_CLOSED_STRATEGIES: frozenset[str] = frozenset({
    "jwt", "local", "basic", "digest", "bearer", "oauth2", "openidconnect", "google", "github", "facebook",
    "twitter", "linkedin", "microsoft", "azure-ad", "auth0", "saml", "ldapauth", "headerapikey", "localapikey",
})
# npm packages named passport-* whose strategies pass requests on instead of failing
PASS_THROUGH_STRATEGY_PKGS: frozenset[str] = frozenset({"passport-anonymous", "passport-custom"})

AUTH_NAME_HINT = re.compile(r"(?i)(auth|login|session|jwt|token|guard|protect|verify|permission|role|admin|ensure)")


def _variants(key: str) -> list[str]:
    spec, _, exp = key[4:].rpartition("#")
    out = [key]
    if exp.startswith("default."):
        out.append(f"npm:{spec}#{exp[len('default.'):]}")
    elif "." not in exp and exp not in ("default", "*"):
        out.append(f"npm:{spec}#default.{exp}")
    return out


def key_in(keys, key: str) -> bool:
    return any(v in keys for v in _variants(key))


def table_class(key: str) -> str | None:
    """"protective" | "not_auth" for a symbol in the tables, else None."""
    variants = _variants(key)
    if any(v in AUTH_MIDDLEWARE for v in variants):
        return "protective"
    if any(v in NON_AUTH_MIDDLEWARE for v in variants):
        return "not_auth"
    return None
