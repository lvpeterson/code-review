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
    "npm:koa-jwt#default",
    "npm:koa-basic-auth#default",
    "npm:hono/jwt#jwt",
    "npm:hono/jwk#jwk",
    "npm:hono/basic-auth#basicAuth",
    "npm:hono/bearer-auth#bearerAuth",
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
    "npm:@koa/cors#default",
    "npm:koa-bodyparser#default",
    "npm:@koa/bodyparser#bodyParser",
    "npm:koa-body#default",
    "npm:koa-body#koaBody",
    "npm:koa-helmet#default",
    "npm:koa-static#default",
    "npm:koa-logger#default",
    "npm:koa-compress#default",
    "npm:koa-session#default",
    "npm:koa-ratelimit#default",
    "npm:koa-passport#default.initialize",
    "npm:koa-passport#default.session",
    "npm:hono/cors#cors",
    "npm:hono/logger#logger",
    "npm:hono/secure-headers#secureHeaders",
    "npm:hono/compress#compress",
    "npm:hono/etag#etag",
    "npm:hono/pretty-json#prettyJSON",
    "npm:hono/csrf#csrf",
    "npm:hono/body-limit#bodyLimit",
})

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


# Fastify packages, by name. Registering these adds no hook that decides who is let through.
FASTIFY_PLAIN_PLUGINS: frozenset[str] = frozenset(
    f"@fastify/{n}" for n in (
        "cors", "helmet", "cookie", "session", "secure-session", "formbody", "multipart", "static", "view",
        "rate-limit", "sensible", "swagger", "swagger-ui", "compress", "websocket", "env", "postgres", "redis",
        "mongodb", "under-pressure"))
# ... and these are read where the check they provide is used
FASTIFY_AUTH_PLUGINS: frozenset[str] = frozenset(
    {"@fastify/auth", "@fastify/basic-auth", "@fastify/bearer-auth", "@fastify/jwt"})
# these act on what is sent, so a reply sent without `return` may let the handler start
FASTIFY_SEND_CHANGERS: frozenset[str] = frozenset(
    {"@fastify/compress", "@fastify/session", "@fastify/secure-session"})
