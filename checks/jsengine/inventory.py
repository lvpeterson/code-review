"""The packages that serve API documentation or a GraphQL endpoint, in one table.

A mount of one of them is listed as a route of its own (`meta["inventory"]` is "swagger" or
"graphql"). The table only says what is served; whether it is protected is for the framework's
auth resolver to tell. Every framework module asks here.
"""
from __future__ import annotations

from checks.jsengine.auth_tables import key_in
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import nodes

SWAGGER = "swagger"
GRAPHQL = "graphql"
METHODS = {SWAGGER: ["GET"], GRAPHQL: ["GET", "POST"]}

# what a call of these gives serves the endpoint when it is mounted
MOUNTS = {
    "npm:swagger-ui-express#default.setup": SWAGGER,
    "npm:swagger-ui-express#setup": SWAGGER,
    "npm:@hono/swagger-ui#swaggerUI": SWAGGER,
    "npm:koa2-swagger-ui#koaSwagger": SWAGGER,
    "npm:@apollo/server/express4#expressMiddleware": GRAPHQL,
    "npm:@as-integrations/express4#expressMiddleware": GRAPHQL,
    "npm:@as-integrations/express5#expressMiddleware": GRAPHQL,
    "npm:@as-integrations/koa#koaMiddleware": GRAPHQL,
    "npm:graphql-http/lib/use/express#createHandler": GRAPHQL,
    "npm:express-graphql#graphqlHTTP": GRAPHQL,
    "npm:graphql-yoga#createYoga": GRAPHQL,
    "npm:@hono/graphql-server#graphqlServer": GRAPHQL,
}

# the static files of a mount: part of it, not a check in front of it
SERVES = frozenset(f"npm:swagger-ui-express#{n}" for n in ("serve", "serveFiles", "serveWithOptions"))

_AROUND = ("call", "new", "cond", "bin", "member")

KOA_SWAGGER = "npm:koa2-swagger-ui#koaSwagger"

# Fastify plugins that add the route themselves: (kind, the option with its path, its default)
FASTIFY = {
    "@fastify/swagger-ui": (SWAGGER, "routePrefix", "/documentation"),
    "mercurius": (GRAPHQL, "path", "/graphql"),
}

NEST_SWAGGER = "npm:@nestjs/swagger#SwaggerModule.setup"


def kind(key: str) -> str | None:
    """"swagger" or "graphql" for what a call of the npm symbol `key` gives, else None."""
    return MOUNTS.get(key)


def of(model, file: str, expr: dict, fn) -> str | None:
    """The kind of endpoint the middleware expression may serve."""
    if expr.get("k") not in ("call", "name", "member", "await", "cond", "bin"):
        return None
    return next((k for o in origins(model, file, expr, fn) if o.kind == "call" and (k := kind(o.key))), None)


def serves(model, file: str, expr: dict, fn) -> bool:
    """Is `expr` nothing but the files of a documentation page?"""
    if expr.get("k") not in ("call", "name", "member"):
        return False
    found = origins(model, file, expr, fn)
    return bool(found) and all(o.kind in ("npm", "call") and key_in(SERVES, o.key) for o in found)


def holds_files(model, file: str, expr: dict, fn, depth=0) -> bool:
    """Are the files of a documentation page served by `expr`: alone, spread, or in a list?"""
    if not isinstance(expr, dict) or depth > 3:
        return False
    k = expr.get("k")
    if k == "spread":
        return holds_files(model, file, expr.get("e"), fn, depth + 1)
    if k == "arr":
        return any(holds_files(model, file, i, fn, depth + 1) for i in expr.get("items") or [])
    if serves(model, file, expr, fn):
        return True
    if k == "name":
        found = resolve_value(model, file, expr, fn)
        if found is not None and found[0].get("k") in ("arr", *_AROUND):
            return holds_files(model, found[1], found[0], found[2], depth + 1)
    # `wrap(files)`, `on && files`, `files[0]`: what comes out of it may serve them
    return k in _AROUND and any(n is not expr and serves(model, file, n, fn) for n in nodes(expr))
