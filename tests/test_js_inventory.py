"""Swagger and GraphQL mounts listed as routes; every test runs on both frontends (js_mode).
An inventory route gets its state only from the framework's own resolver."""
from pathlib import Path

import pytest

from checks.jsengine import (auth, auth_fastify, auth_nestjs, inventory, project, routes_express, routes_fastify,
                             routes_hono, routes_koa, routes_nestjs)

_X = ("const express = require('express');\nconst swaggerUi = require('swagger-ui-express');\n"
      "const app = express();\nconst doc = {};\n"
      "const basic = require('express-basic-auth');\n"
      "const requireAuth = basic({ users: { admin: 'fixture-only' } });\n")


def _model(tmp_path: Path, files: dict):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return project.get_model(tmp_path)


def _found(model, discover, resolve):
    """[(path, methods, state or None, inventory or None, route)] of every route."""
    routes, ctx = discover(model)
    for r in routes:
        resolve(model, r, ctx)
    return routes


def _express(tmp_path, src, **more):
    return _found(_model(tmp_path, {"app.js": src, **more}), routes_express.discover, auth.resolve)


def _inv(routes):
    return sorted((r.path, tuple(r.methods), r.meta["auth"]["state"], r.meta["inventory"])
                  for r in routes if r.meta.get("inventory"))


def test_table_kinds():
    assert inventory.kind("npm:swagger-ui-express#default.setup") == "swagger"
    assert inventory.kind("npm:swagger-ui-express#setup") == "swagger"
    assert inventory.kind("npm:@hono/swagger-ui#swaggerUI") == "swagger"
    assert inventory.kind("npm:koa2-swagger-ui#koaSwagger") == "swagger"
    for key in ("npm:@apollo/server/express4#expressMiddleware", "npm:@as-integrations/express4#expressMiddleware",
                "npm:@as-integrations/express5#expressMiddleware", "npm:@as-integrations/koa#koaMiddleware",
                "npm:graphql-http/lib/use/express#createHandler", "npm:express-graphql#graphqlHTTP",
                "npm:graphql-yoga#createYoga", "npm:@hono/graphql-server#graphqlServer"):
        assert inventory.kind(key) == "graphql", key
    assert inventory.kind("npm:swagger-ui-express#serve") is None
    assert inventory.kind("npm:express#default.json") is None


@pytest.mark.parametrize("before,state", [("", "unprotected"), ("app.use(requireAuth);\n", "protected")])
def test_express_swagger_behind_and_in_front_of_login(tmp_path, js_mode, before, state):
    routes = _express(tmp_path, _X + before + "app.use('/docs', swaggerUi.serve, swaggerUi.setup(doc));\n"
                      "app.use(requireAuth);\n")
    assert _inv(routes) == [("/docs", ("GET",), state, "swagger")]
    assert len(routes) == 1 and routes[0].meta["framework"] == "express"


def test_express_middleware_in_the_call_belongs_to_the_route(tmp_path, js_mode):
    routes = _express(tmp_path, _X + "app.use('/a', requireAuth, swaggerUi.serve, swaggerUi.setup(doc));\n"
                      "app.use('/b', swaggerUi.serve, swaggerUi.setup(doc), requireAuth);\n"
                      "app.use('/c', [requireAuth, swaggerUi.serve, swaggerUi.setup(doc)]);\n"
                      "app.use('/d', swaggerUi.serveFiles(doc), swaggerUi.setup(doc));\n")
    assert [(p, s) for p, _, s, _ in _inv(routes)] == [
        ("/a", "protected"), ("/b", "unprotected"), ("/c", "protected"), ("/d", "unprotected")]


def test_express_basic_auth_in_front_of_swagger(tmp_path, js_mode):
    routes = _express(tmp_path, _X + "const basicAuth = require('express-basic-auth');\n"
                      "app.use('/docs', basicAuth({ users: { admin: process.env.PW } }), swaggerUi.serve, "
                      "swaggerUi.setup(doc));\n")
    assert _inv(routes)[0][2] in ("protected", "unknown")


def test_express_swagger_inside_a_router(tmp_path, js_mode):
    routes = _express(tmp_path, _X + "const r = express.Router();\nr.use('/docs', swaggerUi.serve, "
                      "swaggerUi.setup(doc));\napp.use('/api', requireAuth, r);\n"
                      "const lost = express.Router();\nlost.use('/docs', swaggerUi.setup(doc));\n")
    got = {(r.path, r.meta["auth"]["state"], bool(r.meta.get("unmounted"))) for r in routes}
    assert got == {("/api/docs", "protected", False), ("/docs", "unknown", True)}


def test_express_dynamic_path(tmp_path, js_mode):
    routes = _express(tmp_path, _X + "app.use(process.env.DOCS_PATH, swaggerUi.serve, swaggerUi.setup(doc));\n")
    assert [(r.path, r.meta.get("path_dynamic")) for r in routes] == [("/<dynamic>", True)]


@pytest.mark.parametrize("imp,call", [
    ("const { expressMiddleware } = require('@apollo/server/express4');", "expressMiddleware(server)"),
    ("import { expressMiddleware } from '@as-integrations/express5';", "expressMiddleware(server, { context })"),
    ("const { createHandler } = require('graphql-http/lib/use/express');", "createHandler({ schema })"),
    ("const { graphqlHTTP } = require('express-graphql');", "graphqlHTTP({ schema })"),
    ("import { createYoga } from 'graphql-yoga';", "createYoga({ schema })"),
])
def test_express_graphql_mounts(tmp_path, js_mode, imp, call):
    routes = _express(tmp_path, _X + imp + f"\napp.use('/graphql', express.json(), {call});\n")
    assert _inv(routes) == [("/graphql", ("GET", "POST"), "unprotected", "graphql")]


def test_express_verb_route_is_marked_not_doubled(tmp_path, js_mode):
    routes = _express(tmp_path, _X + "const { graphqlHTTP } = require('express-graphql');\n"
                      "app.post('/graphql', graphqlHTTP({ schema }));\napp.get('/docs', swaggerUi.setup(doc));\n")
    assert sorted((r.path, tuple(r.methods), r.meta.get("inventory")) for r in routes) == [
        ("/docs", ("GET",), "swagger"), ("/graphql", ("POST",), "graphql")]


def test_hono_swagger_and_graphql(tmp_path, js_mode):
    src = ("import { Hono } from 'hono';\nimport { swaggerUI } from '@hono/swagger-ui';\n"
           "import { graphqlServer } from '@hono/graphql-server';\nimport { bearerAuth } from 'hono/bearer-auth';\n"
           "const app = new Hono();\napp.use('/ui', swaggerUI({ url: '/doc' }));\n"
           "app.use('/graphql', bearerAuth({ token: process.env.T }), graphqlServer({ schema }));\n")
    routes = _found(_model(tmp_path, {"app.ts": src}), routes_hono.discover, auth.resolve)
    assert [(p, m, i) for p, m, _, i in _inv(routes)] == [("/graphql", ("GET", "POST"), "graphql"),
                                                           ("/ui", ("GET",), "swagger")]
    assert [s for _, _, s, _ in _inv(routes)][1] == "unprotected"
    assert _inv(routes)[0][2] != "unprotected"


def test_koa_swagger_and_graphql(tmp_path, js_mode):
    src = ("const Koa = require('koa');\nconst Router = require('@koa/router');\n"
           "const { koaSwagger } = require('koa2-swagger-ui');\n"
           "const { koaMiddleware } = require('@as-integrations/koa');\nconst app = new Koa();\n"
           "const requireAuth = require('koa-basic-auth')({ name: 'admin', pass: 'fixture-only' });\n"
           "const r = new Router();\nr.use('/docs', koaSwagger({ routePrefix: false }));\n"
           "app.use(r.routes());\napp.use(requireAuth);\n"
           "const g = new Router();\ng.use('/graphql', requireAuth, koaMiddleware(server));\napp.use(g.routes());\n")
    routes = _found(_model(tmp_path, {"app.js": src}), routes_koa.discover, auth.resolve)
    assert [(p, i) for p, _, _, i in _inv(routes)] == [("/docs", "swagger"), ("/graphql", "graphql")]
    states = [s for _, _, s, _ in _inv(routes)]
    assert states[0] == "unprotected" and states[1] == "protected"


# -- Fastify ---------------------------------------------------------------------

_F = ("const Fastify = require('fastify');\nconst app = Fastify();\n"
      "app.register(require('@fastify/jwt'), { secret: 'fixture-only' });\n"
      "const auth = async (request, reply) => { await request.jwtVerify() };\n")


def _fastify(tmp_path, src, **more):
    return _found(_model(tmp_path, {"app.js": src, **more}), routes_fastify.discover, auth_fastify.resolve)


@pytest.mark.parametrize("opts,path", [("", "/documentation"), (", { routePrefix: '/docs' }", "/docs")])
def test_fastify_swagger_ui_default_and_custom_prefix(tmp_path, js_mode, opts, path):
    routes = _fastify(tmp_path, _F + f"app.register(require('@fastify/swagger-ui'){opts});\n")
    assert _inv(routes) == [(path, ("GET",), "unprotected", "swagger")]
    assert routes[0].meta["framework"] == "fastify"


def test_fastify_parent_hooks_apply(tmp_path, js_mode):
    routes = _fastify(tmp_path, _F + "app.addHook('onRequest', auth);\n"
                      "app.register(require('@fastify/swagger-ui'), { routePrefix: '/docs' });\n")
    assert _inv(routes) == [("/docs", ("GET",), "protected", "swagger")]


def test_fastify_hook_of_a_sibling_context_does_not_apply(tmp_path, js_mode):
    routes = _fastify(tmp_path, _F + "app.register(async (i) => { i.addHook('onRequest', auth); });\n"
                      "app.register(async (i) => { i.register(require('@fastify/swagger-ui')); }, "
                      "{ prefix: '/v1' });\n")
    assert _inv(routes) == [("/v1/documentation", ("GET",), "unprotected", "swagger")]


def test_fastify_ui_hooks_never_protect(tmp_path, js_mode):
    routes = _fastify(tmp_path, _F + "app.register(require('@fastify/swagger-ui'), "
                      "{ routePrefix: '/docs', uiHooks: { onRequest: auth } });\n")
    assert _inv(routes) == [("/docs", ("GET",), "unknown", "swagger")]


def test_fastify_unreadable_options(tmp_path, js_mode):
    routes = _fastify(tmp_path, _F + "app.register(require('@fastify/swagger-ui'), makeOptions());\n")
    assert [(r.path, r.meta.get("path_dynamic"), r.meta["auth"]["state"]) for r in routes] == [
        ("/<dynamic>", True, "unknown")]


@pytest.mark.parametrize("opts,paths", [("{ schema }", ["/graphql"]), ("{ schema, path: '/gql' }", ["/gql"]),
                                        ("{ schema, routes: false }", []),
                                        ("{ schema, routes: flag }", ["/graphql"])])
def test_fastify_mercurius(tmp_path, js_mode, opts, paths):
    routes = _fastify(tmp_path, _F + f"app.register(require('mercurius'), {opts});\n")
    assert [p for p, *_ in _inv(routes)] == paths
    assert all(m == ("GET", "POST") and s == "unknown" for _, m, s, _ in _inv(routes))


# -- NestJS ----------------------------------------------------------------------

_MAIN = ("import { NestFactory } from '@nestjs/core';\n"
         "import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';\nimport { AppModule } from './app.module';\n"
         "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
         "  const document = SwaggerModule.createDocument(app, new DocumentBuilder().build());\n  BODY\n"
         "  await app.listen(3000);\n}\nbootstrap();\n")
_GUARD = ("import { Injectable, CanActivate, ExecutionContext, UnauthorizedException } from '@nestjs/common';\n"
          "@Injectable()\nexport class AuthGuard implements CanActivate {\n"
          "  canActivate(context: ExecutionContext) {\n    const req = context.switchToHttp().getRequest();\n"
          "    if (!req.headers.authorization) throw new UnauthorizedException();\n    return true;\n  }\n}\n")
_MODULE = ("import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\n"
           "import { AuthGuard } from './auth.guard';\nIMPORTS\n"
           "@Module({ imports: [MODS], providers: [{ provide: APP_GUARD, useClass: AuthGuard }] })\n"
           "export class AppModule {}\n")


def _nest(tmp_path, body, imports="", mods="", **more):
    main = "import helmet from 'helmet';\nimport basicAuth from 'express-basic-auth';\n" + _MAIN.replace("BODY", body)
    files = {"src/main.ts": main, "src/auth.guard.ts": _GUARD,
             "src/app.module.ts": _MODULE.replace("IMPORTS", imports).replace("MODS", mods),
             "package.json": '{"dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}', **more}
    return _found(_model(tmp_path, files), routes_nestjs.discover, auth_nestjs.resolve)


def test_nest_swagger_is_unprotected_despite_app_guard(tmp_path, js_mode):
    routes = _nest(tmp_path, "app.useGlobalGuards(new AuthGuard());\n  SwaggerModule.setup('api', app, document);")
    assert _inv(routes) == [("/api", ("GET",), "unprotected", "swagger")]
    assert routes[0].meta["framework"] == "nestjs"


def test_nest_swagger_global_prefix(tmp_path, js_mode):
    routes = _nest(tmp_path, "app.setGlobalPrefix('v1');\n  SwaggerModule.setup('a', app, document);\n"
                   "  SwaggerModule.setup('b', app, document, { useGlobalPrefix: true });")
    assert [p for p, *_ in _inv(routes)] == ["/a", "/v1/b"]


def test_nest_swagger_in_a_condition_and_dynamic_path(tmp_path, js_mode):
    routes = _nest(tmp_path, "if (process.env.NODE_ENV !== 'production') {\n    "
                   "SwaggerModule.setup(process.env.P, app, document);\n  }")
    assert [(r.path, r.meta.get("path_dynamic")) for r in routes] == [("/<dynamic>", True)]


@pytest.mark.parametrize("use,state", [
    ("app.use(helmet());", "unprotected"),
    ("app.use('/api', basicAuth({ users: { a: 'b' } }));", "unknown"),
    ("app.use(session);", "unknown"),
    ("app.getHttpAdapter().use(session);", "unknown"),
    ("app.getHttpAdapter().getInstance().addHook('onRequest', session);", "unknown"),
])
def test_nest_swagger_with_bootstrap_middleware(tmp_path, js_mode, use, state):
    body = f"{use}\n  SwaggerModule.setup('api', app, document);"
    routes = _nest(tmp_path, body)
    assert _inv(routes) == [("/api", ("GET",), state, "swagger")]


_GQL_IMPORTS = "import { GraphQLModule } from '@nestjs/graphql';\nimport { ApolloDriver } from '@nestjs/apollo';\n"


@pytest.mark.parametrize("call,path", [("GraphQLModule.forRoot({ driver: ApolloDriver })", "/graphql"),
                                       ("GraphQLModule.forRoot({ driver: ApolloDriver, path: '/gql' })", "/gql")])
def test_nest_graphql_endpoint_is_unknown(tmp_path, js_mode, call, path):
    routes = _nest(tmp_path, "", imports=_GQL_IMPORTS, mods=call)
    assert _inv(routes) == [(path, ("GET", "POST"), "unknown", "graphql")]


# -- forms that look protected, or could be lost ----------------------------------

@pytest.mark.parametrize("src,expected", [
    # a check behind the static files does not keep them, or the document in them, from anyone
    ("app.use('/docs', swaggerUi.serve, requireAuth, swaggerUi.setup(doc));\n", [("/docs", "unprotected")]),
    ("app.use('/docs', swaggerUi.setup(doc));\napp.use('/docs', requireAuth);\n", [("/docs", "unprotected")]),
    ("app.use('/api', requireAuth);\napp.use('/docs', swaggerUi.setup(doc));\n", [("/docs", "unprotected")]),
    ("if (process.env.A) app.use(requireAuth);\napp.use('/docs', swaggerUi.setup(doc));\n", [("/docs", "unknown")]),
    ("const r = express.Router();\nr.use('/d', swaggerUi.setup(doc));\napp.use('/a', requireAuth, r);\n"
     "app.use('/b', r);\n", [("/a/d", "protected"), ("/b/d", "unprotected")]),
    ("app.use('/a', requireAuth);\napp.use(['/a', '/b'], swaggerUi.setup(doc));\n",
     [("/a", "protected"), ("/b", "unprotected")]),
    # an app that nothing is seen to hand over: listed all the same
    ("module.exports = (server) => { server.use('/docs', swaggerUi.serve, swaggerUi.setup(doc)); };\n",
     [("/docs", "unknown")]),
    ("function docs(s) { s.use('/docs', swaggerUi.setup(doc)); }\napp.use(requireAuth);\ndocs(app);\n",
     [("/docs", "protected")]),
    ("const page = swaggerUi.setup(doc);\napp.use('/docs', swaggerUi.serve, page);\n", [("/docs", "unprotected")]),
])
def test_express_adversarial(tmp_path, js_mode, src, expected):
    assert [(p, s) for p, _, s, _ in _inv(_express(tmp_path, _X + src))] == expected


@pytest.mark.parametrize("src,state", [
    ("app.register(require('@fastify/swagger-ui'));\napp.addHook('onRequest', auth);\n", "unknown"),
    ("if (process.env.A) app.addHook('onRequest', auth);\napp.register(require('@fastify/swagger-ui'));\n",
     "unknown"),
    ("app.addHook('onSend', auth);\napp.register(require('@fastify/swagger-ui'));\n", "unprotected"),
    ("app.register(require('@fastify/swagger-ui'), { ...other });\n", "unknown"),
])
def test_fastify_adversarial(tmp_path, js_mode, src, state):
    assert [s for _, _, s, _ in _inv(_fastify(tmp_path, _F + src))] == [state]


@pytest.mark.parametrize("main", [
    "const server = express();\n server.use(session);\n "
    "const app = await NestFactory.create(AppModule, new ExpressAdapter(server));",
    "const app = await NestFactory.create(AppModule);\n lock(app);",
])
def test_nest_adversarial_middleware(tmp_path, js_mode, main):
    src = ("import { NestFactory } from '@nestjs/core';\nimport { SwaggerModule } from '@nestjs/swagger';\n"
           "import { ExpressAdapter } from '@nestjs/platform-express';\nimport express from 'express';\n"
           "import { AppModule } from './app.module';\n"
           f"async function boot() {{\n {main}\n SwaggerModule.setup('a', app, {{}});\n await app.listen(3);\n}}\n"
           "function lock(a) { a.use(session); }\nboot();\n")
    module = "import { Module } from '@nestjs/common';\n@Module({})\nexport class AppModule {}\n"
    routes = _found(_model(tmp_path, {"main.ts": src, "app.module.ts": module}), routes_nestjs.discover,
                    auth_nestjs.resolve)
    assert [(p, s) for p, _, s, _ in _inv(routes)] == [("/a", "unknown")]


def test_nest_graphql_endpoint_is_not_added_beside_its_operations(tmp_path, js_mode):
    resolver = "import { Resolver, Query } from '@nestjs/graphql';\n@Resolver()\nexport class R { @Query() q() {} }\n"
    module = ("import { Module } from '@nestjs/common';\nimport { GraphQLModule } from '@nestjs/graphql';\n"
              "import { R } from './r';\n@Module({ imports: [GraphQLModule.forRoot({})], providers: [R] })\n"
              "export class AppModule {}\n")
    routes = _nest(tmp_path, "", **{"src/app.module.ts": module, "src/r.ts": resolver})
    assert [r.path for r in routes] == ["/graphql#q"]
