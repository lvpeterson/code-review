"""Three ways a harmful route was reported protected: a registrar loaded where it is called, a typed
rest parameter and error handlers held in a list; every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

import enumerator


def _states(root: Path, js_mode: str, dep: str, files: dict) -> dict:
    files = {"package.json": '{"name":"p","dependencies":{"%s":"*","jsonwebtoken":"^9"}}' % dep, **files}
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    found = enumerator.enumerate_target(root, allow_degraded=js_mode == "degraded")
    routes = [r for result in found for r in result.routes]
    assert len({(r.path, tuple(r.methods)) for r in routes}) == len(routes), "a route is listed twice"
    return {r.path: r.meta["auth"]["state"] for r in routes}


# -- a registrar loaded where it is called --------------------------------------

_EXPRESS = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
            "const h = (req, res) => res.json({});\n"
            "function auth(req, res, next) { jwt.verify(req.headers.authorization, 'k', (e, u) => "
            "{ if (e) return next(e); next(); }); }\n")
_GOES_ON = "module.exports = (app) => { app.use((err, req, res, next) => { next(); }); };\n"
_AS_DEFAULT = "export default (app) => { app.use((err, req, res, next) => { next(); }); };\n"
_GUARD = ("const jwt = require('jsonwebtoken');\n"
          "module.exports = (app) => { app.use((req, res, next) => { try { jwt.verify(req.headers.authorization, 'k'); }"
          " catch (e) { return res.status(401).end(); } next(); }); };\n")


@pytest.mark.parametrize("call, files", [
    ("require('./errors')(app);\n", {"errors.js": _GOES_ON}),
    ("require('./errors').setup(app);\n", {"errors.js": _GOES_ON.replace("module.exports", "exports.setup")}),
    ("require('./errors')(app);\n", {"errors/index.js": _GOES_ON}),
    ("require('./errors').default(app);\n", {"errors.ts": _AS_DEFAULT}),
    ("(async () => { (await import('./errors')).default(app); })();\n", {"errors.js": _AS_DEFAULT}),
    ("require('./errors')({})(app);\n", {"errors.js": _GOES_ON.replace("(app) =>", "(options) => (app) =>")}),
], ids=["call", "member", "folder", "default", "await-import", "curried"])
def test_error_handler_added_by_an_inline_registrar(tmp_path, js_mode, call, files):
    states = _states(tmp_path, js_mode, "express", {
        "app.js": _EXPRESS + "app.use(auth);\n" + call + "app.get('/a', h);\n", **files})
    assert states["/a"] == "unknown"


def test_unguarded_route_of_an_inline_registrar(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "express", {
        "app.js": _EXPRESS + "const r = express.Router();\nrequire('./routes')(r);\napp.use('/v1', r);\n",
        "routes.js": "module.exports = (router) => { router.get('/in', (q, res) => res.json({})); };\n"})
    assert states == {"/v1/in": "unprotected"}


@pytest.mark.parametrize("call, guard", [
    ("require('./guard')(app);\n", _GUARD),
    ("require('./guard')({})(app);\n", _GUARD.replace("(app) =>", "(options) => (app) =>")),
], ids=["call", "curried"])
def test_guard_added_by_an_inline_registrar(tmp_path, js_mode, call, guard):
    states = _states(tmp_path, js_mode, "express", {
        "app.js": _EXPRESS + call + "app.get('/a', h);\n", "guard.js": guard})
    assert states == {"/a": "protected"}


@pytest.mark.parametrize("call, state", [
    ("if (process.env.AUTH) require('./guard')(app);\napp.get('/a', h);\n", "unknown"),
    ("app.get('/a', h);\nrequire('./guard')(app);\n", "unprotected"),
    ("require('./guard')(express());\napp.get('/a', h);\n", "unprotected"),
], ids=["conditional", "after", "another-app"])
def test_inline_guard_that_does_not_cover(tmp_path, js_mode, call, state):
    states = _states(tmp_path, js_mode, "express", {"app.js": _EXPRESS + call, "guard.js": _GUARD})
    assert states == {"/a": state}


def test_the_function_that_is_made_gets_the_app_not_the_maker(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "express", {
        "app.js": _EXPRESS + "require('./guard')(app)({});\napp.get('/a', h);\n",
        "guard.js": "module.exports = (app) => (options) => {};\n"})
    assert states == {"/a": "unprotected"}


@pytest.mark.parametrize("dep, app, expected", [
    ("koa", "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
            "const router = new Router();\nrequire('./guard')(app);\nrequire('./routes')(router);\n"
            "app.use(router.routes());\n", "protected"),
    ("koa", "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
            "const router = new Router();\nrequire('./routes')(router);\napp.use(router.routes());\n"
            "require('./guard')(app);\n", "unprotected"),
    ("hono", "const { Hono } = require('hono');\nconst app = new Hono();\nrequire('./routes')(app);\n",
             "unprotected"),
], ids=["koa-guard", "koa-open", "hono-open"])
def test_inline_registrar_of_koa_and_hono(tmp_path, js_mode, dep, app, expected):
    guard = ("const jwt = require('jsonwebtoken');\nmodule.exports = (app) => { app.use(async (ctx, next) => { "
             "try { jwt.verify(ctx.headers.authorization, 'k'); } catch (e) { ctx.status = 401; return; } "
             "await next(); }); };\n")
    routes = "module.exports = (router) => { router.get('/in', (c) => c.json({})); };\n"
    states = _states(tmp_path, js_mode, dep, {"app.js": app, "guard.js": guard, "routes.js": routes})
    assert states == {"/in": expected}


def test_nest_setup_loaded_in_main(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "@nestjs/core", {
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                       "async function boot() {\n  const app = await NestFactory.create(AppModule);\n"
                       "  require('./setup')(app);\n  await app.listen(3000);\n}\nboot();\n",
        "src/setup.ts": "import { AuthGuard } from './auth.guard';\n"
                        "module.exports = (app) => { app.useGlobalGuards(new AuthGuard()); };\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { AC } from './a.controller';\n"
                             "@Module({ controllers: [AC] })\nexport class AppModule {}\n",
        "src/a.controller.ts": "import { Controller, Get } from '@nestjs/common';\n@Controller('a')\n"
                               "export class AC { @Get() h() { return 1; } }\n",
        "src/auth.guard.ts": "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from "
                             "'@nestjs/common';\nimport * as jwt from 'jsonwebtoken';\n@Injectable()\n"
                             "export class AuthGuard implements CanActivate {\n  canActivate(c: ExecutionContext) {\n"
                             "    const r = c.switchToHttp().getRequest();\n"
                             "    try { jwt.verify(r.headers.authorization, 'k'); } "
                             "catch (e) { throw new UnauthorizedException(); }\n    return true;\n  }\n}\n"})
    assert states == {"/a": "protected"}


def test_plain_node_server_given_to_an_inline_registrar(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "ms", {
        "app.js": "const http = require('http');\nconst server = http.createServer();\n"
                  "require('./routes')(server);\nserver.listen(1);\n",
        "routes.js": "module.exports = (server) => { server.on('request', (req, res) => "
                     "{ if (req.url === '/a') res.end('1'); }); };\n"})
    assert states["/a"] == "unknown"


# -- a typed rest parameter -------------------------------------------------------

_BOTH = "check(req.headers.authorization, process.env.DEV_TOKEN)"


def _rest_app(framework: str, signature: str, name: str, call: str) -> dict:
    head = ("import jwt from 'jsonwebtoken';\n"
            "const check = %s => jwt.verify(%s.find(Boolean) as string, 'k3y');\n" % (signature, name))
    if framework == "express":
        return {"app.ts": "import express from 'express';\n" + head + "const app = express();\n"
                "app.use((req, res, next) => { try { %s; } catch (e) { return res.status(401).end(); } next(); });\n"
                "app.get('/a', (q, r) => r.json({}));\n" % call}
    if framework == "fastify":
        return {"app.ts": "import Fastify from 'fastify';\n" + head + "const app = Fastify();\n"
                "app.addHook('onRequest', async (req) => { %s; });\napp.get('/a', async () => ({}));\n" % call}
    if framework == "koa":
        return {"app.ts": "import Koa from 'koa';\nimport Router from '@koa/router';\n" + head +
                "const app = new Koa();\nconst router = new Router();\napp.use(async (ctx, next) => { try { %s; } "
                "catch (e) { ctx.status = 401; return; } await next(); });\n"
                "router.get('/a', (ctx) => { ctx.body = {}; });\napp.use(router.routes());\n"
                % call.replace("req.", "ctx.request.")}
    if framework == "hono":
        return {"app.ts": "import { Hono } from 'hono';\n" + head + "const app = new Hono();\n"
                "app.use('*', async (c, next) => { try { %s; } catch (e) { return c.json({}, 401); } await next(); });\n"
                "app.get('/a', (c) => c.json({}));\n"
                % call.replace("req.headers.authorization", "c.req.header('authorization')")}
    return {"app/a/route.ts": head + "export async function GET(req: Request) {\n  try { %s; } catch (e) "
            "{ return new Response(null, { status: 401 }); }\n  return Response.json({});\n}\n"
            % call.replace("req.headers.authorization", "req.headers.get('authorization')!")}


@pytest.mark.parametrize("framework", ["express", "fastify", "koa", "hono", "next"])
@pytest.mark.parametrize("call, state", [(_BOTH, "unknown"), ("check(req.headers.authorization)", "protected")],
                         ids=["server-token-too", "request-token-only"])
def test_rest_parameter_typed_with_brackets(tmp_path, js_mode, framework, call, state):
    states = _states(tmp_path, js_mode, framework,
                     _rest_app(framework, "(...v: (string | undefined)[])", "v", call))
    assert states == {"/a": state}


@pytest.mark.parametrize("signature, name", [
    ("(...v: Array<string | (() => string)>)", "v"),
    ("(...v /* tokens */: string[])", "v"),
    ("(... /* tokens */ v: string[])", "v"),
    ("(...\n  // tokens\n  v: string[])", "v"),
    ("(...v$: string[])", "v$"),
], ids=["function-type", "comment-after", "comment-before", "line-comment", "dollar"])
def test_rest_parameter_written_other_ways(tmp_path, js_mode, signature, name):
    states = _states(tmp_path, js_mode, "express", _rest_app("express", signature, name, _BOTH))
    assert states == {"/a": "unknown"}


# -- error handlers held in a list ------------------------------------------------

_HANDLERS = ("const log = (err, req, res, next) => next(err);\n"
             "const last = (err, req, res, next) => { next(); };\n"
             "const end = (err, req, res, next) => { res.status(500).end(); };\n")


def _with_list(before: str, files: dict | None = None, use: str = "app.use(errs);\n") -> dict:
    return {"app.js": _EXPRESS + _HANDLERS + "app.use(auth);\n" + before + use + "app.get('/a', h);\n",
            **(files or {})}


@pytest.mark.parametrize("before, files", [
    ("const errs = [log, last];\n", {}),
    ("const errs = require('./errs');\n", {"errs.js": _HANDLERS + "module.exports = [log, last];\n"}),
    ("const errs = require('./errs');\n", {"errs.ts": _HANDLERS + "export default [log, last];\n"}),
    ("const { errs } = require('./errs');\n", {"errs.js": _HANDLERS + "exports.errs = [log, last];\n"}),
    ("const errs = [];\nerrs.push(log);\nerrs.push(last);\n", {}),
    ("const errs = [end];\nerrs.unshift(last);\n", {}),
    ("const errs = [end];\nerrs[0] = last;\n", {}),
    ("const errs = require('./errs');\nrequire('./more');\n",
     {"errs.js": "module.exports = [];\n",
      "more.js": _HANDLERS + "const errs = require('./errs');\nerrs.push(last);\n"}),
    ("const errs = [end];\nfunction add(list) { list.unshift(last); }\nadd(errs);\n", {}),
    ("let errs = [log];\nerrs = errs.concat([last]);\n", {}),
    ("let errs;\nerrs = [last];\n", {}),
    ("const base = [last];\nconst errs = [log, ...base];\n", {}),
    ("const make = () => [log, last];\nconst errs = make();\n", {}),
    ("const table = { a: last };\nconst errs = [];\n"
     "for (const k of Object.keys(table)) errs.push(table[k]);\n", {}),
    ("const errs = Object.values(require('./errs'));\n",
     {"errs.js": _HANDLERS + "module.exports = { a: log, b: last };\n"}),
    ("const errs = Array.from([log, last]);\n", {}),
    ("const errs = [...new Set([log, last])];\n", {}),
    ("const errs = [last].map((f) => f);\n", {}),
], ids=["variable", "file", "export-default", "named", "pushed", "unshifted", "index", "pushed-elsewhere",
        "pushed-by-function", "concat", "assigned-later", "spread-item", "returned", "unread-item",
        "object-values", "array-from", "set", "map"])
def test_error_handler_in_a_list_that_goes_on(tmp_path, js_mode, before, files):
    states = _states(tmp_path, js_mode, "express", _with_list(before, files))
    assert states == {"/a": "unknown"}


@pytest.mark.parametrize("before, use", [
    ("const errs = [log, end];\n", "app.use(errs);\n"),
    ("const mws = [express.json(), require('helmet')()];\n", "app.use(mws);\n"),
    ("const mws = [express.json()];\nif (process.env.X) mws.push(require('morgan')('dev'));\n", "app.use(...mws);\n"),
    ("const make = () => (req, res, next) => next();\nconst mws = [make(), process.env.D && make(), null];\n",
     "app.use(mws);\n"),
    ("const docs = require('swagger-ui-express');\n", "app.use('/docs', ...docs.serve, docs.setup({}));\n"),
], ids=["ends", "packages", "packages-pushed", "factories", "package-list"])
def test_list_that_holds_no_error_handler_that_goes_on(tmp_path, js_mode, before, use):
    files = _with_list(before, use=use)
    # a handler that goes on and is used nowhere may be added anywhere
    files["app.js"] = "".join(x for x in files["app.js"].splitlines(True) if not x.startswith("const last"))
    assert _states(tmp_path, js_mode, "express", files)["/a"] == "protected"


def test_entry_of_a_list(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "express", _with_list("const errs = [last];\n", use="app.use(errs[0]);\n"))
    assert states == {"/a": "unknown"}


def test_spread_list_behind_the_check_of_a_route(tmp_path, js_mode):
    states = _states(tmp_path, js_mode, "express", {
        "app.js": _EXPRESS + _HANDLERS + "const errs = [log, last];\napp.get('/a', auth, ...errs, h);\n"})
    assert states == {"/a": "unknown"}
