"""Express/Hono analyzers on the JS engine: ownership of project-wide findings,
rule-module crash isolation and OWASP tags end to end."""
import json
import time
from pathlib import Path

import pytest

import languages  # noqa: F401  (registers analyzers)
from checks.jsengine import project, rules_cors
from core import failures
from core.registry import get_analyzer
from enumerator import enumerate_target
from languages.javascript import detector


@pytest.fixture(autouse=True)
def _fresh_cache():
    project.reset_cache()
    yield
    project.reset_cache()


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _pkg(**deps) -> str:
    return json.dumps({"name": "x", "dependencies": deps})


_EXPRESS_APP = (
    "const express = require('express');\nconst app = express();\n"
    "app.get('/users/:userId', function (req, res) {\n  res.json({});\n});\n"
    "module.exports = app;\n")
_HONO_APP = (
    "import { Hono } from 'hono';\nconst app = new Hono();\n"
    "app.get('/edge/:itemId', (c) => c.json({}));\nexport default app;\n")
_CORS = "const cors = require('cors');\nmodule.exports = cors();\n"
_CORS_USES = "const cors = require('cors');\nconst c = cors();\n"


def _run(root, framework):
    return get_analyzer("javascript", framework)(root).analyze()


def test_express_and_hono_in_one_monorepo(tmp_path, ts_helper):
    _w(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["apps/*"]}),
        "apps/rest/package.json": _pkg(express="^4"),
        "apps/rest/server.js": _EXPRESS_APP,
        "apps/edge/package.json": _pkg(hono="^4"),
        "apps/edge/index.ts": _HONO_APP,
        "shared/cors.js": _CORS_USES,
    })
    assert detector.detect_frameworks(tmp_path) == ["express", "hono"]
    project.prepare(tmp_path, False)
    express, hono = _run(tmp_path, "express"), _run(tmp_path, "hono")
    assert [r.path for r in express.routes] == ["/users/:userId"]
    assert [r.path for r in hono.routes] == ["/edge/:itemId"]
    cfg = [f for r in (express, hono) for f in r.findings if f.check_id == "JS-CFG-001"]
    assert len(cfg) == 1 and cfg[0].file == "shared/cors.js"
    assert not any(f.check_id == "JS-CFG-001" for f in hono.findings)


_JWT = "app.use(expressjwt({ secret: 'k', algorithms: ['HS256'] }));\n"
_JWT_APP = ("const express = require('express');\nconst { expressjwt } = require('express-jwt');\n"
            "const app = express();\n%sapp.get('/x', (req, res) => res.json({}));\n")
_HONO_JWT_APP = ("import { Hono } from 'hono';\nimport { jwt } from 'hono/jwt';\nconst app = new Hono();\n"
                 "app.use(jwt({ secret: 'k' }));\napp.get('/x', (c) => c.json({}));\nexport default app;\n")


@pytest.mark.parametrize("framework, source, noted", [
    ("express", _JWT_APP % _JWT, True),
    # the route is live before the guard: it is not counted as protected, so there is nothing to note
    ("express", _JWT_APP % ("async function setup() {\n  await db.connect();\n  " + _JWT + "}\nsetup();\n"), False),
    ("hono", _HONO_JWT_APP, True),
    ("express", _JWT_APP % "", False),
    ("express", _JWT_APP % _JWT.replace("'k'", "process.env.S"), False),
    ("express", "const express = require('express');\nconst app = express();\n", False),
])
def test_scan_note_names_the_known_gaps_when_a_route_is_protected(tmp_path, js_mode, framework, source, noted):
    _w(tmp_path, {"package.json": _pkg(express="4", hono="4", **{"express-jwt": "8"}), "app.js": source})
    notes = [n for n in _run(tmp_path, framework).notes if "counted as protected" in n]
    assert len(notes) == noted
    if noted:
        assert "languages/javascript/README.md" in notes[0]
        assert "require('my-settings').prefix" in notes[0]
        assert "assigns another router to its own parameter" in notes[0]
        assert "renamed `module.require` or `import.meta`" in notes[0]
        assert "Known gaps with both switches off" in (
            Path(__file__).parent.parent / "languages/javascript/README.md").read_text(encoding="utf-8")


def test_rule_module_crash_becomes_note(tmp_path, ts_helper, monkeypatch):
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})

    def boom(model):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(failures, "RERAISE", False)
    monkeypatch.setattr(rules_cors, "check", boom)
    project.prepare(tmp_path, False)
    res = _run(tmp_path, "express")
    assert len(res.routes) == 1
    assert any(f.check_id == "JS-AUTHZ-001" for f in res.findings)
    assert any(n.startswith("rules_cors failed (RuntimeError)") for n in res.notes)


def test_detects_frameworks_in_workspaces(tmp_path):
    _w(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["apps/*"]}),
        "apps/a/package.json": _pkg(fastify="^4"),
        "apps/b/package.json": _pkg(**{"@koa/router": "^12"}),
        "apps/c/package.json": _pkg(**{"@nestjs/core": "^10"}),
    })
    assert detector.detect_frameworks(tmp_path) == ["fastify", "koa", "nestjs"]


def test_express_end_to_end_tags(tmp_path, ts_helper):
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP})
    results = enumerate_target(tmp_path)
    js = [r for r in results if r.language == "javascript" and r.framework == "express"]
    assert len(js) == 1
    authz = [f for f in js[0].findings if f.check_id == "JS-AUTHZ-001"]
    assert authz and authz[0].owasp["2025"] == "A01:2025 Broken Access Control"
    assert js[0].degraded is None


def test_degraded_flag_is_stamped(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP})
    res = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in res if r.framework == "express"][0]
    assert js.degraded == helper.DEGRADED_REASON
    assert all(f.confidence == "REVIEW" for f in js.findings if f.check_id.startswith("JS-"))


def test_forced_hono_on_express_project_keeps_project_findings(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})
    res = _run(tmp_path, "hono")
    assert len([f for f in res.findings if f.check_id == "JS-CFG-001"]) == 1


def test_default_run_reports_project_findings_once(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4", hono="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})
    results = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in results if r.language == "javascript"]
    cfg = [f for r in js for f in r.findings if f.check_id == "JS-CFG-001"]
    assert len(cfg) == 1


def test_degraded_idor_and_sink_findings_are_review(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"),
                  "server.js": _EXPRESS_APP + "require('fs').readFile(req.query.f, () => {});\n"})
    res = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in res if r.language == "javascript"]
    found = [f for r in js for f in r.findings]
    ids = {f.check_id for f in found}
    assert any(i.startswith("IDOR") for i in ids), ids
    assert ids - {"IDOR-001", "JS-AUTHZ-001"}, ids  # a dangerous-sink finding is present
    assert all(f.confidence == "REVIEW" for f in found)


# -- every framework in one scan ----------------------------------------------

_ORDER = ["express", "hono", "nextjs", "fastify", "koa", "nestjs", "node"]

_NEST_MAIN = ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
              "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
              "  await app.listen(3000);\n}\nbootstrap();\n")
_NEST_MODULE = ("import { Module } from '@nestjs/common';\nimport { CatsController } from './cats.controller';\n"
                "@Module({ controllers: [CatsController] })\nexport class AppModule {}\n")
_NEST_CONTROLLER = ("import { Controller, Get, Param } from '@nestjs/common';\n@Controller('cats')\n"
                    "export class CatsController {\n  @Get(':catId')\n  one(@Param('catId') id: string) { return {}; }\n}\n")


def _nest(folder: str, **deps) -> dict:
    return {f"{folder}package.json": _pkg(**{"@nestjs/core": "^10", "@nestjs/common": "^10"}, **deps),
            f"{folder}src/main.ts": _NEST_MAIN, f"{folder}src/app.module.ts": _NEST_MODULE,
            f"{folder}src/cats.controller.ts": _NEST_CONTROLLER}


def _monorepo() -> dict:
    files = {
        "package.json": json.dumps({"name": "root", "workspaces": ["apps/*"]}),
        "apps/express/package.json": _pkg(express="^4"), "apps/express/server.js": _EXPRESS_APP,
        "apps/hono/package.json": _pkg(hono="^4"), "apps/hono/index.ts": _HONO_APP,
        "apps/next/package.json": _pkg(next="15.5.18"),
        "apps/next/app/api/things/[id]/route.ts": "export async function GET() { return Response.json({}); }\n",
        "apps/fastify/package.json": _pkg(fastify="^4"),
        "apps/fastify/server.js": ("const app = require('fastify')();\napp.get('/f/:fileId', async () => ({}));\n"
                                   "app.listen({ port: 1 });\n"),
        "apps/koa/package.json": _pkg(koa="^2", **{"@koa/router": "^12"}),
        "apps/koa/server.js": ("const Koa = require('koa');\nconst Router = require('@koa/router');\n"
                               "const app = new Koa();\nconst router = new Router();\n"
                               "router.get('/k/:noteId', (ctx) => { ctx.body = {}; });\n"
                               "app.use(router.routes());\napp.listen(1);\n"),
        "apps/plain/package.json": _pkg(),
        "apps/plain/server.js": ("const http = require('http');\n"
                                 "http.createServer((req, res) => res.end('x')).listen(1);\n"),
        "shared/cors.js": _CORS_USES,
        "shared/files.js": "const fs = require('fs');\nmodule.exports = (req) => fs.readFile(req.query.f, () => {});\n",
    }
    files.update(_nest("apps/nest/"))
    return files


_PATHS = {"express": ["/users/:userId"], "hono": ["/edge/:itemId"], "nextjs": ["/api/things/:id"],
          "fastify": ["/f/:fileId"], "koa": ["/k/:noteId"], "nestjs": ["/cats/:catId"], "node": ["*"]}


def test_every_framework_is_registered():
    from languages.javascript import analyzers
    assert list(analyzers._FRAMEWORKS) == _ORDER
    for name in _ORDER:
        cls = get_analyzer("javascript", name)
        assert cls is not None and issubclass(cls, analyzers._JsAnalyzer) and cls.framework == name


def test_one_route_of_each_framework_end_to_end(tmp_path, js_mode):
    _w(tmp_path, _monorepo())
    assert sorted(detector.detect_frameworks(tmp_path)) == sorted(_ORDER)
    results = {r.framework: r for r in enumerate_target(tmp_path, force_language="javascript",
                                                        allow_degraded=js_mode == "degraded")}
    assert {fw: [r.path for r in res.routes] for fw, res in results.items()} == _PATHS
    found = [f for res in results.values() for f in res.findings]
    assert not [f.check_id for f in found if not f.owasp]
    assert len([f for f in found if f.check_id == "JS-CFG-001"]) == 1
    assert len([f for f in found if f.check_id == "PATH-001"]) == 1
    authz = sorted(f.route.path for f in found if f.check_id == "JS-AUTHZ-001")
    assert authz == sorted(p for paths in _PATHS.values() for p in paths)


def _states(root, order) -> dict:
    project.reset_cache()
    out = {}
    for fw in order:
        res = _run(root, fw)
        out[fw] = sorted((r.path, ",".join(r.methods), r.meta["auth"]["state"], tuple(r.meta["auth"]["reasons"]))
                         for r in res.routes)
    return out


def test_states_do_not_depend_on_which_analyzer_is_asked_first(tmp_path, js_mode, monkeypatch):
    from languages.javascript import analyzers
    _w(tmp_path, _monorepo())
    first = _states(tmp_path, _ORDER)
    assert all(first[fw] for fw in _ORDER)
    assert _states(tmp_path, _ORDER[::-1]) == first
    # nor on the order in which the frameworks are computed
    monkeypatch.setattr(analyzers, "_FRAMEWORKS", dict(reversed(list(analyzers._FRAMEWORKS.items()))))
    assert _states(tmp_path, _ORDER) == first


def _patch(monkeypatch, fw, index, fn):
    from languages.javascript import analyzers
    entry = list(analyzers._FRAMEWORKS[fw])
    entry[index] = fn
    monkeypatch.setitem(analyzers._FRAMEWORKS, fw, tuple(entry))


_TWO = ("const express = require('express');\nconst jwt = require('express-jwt');\nconst app = express();\n"
        "app.get('/bad', (req, res) => res.json({}));\napp.get('/good', (req, res) => res.json({}));\n")


@pytest.mark.parametrize("error", [RuntimeError, RecursionError])
def test_resolver_crash_keeps_routes_and_is_review(tmp_path, js_mode, monkeypatch, error):
    from checks.jsengine import auth

    def resolve(model, route, events):
        if route.path == "/bad":
            raise error("kaboom")
        return auth.resolve(model, route, events)
    monkeypatch.setattr(failures, "RERAISE", False)
    _patch(monkeypatch, "express", 1, resolve)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _TWO})
    res = _run(tmp_path, "express")
    assert sorted(r.path for r in res.routes) == ["/bad", "/good"]
    by_path = {f.route.path: f for f in res.findings if f.check_id == "JS-AUTHZ-001"}
    assert by_path["/bad"].confidence == "REVIEW" and f"crashed ({error.__name__})" in by_path["/bad"].description
    assert "kaboom" not in str(res)
    assert by_path["/good"].title == "Route has no authentication"
    assert len([n for n in res.notes if f"({error.__name__})" in n]) == 1


def test_never_crash_keeps_findings(tmp_path, js_mode, monkeypatch):
    def never(model, context):
        raise RecursionError("deep")
    monkeypatch.setattr(failures, "RERAISE", False)
    _patch(monkeypatch, "express", 2, never)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _TWO})
    res = _run(tmp_path, "express")
    assert len(res.routes) == 2
    assert len([f for f in res.findings if f.check_id == "JS-AUTHZ-001"]) == 2
    assert any("(RecursionError)" in n for n in res.notes)


@pytest.mark.parametrize("error", [RuntimeError, RecursionError])
def test_discover_crash_is_a_note_and_the_others_go_on(tmp_path, js_mode, monkeypatch, error):
    def discover(model):
        raise error("kaboom")
    monkeypatch.setattr(failures, "RERAISE", False)
    _patch(monkeypatch, "express", 0, discover)
    _w(tmp_path, {"package.json": _pkg(express="^4", hono="^4"), "server.js": _EXPRESS_APP, "edge.ts": _HONO_APP})
    express, hono = _run(tmp_path, "express"), _run(tmp_path, "hono")
    assert express.routes == [] and [r.path for r in hono.routes] == ["/edge/:itemId"]
    assert any(n.startswith(f"routes_express failed ({error.__name__})") and "not checked" in n
               for n in express.notes)


# -- one route, one finding ---------------------------------------------------

def _all(root, js_mode):
    results = enumerate_target(root, force_language="javascript", allow_degraded=js_mode == "degraded")
    routes = [(res.framework, r.path, ",".join(r.methods)) for res in results for r in res.routes]
    authz = [f.route.path for res in results for f in res.findings if f.check_id == "JS-AUTHZ-001"]
    return routes, authz


_SWAGGER_EXPRESS = ("const express = require('express');\nconst swaggerUi = require('swagger-ui-express');\n"
                    "const app = express();\napp.use('/docs', swaggerUi.serve, swaggerUi.setup({}));\n"
                    "app.listen(1);\n")
_ONCE = {
    "nest_on_express": (
        {**_nest("", express="^4", **{"@nestjs/platform-express": "^10"}),
         "src/main.ts": ("import express from 'express';\nimport { NestFactory } from '@nestjs/core';\n"
                         "import { ExpressAdapter } from '@nestjs/platform-express';\n"
                         "import { AppModule } from './app.module';\nconst server = express();\n"
                         "server.get('/health', (req, res) => res.send('ok'));\n"
                         "async function bootstrap() {\n"
                         "  const app = await NestFactory.create(AppModule, new ExpressAdapter(server));\n"
                         "  await app.listen(3000);\n}\nbootstrap();\n")},
        {("nestjs", "/cats/:catId", "GET"), ("express", "/health", "GET")}),
    "nest_on_fastify": (
        {**_nest("", fastify="^4", **{"@nestjs/platform-fastify": "^10"}),
         "src/main.ts": ("import { NestFactory } from '@nestjs/core';\n"
                         "import { FastifyAdapter } from '@nestjs/platform-fastify';\n"
                         "import { AppModule } from './app.module';\nasync function bootstrap() {\n"
                         "  const app = await NestFactory.create(AppModule, new FastifyAdapter());\n"
                         "  await app.listen(3000);\n}\nbootstrap();\n")},
        {("nestjs", "/cats/:catId", "GET")}),
    "next_custom_server": (
        {"package.json": _pkg(next="15.5.18", express="^4"),
         "app/api/things/[id]/route.ts": "export async function GET() { return Response.json({}); }\n",
         "server.js": ("const express = require('express');\nconst next = require('next');\n"
                       "const app = next({});\nconst handle = app.getRequestHandler();\n"
                       "app.prepare().then(() => {\n  const server = express();\n"
                       "  server.all('*', (req, res) => handle(req, res));\n  server.listen(1);\n});\n")},
        {("nextjs", "/api/things/:id", "GET"), ("express", "/*", None)}),
    "next_plain_server": (
        {"package.json": _pkg(next="15.5.18"),
         "app/api/things/[id]/route.ts": "export async function GET() { return Response.json({}); }\n",
         "server.js": ("const { createServer } = require('http');\nconst next = require('next');\n"
                       "const app = next({});\nconst handle = app.getRequestHandler();\n"
                       "app.prepare().then(() => {\n  createServer((req, res) => handle(req, res)).listen(1);\n});\n")},
        {("nextjs", "/api/things/:id", "GET")}),
    "create_server_app": (
        {"package.json": _pkg(express="^4"),
         "server.js": _EXPRESS_APP.replace("module.exports = app;\n", "require('http').createServer(app).listen(1);\n")},
        {("express", "/users/:userId", "GET")}),
    "openapi_hono": (
        {"package.json": _pkg(hono="^4", **{"@hono/zod-openapi": "^0.16"}),
         "index.ts": ("import { OpenAPIHono } from '@hono/zod-openapi';\nconst app = new OpenAPIHono();\n"
                      "app.get('/edge/:itemId', (c) => c.json({}));\nexport default app;\n")},
        {("hono", "/edge/:itemId", "GET")}),
    "swagger_express": (
        {"package.json": _pkg(express="^4", **{"swagger-ui-express": "^5"}), "server.js": _SWAGGER_EXPRESS},
        {("express", "/docs", "GET")}),
    "swagger_beside_nest": (
        {**_nest("", express="^4", **{"swagger-ui-express": "^5", "@nestjs/swagger": "^7"}),
         "src/main.ts": _NEST_MAIN.replace(
             "  await app.listen", "  const document = SwaggerModule.createDocument(app, new DocumentBuilder().build());\n"
             "  SwaggerModule.setup('docs', app, document);\n  await app.listen").replace(
             "import { AppModule", "import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';\n"
             "import { AppModule")},
        {("nestjs", "/cats/:catId", "GET"), ("nestjs", "/docs", "GET")}),
}


@pytest.mark.parametrize("name", list(_ONCE))
def test_a_route_is_reported_by_one_analyzer(tmp_path, js_mode, name):
    files, expected = _ONCE[name]
    _w(tmp_path, files)
    routes, authz = _all(tmp_path, js_mode)
    # methods None: every method
    got = {(fw, path, None if "," in methods else methods) for fw, path, methods in routes}
    assert got == expected and len(routes) == len(expected)
    assert sorted(authz) == sorted(path for _, path, _ in expected)


def test_fastify_unverified_start_is_noted(tmp_path, js_mode):
    _w(tmp_path, {"package.json": _pkg(fastify="^4"),
                  "app.js": ("module.exports = async function (fastify, opts) {\n"
                             "  fastify.register(require('./users'));\n  fastify.get('/a', async () => ({}));\n};\n"),
                  "users.js": "module.exports = async (f) => { f.get('/u', async () => ({})); };\n"})
    res = _run(tmp_path, "fastify")
    flagged = [r for r in res.routes if r.meta.get("start_unverified")]
    assert flagged
    first = min(flagged, key=lambda r: (r.file, r.line))
    notes = [n for n in res.notes if "start" in n and "not proven" in n]
    assert len(notes) == 1
    assert notes[0].startswith(f"{len(flagged)} Fastify route") and f"{first.file}:{first.line}" in notes[0]


def test_scan_note_stays_short_and_names_the_newer_gaps():
    from checks.jsengine import rules_auth
    note = rules_auth._GAPS_NOTE
    assert "(6)" in note and "(7)" not in note
    assert "Express error handler" in note
    assert "written indirectly" in note and "hidden getter or `eval`" in note
    assert "`getSession`" in note


def test_three_thousand_routes_of_six_frameworks_scan_fast(tmp_path, ts_helper):
    n = 500
    files = _nest("apps/nest/")
    files.update({k: v for k, v in _monorepo().items() if k.endswith("package.json") and "/nest/" not in k
                  and "/plain/" not in k})
    files["apps/express/server.js"] = "const express = require('express');\nconst app = express();\n" + "".join(
        f"app.get('/e{i}/:id', (req, res) => res.json({{}}));\n" for i in range(n))
    files["apps/hono/index.ts"] = "import { Hono } from 'hono';\nconst app = new Hono();\n" + "".join(
        f"app.get('/h{i}/:id', (c) => c.json({{}}));\n" for i in range(n)) + "export default app;\n"
    for i in range(n):
        files[f"apps/next/app/api/n{i}/[id]/route.ts"] = "export async function GET() { return Response.json({}); }\n"
    files["apps/fastify/server.js"] = "const app = require('fastify')();\n" + "".join(
        f"app.get('/f{i}/:id', async () => ({{}}));\n" for i in range(n)) + "app.listen({ port: 1 });\n"
    files["apps/koa/server.js"] = (
        "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
        "const router = new Router();\n" + "".join(
            f"router.get('/k{i}/:id', (ctx) => {{ ctx.body = {{}}; }});\n" for i in range(n))
        + "app.use(router.routes());\napp.listen(1);\n")
    files["apps/nest/src/cats.controller.ts"] = (
        "import { Controller, Get } from '@nestjs/common';\n@Controller('cats')\nexport class CatsController {\n"
        + "".join(f"  @Get('{i}/:id')\n  m{i}() {{ return {{}}; }}\n" for i in range(n)) + "}\n")
    _w(tmp_path, files)
    start = time.perf_counter()
    results = enumerate_target(tmp_path, force_language="javascript")
    took = time.perf_counter() - start
    assert sum(len(r.routes) for r in results) == 6 * n
    assert took < 60, took


_NEST_ON_EXPRESS = {
    "package.json": _pkg(**{"@nestjs/core": "^10", "@nestjs/common": "^10", "@nestjs/platform-express": "^10"}),
    "src/main.ts": (
        "import { NestFactory } from '@nestjs/core';\nimport { ExpressAdapter } from '@nestjs/platform-express';\n"
        "import express from 'express';\nimport { AppModule } from './app.module';\n"
        "const server = express();\nserver.get('/admin/users/:id', (req, res) => res.json({}));\n"
        "async function main() {\n  const app = await NestFactory.create(AppModule, new ExpressAdapter(server));\n"
        "  await app.listen(3000);\n}\nmain();\n"),
    "src/app.module.ts": (
        "import { Module, Controller, Get } from '@nestjs/common';\n@Controller('cats')\n"
        "export class Cats {\n  @Get(':id') one() { return 1; }\n}\n"
        "@Module({ controllers: [Cats] })\nexport class AppModule {}\n"),
}


def test_a_framework_that_no_manifest_names_is_still_reported(tmp_path, js_mode):
    _w(tmp_path, _NEST_ON_EXPRESS)
    assert detector.detect_frameworks(tmp_path) == ["nestjs"]
    found = {r.framework: r for r in enumerate_target(tmp_path, allow_degraded=js_mode == "degraded")
             if r.language == "javascript"}
    assert [r.path for r in found["nestjs"].routes] == ["/cats/:id"]
    assert [r.path for r in found["express"].routes] == ["/admin/users/:id"]
    assert any(f.check_id == "JS-AUTHZ-001" for f in found["express"].findings)


def test_a_forced_framework_notes_the_routes_it_leaves_out(tmp_path, js_mode):
    _w(tmp_path, _NEST_ON_EXPRESS)
    found = [r for r in enumerate_target(tmp_path, "javascript", "nestjs", allow_degraded=js_mode == "degraded")
             if r.language == "javascript"]
    assert [r.framework for r in found] == ["nestjs"]
    assert [n for r in found for n in r.notes if "not reported" in n] == [
        "1 express route found, but not reported: only nestjs was asked for"]


_FASTIFY_PLUGIN = {
    "package.json": _pkg(fastify="^4"),
    "app.js": "const app = require('fastify')();\napp.register(require('./users'), { prefix: '/api' });\n"
              "app.listen({ port: 3000 });\n",
    "users.js": "module.exports = async function (fastify) {\n  fastify.get('/users', async () => []);\n};\n"}
_REGISTRAR = {"routes/users.js": "module.exports = (app) => {\n  app.get('/users', (req, res) => res.json([]));\n};\n"}
_EXPRESS_REGISTRAR = {"app.js": "const express = require('express');\nconst app = express();\n"
                                "require('./routes/users')(app);\napp.listen(3000);\n", **_REGISTRAR}
_NEXT_CLIENT = {
    "package.json": _pkg(next="16.3.0"),
    "app/api/a/route.ts": "export async function GET() { return Response.json({}); }\n",
    "lib/client.ts": "export function load(client: any, cb: any) {\n  return client.get('/users', cb);\n}\n"}
_NEST_CACHE = {
    **{k: v for k, v in _NEST_ON_EXPRESS.items() if k != "src/main.ts"},
    "src/main.ts": ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                    "async function main() {\n  const app = await NestFactory.create(AppModule);\n"
                    "  await app.listen(3000);\n}\nmain();\n"),
    "src/util.ts": "export const warm = (cache: any, fn: any) => cache.get('/warm', fn);\n"}
_KOA_REGISTRAR = {
    "package.json": _pkg(koa="^2", **{"@koa/router": "^12"}),
    "app.js": "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
              "const router = new Router();\nrequire('fs').readdirSync('./routes')"
              ".forEach((f) => require('./routes/' + f)(router));\napp.use(router.routes());\napp.listen(3000);\n",
    "routes/u.js": "module.exports = (router) => { router.get('/users', async (ctx) => { ctx.body = []; }); };\n"}
_HONO_REGISTRAR = {
    "package.json": _pkg(hono="^4"),
    "index.ts": "import { Hono } from 'hono';\nconst app = new Hono();\n"
                "for (const f of ['u']) { const m = await import('./routes/' + f); m.default(app); }\n"
                "export default app;\n",
    "routes/u.ts": "export default (app) => { app.get('/users', (c) => c.json([])); };\n"}


def _scan(root, js_mode, *force):
    found = [r for r in enumerate_target(root, *force, allow_degraded=js_mode == "degraded")
             if r.language == "javascript"]
    routes = [(r.framework, x.file, x.line) for r in found for x in r.routes]
    notes = [n for r in found for n in r.notes if "not listed" in n or "not reported" in n]
    return found, routes, notes


@pytest.mark.parametrize("files, listed, dropped", [
    (_FASTIFY_PLUGIN, [("fastify", "users.js", 2)], None),
    ({"package.json": _pkg(express="^4"), **_EXPRESS_REGISTRAR}, [("express", "routes/users.js", 2)], None),
    (_EXPRESS_REGISTRAR, [("express", "routes/users.js", 2)], None),
    (_NEXT_CLIENT, [("nextjs", "app/api/a/route.ts", 1)], "lib/client.ts:2"),
    (_NEST_CACHE, [("nestjs", "src/app.module.ts", 4)], "src/util.ts:1"),
    (_KOA_REGISTRAR, [("koa", "routes/u.js", 1)], None),
    (_HONO_REGISTRAR, [("hono", "routes/u.ts", 1)], None),
    ({**_EXPRESS_REGISTRAR, "package.json": _pkg(express="^4", koa="^2")},
     [("express", "routes/users.js", 2)], None),
], ids=["fastify_plugin", "express_registrar", "no_manifest", "next_client", "nest_cache", "koa", "hono", "two_named"])
def test_an_unresolved_route_is_listed_once_or_noted(tmp_path, js_mode, files, listed, dropped):
    _w(tmp_path, files)
    found, routes, notes = _scan(tmp_path, js_mode)
    assert routes == listed
    assert len(notes) == (1 if dropped else 0), notes
    if dropped:
        assert dropped in notes[0] and notes[0].startswith("1 ")
    kept = {(f, line) for _, f, line in listed}
    assert not [f for r in found for f in r.findings
                if f.check_id in ("JS-AUTHZ-001", "IDOR-001") and (f.file, f.line) not in kept]


def test_unresolved_routes_that_no_named_framework_claims_are_listed_once(tmp_path, js_mode):
    _w(tmp_path, {**_REGISTRAR, "server.js": "const http = require('http');\n"
                  "http.createServer((req, res) => res.end('x')).listen(1);\n"})
    routes = _scan(tmp_path, js_mode)[1]
    assert [x for x in routes if x[1] == "routes/users.js"] == [("express", "routes/users.js", 2)]


def test_a_forced_fastify_has_no_untrue_note(tmp_path, js_mode):
    _w(tmp_path, _FASTIFY_PLUGIN)
    _, routes, notes = _scan(tmp_path, js_mode, "javascript", "fastify")
    assert routes == [("fastify", "users.js", 2)] and notes == []
