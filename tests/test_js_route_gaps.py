"""A route the engine cannot list is shown in the main report as an analysis gap, with its place."""
import json

import pytest

from checks.jsengine import project
from core.html_report import render_html
from enumerator import enumerate_target

E = ("const express = require('express');\nconst h = (q, r) => r.json({});\n"
     "const app = express();\napp.get('/ok', h);\n")
KEY = "picked at run time"


def _scan(root, files, js_mode):
    files.setdefault("package.json", json.dumps({"dependencies": {"express": "4", "fastify": "5", "hono": "4", "koa": "2"}}))
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    return enumerate_target(root, "javascript", allow_degraded=js_mode == "degraded")


def _gaps(results):
    return [g for r in results for g in r.analysis_gaps]


@pytest.mark.parametrize("code, line", [
    ("function add(m, p) { app[m](p, h); }\nadd('get', '/x');\n", 5),
    ("const list = [{ method: 'get', path: '/x' }];\nlist.forEach((r) => { app[r.method].call(app, r.path, h); });\n", 6),
    ("const m = pick();\napp[m].apply(app, ['/x', h]);\n", 6),
    ("Reflect.apply(app[pick()], app, ['/x', h]);\n", 5),
    ("class R {\n  mount(expressApp) {\n    this.routes.forEach((r) => {\n"
     "      expressApp[r.method.toLowerCase()](r.path, h);\n    });\n  }\n}\nmodule.exports = R;\n", 8),
    ("function add(router, verb) { router[verb]('/x', h); }\nmodule.exports = add;\n", 5),
], ids=["function", "call", "apply", "reflect", "parameter", "helper"])
def test_a_method_picked_at_run_time_is_a_gap(tmp_path, js_mode, code, line):
    results = _scan(tmp_path, {"app.js": E + code}, js_mode)
    assert [(f, n) for f, n, why in _gaps(results) if KEY in why] == [("app.js", line)]
    assert [r.path for x in results for r in x.routes] == ["/ok"]


@pytest.mark.parametrize("code", [
    "app['get']('/x', h);\n",
    "app.locals[pick()] = 1;\napp.locals[pick()](1, 2);\n",
    "const handlers = { a: h };\nhandlers[pick()](1, 2);\n",
    "const axios = require('axios');\naxios[method]('/x', {});\n",
    "function run(app) { app[pick()](1, 2); }\nmodule.exports = run;\n",
], ids=["literal", "locals", "own-object", "client", "no-method-name"])
def test_other_computed_calls_are_no_gap(tmp_path, js_mode, code):
    assert not [g for g in _gaps(_scan(tmp_path, {"app.js": E + code}, js_mode)) if KEY in g[2]]


def test_every_router_without_routes_is_a_gap_in_the_main_report(tmp_path, js_mode):
    results = _scan(tmp_path, {"app.js": E, "lib/a.js": "module.exports = require('express').Router();\n",
                               "bench/b.js": "const r = require('express').Router();\nrequire('x')(r);\n"}, js_mode)
    assert {(f, n) for f, n, _ in _gaps(results)} == {("lib/a.js", 1), ("bench/b.js", 1)}
    page = render_html(results, tmp_path)
    assert "Analysis gaps: 2 places could not be" in page and "lib/a.js:1" in page


def test_fastify_places_that_are_not_listed_are_gaps(tmp_path, js_mode):
    code = ("const fastify = require('fastify')();\nfastify.get('/ok', async () => 1);\n"
            "const m = pick();\nfastify[m]('/x', async () => 1);\n")
    results = _scan(tmp_path, {"app.js": code, "b.js": "const f = require('fastify')();\nmodule.exports = 1;\n"}, js_mode)
    assert {(f, n) for f, n, _ in _gaps(results)} == {("app.js", 4), ("b.js", 1)}


def test_a_test_file_makes_no_gap(tmp_path, js_mode):
    assert _gaps(_scan(tmp_path, {"app.js": E, "app.test.js": E + "app[pick()]('/x', h);\n"}, js_mode)) == []


def test_the_apps_own_places_come_before_test_files(tmp_path, js_mode):
    files = {"app.js": E + "require(pick());\n", "a.test.js": E + "app[pick()]('/x', h);\n",
             "z.js": "module.exports = require('express').Router();\n"}
    assert [g[0] for g in _gaps(_scan(tmp_path, files, js_mode))] == ["z.js", "a.test.js"]


def test_a_nestjs_route_outside_a_controller_is_a_gap(tmp_path, js_mode):
    files = {
        "package.json": json.dumps({"dependencies": {"@nestjs/core": "11", "@nestjs/common": "11"}}),
        "main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                   "async function start() {\n  const app = await NestFactory.create(AppModule);\n"
                   "  app.getHttpAdapter().get('/h', (q, s) => s.end());\n  await app.listen(1);\n}\nstart();\n",
        "app.module.ts": "import { Module } from '@nestjs/common';\n@Module({})\nexport class AppModule {}\n"}
    assert [(f, n) for f, n, _ in _gaps(_scan(tmp_path, files, js_mode))] == [("main.ts", 5)]


def test_a_file_neither_parser_can_read_in_full_is_a_gap(tmp_path, ts_helper):
    flow = ("// @flow\nimport { client } from './c';\nexport class Store {\n"
            "  constructor({ uri }: any) { this.c = client(uri); }\n"
            "  run(q: string, conn: ?any) { return (conn: any).any(q); }\n  ttl: ?number;\n  +x: {| a: ?string |};\n}\n")
    results = _scan(tmp_path, {"app.js": E, "store.js": flow, "fine.js": "module.exports = 1;\n"}, "helper")
    assert [f for f, _, why in _gaps(results) if "could not be read" in why] == ["store.js"]
