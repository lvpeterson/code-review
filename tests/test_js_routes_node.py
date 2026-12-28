"""Plain Node servers and packages whose framework is not modelled; both frontends (js_mode).
No route found here is ever claimed to be protected."""
from pathlib import Path

import pytest

from checks.jsengine import project, routes_node, rules_node
from core.owasp_web import owasp_for

_HTTP = "const http = require('http');\n"


def _model(tmp_path: Path, files: dict):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return project.get_model(tmp_path)


def _routes(tmp_path, src, **more):
    model = _model(tmp_path, {"server.js": src, **more})
    routes, ctx = routes_node.discover(model)
    for r in routes:
        assert routes_node.resolve(model, r, ctx).state == "unknown"
    assert routes_node.never(model, ctx) == []
    return model, routes


def _paths(routes):
    return sorted((r.path, "/".join(r.methods)) for r in routes)


_ALL = "GET/POST/PUT/PATCH/DELETE"


def test_http_server_route_and_url_literals(tmp_path, js_mode):
    model, routes = _routes(tmp_path, _HTTP + """
const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/upload') return res.end();
  if (req.url == '/health') return res.end('ok');
  if (req.url.startsWith('/static/')) return res.end();
  const url = new URL(req.url, 'http://x');
  switch (url.pathname) {
    case '/a': break;
    case '/b': break;
  }
  route(req, res);
});
function route(r, res) {
  const { pathname } = require('url').parse(r.url);
  if (pathname === '/c' || other(pathname)) res.end();
}
server.listen(3000);
""")
    assert _paths(routes) == sorted([("*", _ALL), ("/upload", "POST"), ("/health", _ALL), ("/static/", _ALL),
                                     ("/a", _ALL), ("/b", _ALL), ("/c", _ALL)])
    assert all(r.meta["framework"] == "node" and r.meta["router_unresolved"] for r in routes)
    assert all(r.meta["auth"]["state"] == "unknown" and not r.auth_decorators for r in routes)


@pytest.mark.parametrize("mod", ["http", "node:http", "https", "node:https", "http2", "node:http2"])
def test_create_server_modules(tmp_path, js_mode, mod):
    _, routes = _routes(tmp_path, f"import {{ createServer }} from '{mod}';\n"
                        "createServer((req, res) => res.end());\n")
    assert _paths(routes) == [("*", _ALL)]


@pytest.mark.parametrize("src", [
    "const express = require('express');\nconst app = express();\nhttp.createServer(app);\n",
    "const express = require('express');\nconst app = express();\nhttp.createServer({}, app);\n",
    "const Koa = require('koa');\nconst app = new Koa();\nhttp.createServer(app.callback());\n",
    "const express = require('express');\nconst app = express();\nhttp.createServer((q, r) => app(q, r));\n",
    "const next = require('next');\nconst n = next({});\nconst handle = n.getRequestHandler();\n"
    "http.createServer(async (q, r) => { try { await handle(q, r); } catch (e) { r.statusCode = 500; r.end(); } });\n",
    "const { Hono } = require('hono');\nconst { getRequestListener } = require('@hono/node-server');\n"
    "const app = new Hono();\nhttp.createServer(getRequestListener(app.fetch));\n",
    "const express = require('express');\nclass S { constructor() { this.app = express(); }\n"
    "  start() { http.createServer(this.app); } }\n",
    "const express = require('express');\nfunction start(a) { http.createServer(a); }\nstart(express());\n",
    "const express = require('express');\nconst app = express();\nconst s = http.createServer();\n"
    "s.on('request', app);\n",
    "const { Server } = require('socket.io');\nconst s = http.createServer();\nnew Server(s);\n",
    "const { WebSocketServer } = require('ws');\nconst s = http.createServer();\nnew WebSocketServer({ server: s });\n",
])
def test_create_server_with_an_app_is_not_unrecognised(tmp_path, js_mode, src):
    model, routes = _routes(tmp_path, _HTTP + src, **{"package.json": '{"name": "x"}'})
    assert routes == [] and routes_node.unrecognised(model) == [] and rules_node.check(model) == []


@pytest.mark.parametrize("src", [
    "http.createServer(makeHandler());\n",
    "http.createServer(serverless(app));\n",
    "const s = http.createServer();\ns.on('request', (req, res) => res.end());\n",
    "const express = require('express');\nconst app = express();\n"
    "http.createServer(flag ? app : (req, res) => res.end());\n",
    "const express = require('express');\nconst app = express();\n"
    "http.createServer((req, res) => { if (req.url === '/x') return res.end('x'); app(req, res); });\n",
])
def test_create_server_that_cannot_be_told_counts(tmp_path, js_mode, src):
    _, routes = _routes(tmp_path, _HTTP + src)
    assert ("*", _ALL) in _paths(routes)


def test_test_files_are_ignored(tmp_path, js_mode):
    model, routes = _routes(tmp_path, "", **{"a.test.js": _HTTP + "http.createServer((q, r) => r.end());\n"})
    assert routes == [] and routes_node.unrecognised(model) == []


def test_unmodelled_framework_gives_js_node_001_once_per_package(tmp_path, js_mode):
    model, _ = _routes(tmp_path, "", **{
        "package.json": '{"workspaces": ["p/*"]}',
        "p/a/package.json": '{"name": "a", "dependencies": {"restify": "1", "@hapi/hapi": "1"}}',
        "p/a/i.js": _HTTP + "http.createServer((q, r) => r.end());\nhttp.createServer((q, r) => r.end());\n",
        "p/b/package.json": '{"name": "b", "dependencies": {"nuxt": "3"}}',
        "p/c/package.json": '{"name": "c"}', "p/c/i.js": _HTTP + "http.createServer((q, r) => r.end());\n"})
    findings = rules_node.check(model)
    assert sorted(f.file for f in findings) == ["p/a/package.json", "p/b/package.json", "p/c/package.json"]
    assert all(f.check_id == "JS-NODE-001" and f.severity == "info" and f.confidence == "REVIEW"
               and f.title == "Server framework not recognised: routes were not fully extracted" for f in findings)
    assert "restify" in next(f for f in findings if f.file == "p/a/package.json").description


def test_call_outside_every_package(tmp_path, js_mode):
    model, _ = _routes(tmp_path, _HTTP + "http.createServer((q, r) => r.end());\n")
    assert [(p, f.file) for (p, _), f in zip(routes_node.unrecognised(model), rules_node.check(model))] == [
        (None, "server.js")]


@pytest.mark.parametrize("files", [
    {"package.json": '{"dependencies": {"express": "4", "@trpc/server": "10"}}',
     "i.js": _HTTP + "http.createServer((q, r) => r.end());\n"},
    {"package.json": '{"name": "x"}', "i.js": "const express = require('express');\n" + _HTTP
     + "http.createServer((q, r) => r.end());\n"},
])
def test_recognised_package_has_no_js_node_001(tmp_path, js_mode, files):
    model, routes = _routes(tmp_path, "", **files)
    assert rules_node.check(model) == []
    assert _paths(routes) == [("*", _ALL)]


def test_js_node_001_tags():
    for surface in (False, True):
        tags = owasp_for("JS-NODE-001", surface)
        assert tags["2025"].startswith("A01:2025") and tags["2021"].startswith("A01:2021")
        assert tags["api2023"].startswith("API9:2023")


@pytest.mark.parametrize("src,paths", [
    ("class S { start() { http.createServer(this.handle.bind(this)); }\n"
     "  handle(req, res) { if (req.url === '/m') res.end(); } }\n", [("*", _ALL), ("/m", _ALL)]),
    ("http.createServer(({ url, method }, res) => {\n  if (method === 'GET' && url === '/d') res.end();\n"
     "  if (method === 'PUT' || url === '/e') res.end();\n  if (!(method === 'GET' && url === '/n')) res.end();\n"
     "});\n", [("*", _ALL), ("/d", "GET"), ("/e", _ALL), ("/n", _ALL)]),
    ("http.createServer((req, res) => { req.on('end', () => { if (req.url === '/cb') res.end(); }); });\n",
     [("*", _ALL), ("/cb", _ALL)]),
    ("function f(req, res) { if (req.url === '/r') res.end(); f(req, res); g(req); }\n"
     "function g(r) { f(r, 1); }\nhttp.createServer(f);\n", [("*", _ALL), ("/r", _ALL)]),
    # further than three functions from the handler: not followed
    ("function a(r) { b(r) } function b(r) { c(r) } function c(r) { d(r) }\n"
     "function d(r) { if (r.url === '/deep') 1; }\nhttp.createServer((req, res) => a(req));\n", [("*", _ALL)]),
])
def test_url_literal_forms(tmp_path, js_mode, src, paths):
    _, routes = _routes(tmp_path, _HTTP + src)
    assert _paths(routes) == sorted(paths)


@pytest.mark.parametrize("src", [
    "const express = require('express');\nclass S { constructor() { this.app = express();\n"
    "  this.server = http.createServer(); this.server.on('request', this.app); } }\n",
    "const { Server } = require('socket.io');\nfunction io(s) { return new Server(s); }\n"
    "const s = http.createServer();\nio(s);\n",
    "const s = http.createServer();\nconst io = require('socket.io')(s);\n",
])
def test_handlerless_server_used_elsewhere(tmp_path, js_mode, src):
    model, routes = _routes(tmp_path, _HTTP + src)
    assert routes == [] and routes_node.unrecognised(model) == []


def test_bare_server_is_noted(tmp_path, js_mode):
    model, routes = _routes(tmp_path, _HTTP + "http.createServer().listen(3);\n")
    assert routes == [] and len(rules_node.check(model)) == 1
