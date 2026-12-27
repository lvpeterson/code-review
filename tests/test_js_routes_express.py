"""Express route discovery on the JS IR; every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import project
from checks.jsengine.routes_express import discover


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _routes(tmp_path, files):
    _w(tmp_path, files)
    return discover(project.get_model(tmp_path))[0]


def test_router_mount_prefix_composition(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "itemsRouter.js": "const express = require('express');\n"
                          "const router = express.Router();\n\n"
                          "router.get('/:itemId', function (req, res) {\n  res.json({});\n});\n\n"
                          "module.exports = router;\n",
        "server.js": "const express = require('express');\n"
                     "const router = require('./itemsRouter');\n"
                     "const app = express();\n\napp.use('/api/v1', router);\n\nmodule.exports = app;\n",
    })
    assert len(routes) == 1
    assert routes[0].path == "/api/v1/:itemId"
    assert routes[0].file == "itemsRouter.js"
    assert "unmounted" not in routes[0].meta


def test_supertest_agent_named_app_is_not_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": "const express = require('express');\nconst app = express();\n\n"
                     "app.get('/users/:userId', function (req, res) {\n  res.json({});\n});\n\n"
                     "module.exports = app;\n",
        "server.test.js": "const supertest = require('supertest');\n"
                          "const realServer = require('./server');\n\n"
                          "const app = supertest.agent(realServer);\napp.get('/users/123');\n",
        "other.test.js": "const request = require('supertest');\nconst s = require('./server');\n"
                         "const app = request(s);\napp.get('/x/1', check);\n",
    })
    assert [r.file for r in routes] == ["server.js"]


def test_query_and_body_field_captured_as_extra_params(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": "const express = require('express');\nconst app = express();\n\n"
                     "app.get('/search', function (req, res) {\n"
                     "  const userId = req.query.userId;\n  res.json({});\n});\n",
    })
    assert routes[0].extra_param_names == ["userId"]
    assert routes[0].source_file == "server.js"
    assert routes[0].source_start_line == 4


def test_router_with_any_variable_name(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "orders.js": "const express = require('express');\nconst ordersApi = express.Router();\n"
                     "ordersApi.post('/orders', function h(req, res) { res.json({}) });\n"
                     "module.exports = ordersApi;\n",
        "main.js": "const express = require('express');\nconst o = require('./orders');\n"
                   "const server = express();\nserver.use('/v2', o);\n",
    })
    assert [(r.path, r.methods) for r in routes] == [("/v2/orders", ["POST"])]


def test_factory_router_mounted(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "routes/build.ts": "import express from 'express';\n"
                           "export function buildApi() {\n  const r = express.Router();\n"
                           "  r.get('/a', (req, res) => { res.json({}) });\n  return r\n}\n",
        "server.ts": "import express from 'express';\nimport { buildApi } from './routes/build';\n"
                     "const app = express();\nconst api = buildApi();\napp.use('/api', api)\n",
    })
    assert [r.path for r in routes] == ["/api/a"]
    assert "unmounted" not in routes[0].meta


def test_route_chain(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "const router = express.Router();\n"
                  "function a(req, res) {}\nfunction b(req, res) {}\n"
                  "router.route('/items/:id').get(a).put(b);\napp.use(router);\n",
    })
    assert [(r.path, r.methods, r.handler_name) for r in routes] == [
        ("/items/:id", ["GET"], "a"), ("/items/:id", ["PUT"], "b")]


def test_array_path_gives_two_routes(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "app.get(['/a', '/b'], (req, res) => {});\n",
    })
    assert sorted(r.path for r in routes) == ["/a", "/b"]


def test_unresolved_handler_is_marked(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst { gone } = require('./missing');\n"
                  "const app = express();\napp.get('/x', gone);\n",
    })
    assert routes[0].meta["handler_unresolved"] is True
    assert routes[0].source_file is None
    assert routes[0].handler_name == "gone"


def test_api_surface_json_vs_render(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "app.get('/j', (req, res) => { res.status(200).json({ a: 1 }) });\n"
                  "app.get('/s', (req, res) => { res.send({ a: 1 }) });\n"
                  "app.get('/t', (req, res) => { res.send('hi') });\n"
                  "app.get('/r', (req, res) => { if (x) { res.json({}) } else { res.render('v') } });\n",
    })
    assert {r.path: r.meta["api_surface"] for r in routes} == {
        "/j": True, "/s": True, "/t": False, "/r": False}


def test_unmounted_router_dynamic_and_regex_paths(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "r.js": "const { Router } = require('express');\nconst r = Router();\n"
                "r.get('/solo', (req, res) => {});\nr.get(/^\\/re/, (req, res) => {});\n"
                "r.get(dyn, (req, res) => {});\nr.get(`/t`, (req, res) => {});\n",
    })
    by = {r.path: r for r in routes}
    assert by["/solo"].meta["unmounted"] is True
    assert by["/t"].meta["unmounted"] is True
    assert any(r.meta.get("path_regex") for r in routes)
    assert by["/<dynamic>"].meta["path_dynamic"] is True


def test_router_mounted_on_two_parents_and_events(tmp_path, js_mode):
    _w(tmp_path, {
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "const r = express.Router();\nr.get('/x', (req, res) => {});\n"
                  "app.use(mw);\napp.use('/a', r);\napp.use('/b', r);\n",
    })
    routes, events = discover(project.get_model(tmp_path))
    assert sorted(r.path for r in routes) == ["/a/x", "/b/x"]
    app_id = next(k for k in events if k.endswith("npm:express#default"))
    assert [e.kind for e in events[app_id]] == ["use", "mount", "mount"]
    assert [e.order[1] for e in events[app_id]] == [5, 6, 7]


def test_non_router_receiver_is_not_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst app = express();\n"
                  "const m = new Map();\nm.get('/x', 1);\nunknownThing.get('/y', h);\n"
                  "app.get('setting');\n",
    })
    assert routes == []


def test_ambiguous_receiver_is_flagged(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst other = require('other');\n"
                  "const app = flag ? express() : other();\napp.get('/x', (req, res) => {});\n",
    })
    assert len(routes) == 1 and routes[0].meta["router_ambiguous"] is True


def test_param_receiver_resolved_through_call_site(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "reg.js": "function register(router) {\n  router.get('/x', (req, res) => {});\n}\n"
                  "module.exports = { register };\n",
        "app.js": "const express = require('express');\nconst { register } = require('./reg');\n"
                  "const app = express();\nconst r = express.Router();\nregister(r);\n"
                  "app.use('/api', r);\n",
    })
    assert [r.path for r in routes] == ["/api/x"]
    assert "router_unresolved" not in routes[0].meta


def test_param_receiver_never_called_is_reported_unresolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "reg.js": "function register(router) {\n  router.get('/x', (req, res) => {});\n}\n"
                  "module.exports = { register };\n",
    })
    assert [r.path for r in routes] == ["/x"]
    assert routes[0].meta["router_unresolved"] is True
    assert "unmounted" not in routes[0].meta


def test_child_mounted_via_param_app_is_not_unmounted(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "mount.js": "function mount(app) {\n  app.use('/x', require('./child'));\n}\n"
                    "module.exports = { mount };\n",
        "child.js": "const express = require('express');\nconst r = express.Router();\n"
                    "r.get('/y', (req, res) => {});\nmodule.exports = r;\n",
    })
    assert [r.path for r in routes] == ["/x/y"]
    assert "unmounted" not in routes[0].meta
    assert routes[0].meta["prefix_unverified"] is True


def test_non_literal_mount_prefix_is_dynamic(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "app.js": "const express = require('express');\nconst cfg = require('./cfg');\n"
                  "const app = express();\nconst API = '/api';\nconst r = express.Router();\n"
                  "const q = express.Router();\nr.get('/a', (req, res) => {});\n"
                  "q.get('/b', (req, res) => {});\napp.use(API, r);\napp.use(cfg.prefix, q);\n",
        "cfg.js": "module.exports = { prefix: process.env.P };\n",
    })
    assert sorted(r.path for r in routes) == ["/<dynamic>/a", "/<dynamic>/b"]
    assert all(r.meta["path_dynamic"] is True for r in routes)


_CHILD = "const express = require('express');\nconst r = express.Router();\nr.get('/y', (req, res) => {});\nmodule.exports = r;\n"


def test_param_prefix_from_call_site(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "mount.js": "const r = require('./child');\nfunction mount(app, prefix) {\n  app.use(prefix, r);\n}\n"
                    "module.exports = { mount };\n",
        "child.js": _CHILD,
        "main.js": "const express = require('express');\nconst { mount } = require('./mount');\n"
                   "const app = express();\nmount(app, '/v1');\n",
    })
    assert [r.path for r in routes] == ["/v1/y"]
    assert "path_dynamic" not in routes[0].meta


def test_param_prefix_never_called_is_dynamic(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "mount.js": "const r = require('./child');\nfunction mount(app, prefix) {\n  app.use(prefix, r);\n}\n"
                    "module.exports = { mount };\n",
        "child.js": _CHILD,
    })
    assert [r.path for r in routes] == ["/<dynamic>/y"]
    assert routes[0].meta["path_dynamic"] is True


def test_param_middleware_argument_is_not_a_prefix(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "mount.js": "const r = require('./child');\nfunction mount(app, mw) {\n  app.use(mw, r);\n}\n"
                    "module.exports = { mount };\n",
        "child.js": _CHILD,
        "main.js": "const express = require('express');\nconst { mount } = require('./mount');\n"
                   "const app = express();\nfunction auth(req, res, next) {}\nmount(app, auth);\n",
    })
    assert [r.path for r in routes] == ["/y"]
    assert "path_dynamic" not in routes[0].meta


def test_http_client_get_on_param_is_not_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "client.js": "function load(http) {\n  return http.get('/api/users', { headers: {} });\n}\n"
                     "module.exports = { load };\n",
    })
    assert routes == []


def test_param_register_with_imported_handler_is_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "h.js": "exports.list = (req, res) => {};\n",
        "reg.js": "const h = require('./h');\nfunction register(router) {\n  router.get('/x', h.list);\n}\n"
                  "module.exports = { register };\n",
    })
    assert [r.path for r in routes] == ["/x"]
    assert routes[0].meta["router_unresolved"] is True


# -- test files ----------------------------------------------------------------------------------------

_APP = ("const express = require('express');\nconst app = express();\nconst h = (q, r) => r.json({});\n"
        "app.get('/a', h);\nmodule.exports = app;\n")
_IN_TEST = ("const app = require('../app');\nconst requireAuth = require('../auth');\n"
            "app.use(requireAuth);\napp.get('/only-test', (q, r) => r.end());\n")
_NOTE = "route registrations in test files are not listed"


@pytest.mark.parametrize("name", ["test/app.test.js", "src/app.spec.js", "__tests__/app.js", "__mocks__/app.js"])
def test_registrations_in_test_files_are_not_listed(tmp_path, js_mode, name):
    files = {"app.js": _APP, "auth.js": "module.exports = (req, res, next) => next();\n",
             name: _IN_TEST.replace("'../", "'../" if "/" in name else "'./")}
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    routes, events = discover(model)
    assert [r.path for r in routes] == ["/a"]
    assert not any(e.file == name for evs in events.values() for e in evs)
    discover(model)
    assert [n for n in model.notes if _NOTE in n] == [f"1 {_NOTE}"]


@pytest.mark.parametrize("load", [
    "require('./routes.test');\n", "import './routes.test';\n", "export * from './routes.test';\n",
    "async function f() { await import('./routes.test') }\n", "module.require('./routes.test');\n",
], ids=["require", "import", "reexport", "dynamic", "module_require"])
def test_a_test_named_file_the_app_loads_keeps_its_routes(tmp_path, js_mode, load):
    files = {"routes.test.js": "const express = require('express');\nconst r = express.Router();\n"
                               "r.get('/x', (q, s) => s.end());\nmodule.exports = r;\n",
             "app.js": load + _APP}
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    assert {r.path for r in discover(model)[0]} == {"/x", "/a"}
    assert not any(_NOTE in n for n in model.notes)


@pytest.mark.parametrize("use", ["app.use([a, b]);", "const c = new C();\napp.use(c.a.bind(c));"],
                         ids=["list", "bound_method"])
def test_middleware_forms_are_events(tmp_path, js_mode, use):
    src = ("const express = require('express');\nconst app = express();\n"
           "function a(q, r, n) { n() }\nfunction b(q, r, n) { n() }\nclass C { a(q, r, n) { n() } }\n"
           + use + "\napp.get('/x', (q, r) => r.end());\n")
    _w(tmp_path, {"app.js": src})
    events = discover(project.get_model(tmp_path))[1]
    used = [e for evs in events.values() for e in evs if e.kind == "use"]
    assert len(used) == 1 and used[0].path is None and len(used[0].args) == 1
