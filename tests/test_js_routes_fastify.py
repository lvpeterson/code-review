"""Fastify route discovery on the JS IR; every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import project
from checks.jsengine.routes_fastify import discover

_IMP = "const Fastify = require('fastify');\nconst app = Fastify();\nconst h = async (request, reply) => ({});\n"
_FP = "const fp = require('fastify-plugin');\n"


def _model(tmp_path: Path, files: dict):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return project.get_model(tmp_path)


def _routes(tmp_path, src, **more):
    return discover(_model(tmp_path, {"app.js": src, **more}))[0]


def _paths(routes):
    return sorted((r.path, tuple(r.methods)) for r in routes)


def _only(routes):
    return sorted(r.path for r in routes)


def test_shorthand_and_route_object(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "app.get('/a', h);\napp.post('/b', {}, h);\n"
                     "app.put('/c', { handler: h });\napp.route({ method: 'DELETE', url: '/d', handler: h });\n"
                     "app.route({ method: ['GET', 'PATCH'], path: '/e', handler: h });\n"
                     "app.route({ method: m, url: '/f', handler: h });\n")
    got = dict((r.path, r.methods) for r in routes)
    assert got["/a"] == ["GET"] and got["/b"] == ["POST"] and got["/c"] == ["PUT"] and got["/d"] == ["DELETE"]
    assert got["/e"] == ["GET", "PATCH"] and len(got["/f"]) == 5
    assert all(r.meta["framework"] == "fastify" for r in routes)
    assert next(r for r in routes if r.path == "/f").meta["method_dynamic"] is True


@pytest.mark.parametrize("imp", [
    "import Fastify from 'fastify';\nconst app = Fastify();\n",
    "import fastify from 'fastify';\nconst app = fastify({ logger: true });\n",
    "import { fastify } from 'fastify';\nconst app = fastify();\n",
    "import { Fastify } from 'fastify';\nconst app = Fastify();\n",
    "const app = require('fastify')({ logger: true });\n",
])
def test_roots(tmp_path, js_mode, imp):
    routes = discover(_model(tmp_path, {"app.ts": imp + "app.get('/a', async () => 1);\n"}))[0]
    assert _only(routes) == ["/a"] and not routes[0].meta.get("router_unresolved")


def test_chaining_and_type_provider(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "app.withTypeProvider().get('/a', h).post('/b', h);\n"
                     "app.addHook('onSend', async () => {}).get('/c', h);\n")
    assert _only(routes) == ["/a", "/b", "/c"]


def test_nested_register_prefixes(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const P = '/v2';\n"
                     "app.register(async (a) => {\n  a.register(async (b) => { b.get('/x', h); }, { prefix: '/b' });\n"
                     "  a.get('/y', h);\n}, { prefix: '/a' });\n"
                     "app.register(async (c) => { c.get('/z', h); }, { prefix: P });\n")
    assert _only(routes) == ["/a/b/x", "/a/y", "/v2/z"]


def test_same_plugin_registered_twice_and_dynamic_prefix(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const p = async (i) => { i.get('/x', h); };\n"
                     "app.register(p, { prefix: '/one' });\napp.register(p, { prefix: '/two' });\n"
                     "app.register(p, { prefix: process.env.P });\n")
    assert _only(routes) == ["/<dynamic>/x", "/one/x", "/two/x"]


def test_fp_plugin_ignores_the_prefix(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + _FP + "app.register(fp(async (i) => { i.get('/x', h); }), { prefix: '/no' });\n"
                     "app.register(fp(async (i) => { i.get('/y', h); }, { encapsulate: true }), { prefix: '/yes' });\n")
    assert _only(routes) == ["/x", "/yes/y"]


@pytest.mark.parametrize("reg", [
    "app.register(require('./r'), { prefix: '/p' });\n",
    "app.register(import('./r'), { prefix: '/p' });\n",
    "const r = require('./r');\napp.register(r, { prefix: '/p' });\n",
])
def test_plugin_in_another_file(tmp_path, js_mode, reg):
    routes = _routes(tmp_path, _IMP + reg,
                     **{"r.js": "module.exports = async function (f, opts) { f.get('/x', async () => 1) };\n"})
    assert [(r.path, r.file, bool(r.meta.get("router_unresolved"))) for r in routes] == [("/p/x", "r.js", False)]


def test_esm_plugin_and_dynamic_import(tmp_path, js_mode):
    model = _model(tmp_path, {
        "app.ts": "import Fastify from 'fastify';\nimport users from './users';\nconst app = Fastify();\n"
                  "app.register(users, { prefix: '/u' });\napp.register(import('./other'), { prefix: '/o' });\n",
        "users.ts": "export default async function (f) { f.get('/x', async () => 1) }\n",
        "other.ts": "export default async function (f) { f.get('/y', async () => 1) }\n"})
    assert _only(discover(model)[0]) == ["/o/y", "/u/x"]


def test_helper_called_with_the_instance(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const add = require('./add');\nadd(app);\n"
                     "function local(f) { f.get('/l', h); }\nlocal(app);\nfunction closure() { app.get('/c', h); }\n"
                     "closure();\n",
                     **{"add.js": "module.exports = (f) => { f.get('/x', async () => 1) };\n"})
    assert _only(routes) == ["/c", "/l", "/x"]
    assert not any(r.meta.get("router_unresolved") for r in routes)


def test_factory_and_outside_routes(tmp_path, js_mode):
    routes = _routes(tmp_path, "const build = require('./build');\nconst app = build();\napp.get('/out', async () => 1);\n",
                     **{"build.js": "const Fastify = require('fastify');\nfunction build() {\n  const f = Fastify();\n"
                                    "  f.get('/in', async () => 1);\n  return f;\n}\nmodule.exports = build;\n"})
    assert _only(routes) == ["/in", "/out"]


def test_loops_and_conditions_still_list_routes(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "if (x) { app.get('/a', h); }\nfor (const r of list) app.route(r);\n"
                     "[1].forEach(() => app.get('/b', h));\napp.after(() => app.get('/c', h));\n")
    assert _only(routes) == ["/<dynamic>", "/a", "/b", "/c"]


def test_unreached_plugin_is_listed(tmp_path, js_mode):
    model = _model(tmp_path, {"package.json": '{"dependencies": {"fastify": "^5"}}',
                              "app.js": _IMP + "for (const f of files) app.register(require(f));\n",
                              "routes/a.js": "module.exports = async function (fastify) {\n"
                                             "  fastify.get('/a', async () => 1);\n};\n",
                              "lib.js": "module.exports = (cache) => cache.get('key', 1);\n"})
    routes = discover(model)[0]
    assert [(r.path, r.meta.get("router_unresolved")) for r in routes] == [("/a", True)]


def test_schema_parts_and_view(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const opts = { schema: { body: {}, params: {}, response: {} } };\n"
                     "app.post('/a', opts, h);\napp.get('/b', async (req, reply) => reply.view('x'));\n"
                     "app.route({ method: 'GET', url: '/c', schema: { querystring: {}, headers: {} }, handler: h });\n")
    got = {r.path: r for r in routes}
    assert got["/a"].meta["schema"] == ["body", "params"] and got["/c"].meta["schema"] == ["querystring", "headers"]
    assert got["/a"].meta["api_surface"] is True and got["/b"].meta["api_surface"] is False


def test_constraints_are_listed_apart(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "app.get('/a', { constraints: { version: '1.0.0' } }, h);\n"
                     "app.get('/a', { constraints: { host: 'x.test' } }, h);\n")
    assert len(routes) == 2 and all("constraints" in r.meta for r in routes)


_AUTOLOAD = ("const path = require('path');\nconst autoload = require('@fastify/autoload');\n"
             "app.register(autoload, {{ dir: path.join(__dirname, 'routes'){more} }});\n")
_PLUGIN = "module.exports = async (f) => {{ f.get('{path}', async () => 1) }};\n"


def _auto(tmp_path, more="", files=None):
    files = files or {"routes/users/_id/index.js": _PLUGIN.format(path="/"),
                      "routes/users/_id/ignored.js": _PLUGIN.format(path="/ignored"),
                      "routes/admin/x.js": _PLUGIN.format(path="/x") + "module.exports.autoPrefix = '/back';\n",
                      "routes/root.js": _PLUGIN.format(path="/r"),
                      "routes/_autohooks.js": "module.exports = async (f) => { f.get('/never', async () => 1) };\n"}
    return discover(_model(tmp_path, {"app.js": _IMP + _AUTOLOAD.format(more=more), **files}))[0]


def test_autoload(tmp_path, js_mode):
    assert _only(_auto(tmp_path)) == ["/back/x", "/r", "/users/_id"]


def test_autoload_route_params_and_prefix(tmp_path, js_mode):
    assert _only(_auto(tmp_path, ", routeParams: true, options: { prefix: '/api' }")) == [
        "/api/back/x", "/api/r", "/api/users/:id"]


def test_autoload_folder_prefix_settings(tmp_path, js_mode):
    files = {"routes/a/x.js": _PLUGIN.format(path="/x"),
             "routes/b/y.js": _PLUGIN.format(path="/y") + "module.exports.autoPrefix = '/own';\n",
             "routes/b/z.js": _PLUGIN.format(path="/z") + "module.exports.prefixOverride = '/o';\n",
             "routes/b/w.js": _PLUGIN.format(path="/w") + "module.exports.appendAutoPrefix = '/more';\n"}
    routes = _auto(tmp_path, ", dirNameRoutePrefix: false, options: { prefix: '/api' }", files)
    assert _only(routes) == ["/api/more/w", "/api/own/y", "/api/x", "/o/z"]


def test_autoload_unreadable_dir(tmp_path, js_mode):
    model = _model(tmp_path, {"package.json": '{"dependencies": {"fastify": "^5"}}',
                              "app.js": _IMP + "app.register(require('@fastify/autoload'), { dir: where });\n",
                              "routes/a.js": _PLUGIN.format(path="/a")})
    assert [(r.path, r.meta.get("router_unresolved")) for r in discover(model)[0]] == [("/a", True)]


def test_notes_for_static_files_unknown_packages_and_unused_instances(tmp_path, js_mode):
    model = _model(tmp_path, {"app.js": _IMP + "app.register(require('@fastify/static'), { root: r });\n"
                                               "app.register(require('@fastify/http-proxy'), { upstream: u });\n"
                                               "const lost = [Fastify()];\n"})
    discover(model)
    assert any("static" in n for n in model.notes)
    assert any("@fastify/http-proxy" in n for n in model.notes)
    assert any("no routes were found on" in n for n in model.notes)


def test_many_routes_are_fast(tmp_path, js_mode):
    import time

    from checks.jsengine.auth_fastify import resolve

    files = {f"p{i}.js": "module.exports = async (f) => {\n  f.addHook('onRequest', async (req) => { await req.jwtVerify() });\n"
                         + "".join(f"  f.get('/r{j}', async () => 1);\n" for j in range(10)) + "};\n"
             for i in range(200)}
    files["app.js"] = (_IMP + "app.register(require('@fastify/jwt'), { secret: 'k3y' });\n"
                       + "".join(f"app.register(require('./p{i}'), {{ prefix: '/p{i}' }});\n" for i in range(200)))
    model = _model(tmp_path, files)
    start = time.perf_counter()
    routes, ctx = discover(model)
    states = {resolve(model, r, ctx).state for r in routes}
    assert len(routes) == 2000 and states == {"protected"} and time.perf_counter() - start < 10
