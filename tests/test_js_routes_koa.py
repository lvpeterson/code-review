"""Koa route discovery on the JS IR; every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import project
from checks.jsengine.routes_koa import discover

_IMP = ("const Koa = require('koa');\nconst Router = require('@koa/router');\n"
        "const app = new Koa();\nconst h = (ctx) => { ctx.body = {} };\n")


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _model(tmp_path, files):
    _w(tmp_path, files)
    return project.get_model(tmp_path)


def _routes(tmp_path, src, **more):
    return discover(_model(tmp_path, {"app.js": src, **more}))[0]


def _paths(routes):
    return sorted((r.path, tuple(r.methods)) for r in routes)


def test_router_routes_mounted_on_app(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const router = new Router();\nrouter.get('/users/:id', h);\n"
                     "app.use(router.routes()).use(router.allowedMethods());\n"
                     "const other = new Router();\nother.post('/m', h);\napp.use(other.middleware());\n")
    assert _paths(routes) == [("/m", ("POST",)), ("/users/:id", ("GET",))]
    assert all(r.meta["framework"] == "koa" and not r.meta.get("unmounted") for r in routes)


@pytest.mark.parametrize("imp", [
    "import Router from '@koa/router';", "import { Router } from '@koa/router';", "import Router from 'koa-router';",
    "const { Router } = require('@koa/router');", "const Router = require('koa-router');"])
def test_router_exports(tmp_path, js_mode, imp):
    routes = _routes(tmp_path, imp + "\nimport Koa from 'koa';\nconst app = new Koa();\nconst r = new Router();\n"
                     "r.get('/a', (ctx) => {});\napp.use(r.routes());\n")
    assert _paths(routes) == [("/a", ("GET",))] and not routes[0].meta.get("unmounted")


def test_router_without_new(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const router = Router({ prefix: '/v1' });\nrouter.get('/a', h);\n"
                     "app.use(router.routes());\n")
    assert _paths(routes) == [("/v1/a", ("GET",))]


def test_constructor_and_method_prefix(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP +
                     "const a = new Router({ prefix: '/a' });\na.get('/x', h);\napp.use(a.routes());\n"
                     "const b = new Router();\nb.get('/x', h);\nb.prefix('/b');\nb.get('/y', h);\napp.use(b.routes());\n")
    assert _paths(routes) == [("/a/x", ("GET",)), ("/b/x", ("GET",)), ("/b/y", ("GET",))]


@pytest.mark.parametrize("code", [
    "const r = new Router({ prefix: '/a' });\nr.prefix('/b');\n",
    "const r = new Router();\nr.prefix('/a');\nr.prefix('/b');\n",
    "const r = new Router({ prefix: process.env.P });\n",
    "const r = new Router();\nr.prefix(base);\n",
    "const r = new Router();\nif (x) { r.prefix('/a'); }\n",
    "const r = new Router(options);\n"])
def test_unreadable_prefix_is_dynamic(tmp_path, js_mode, code):
    routes = _routes(tmp_path, _IMP + code + "r.get('/x', h);\napp.use(r.routes());\n")
    assert [(r.path, r.meta.get("path_dynamic")) for r in routes] == [("/<dynamic>/x", True)]


def test_nested_routers_compose(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const items = require('./items');\n"
                     "const api = new Router({ prefix: '/api' });\napi.use('/v1', items.routes(), items.allowedMethods());\n"
                     "app.use(api.routes());\n",
                     **{"items.js": "const Router = require('@koa/router');\n"
                                    "const items = new Router({ prefix: '/items' });\n"
                                    "items.get('/:id', (ctx) => {});\nmodule.exports = items;\n"})
    assert _paths(routes) == [("/api/v1/items/:id", ("GET",))]
    assert routes[0].file == "items.js" and not routes[0].meta.get("unmounted")


def test_route_added_after_the_copy_is_flagged(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const c = new Router();\nconst p = new Router();\nc.get('/early', h);\n"
                     "p.use('/p', c.routes());\nc.get('/late', h);\napp.use(p.routes());\n")
    flags = {r.path: bool(r.meta.get("added_after_mount")) for r in routes}
    assert flags == {"/p/early": False, "/p/late": True}


def test_child_prefix_after_the_copy_is_flagged(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const c = new Router();\nconst p = new Router();\nc.get('/x', h);\n"
                     "p.use(c.routes());\nc.prefix('/c');\napp.use(p.routes());\n")
    assert [bool(r.meta.get("prefix_after_mount")) for r in routes] == [True]


def test_live_mount_has_no_copy_flag(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router();\napp.use(r.routes());\nr.get('/x', h);\n")
    assert _paths(routes) == [("/x", ("GET",))] and "added_after_mount" not in routes[0].meta


def test_named_route_first_argument(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router();\nconst requireX = (ctx, next) => next();\n"
                     "r.get('user', '/users/:id', h);\n"
                     "r.post('save', '/save', requireX, h);\nr.get('re', /^\\/z/, h);\nr.put('/plain', requireX, h);\n"
                     "app.use(r.routes());\n")
    assert sorted(r.path for r in routes if not r.meta.get("path_regex")) == ["/plain", "/save", "/users/:id"]
    assert [r.meta.get("path_regex") for r in routes].count(True) == 1
    assert next(r for r in routes if r.path == "/save").auth_decorators == ["requireX"]


def test_register_method_and_del(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router();\nr.register('/a', ['get', 'PUT'], h);\n"
                     "r.register('/b', 'post', [mw, h]);\nr.register('/c', methods, h);\nr.del('/d', h);\n"
                     "r.all('/e', h);\nr.get(['/f', '/g'], h);\napp.use(r.routes());\n")
    got = dict((r.path, r.methods) for r in routes)
    assert got["/a"] == ["GET", "PUT"] and got["/b"] == ["POST"] and got["/d"] == ["DELETE"]
    assert len(got["/c"]) == 5 and len(got["/e"]) == 5 and "/f" in got and "/g" in got
    assert next(r for r in routes if r.path == "/c").meta["method_dynamic"] is True


def test_chained_router(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router().get('/a', h).post('/b', h);\napp.use(r.routes());\n")
    assert _paths(routes) == [("/a", ("GET",)), ("/b", ("POST",))]


def test_koa_mount_app_and_middleware(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const mount = require('koa-mount');\n"
                     "const sub = new Koa();\nconst r = new Router();\nr.get('/x', h);\nsub.use(r.routes());\n"
                     "app.use(mount('/sub', sub));\n"
                     "const r2 = new Router();\nr2.get('/y', h);\napp.use(mount('/two', r2.routes()));\n"
                     "const r3 = new Router();\nr3.get('/z', h);\napp.use(mount(r3.middleware()));\n"
                     "app.use(mount('/logs', logger));\n")
    assert _paths(routes) == [("/sub/x", ("GET",)), ("/two/y", ("GET",)), ("/z", ("GET",))]
    assert not any(r.meta.get("unmounted") or r.meta.get("path_dynamic") for r in routes)


@pytest.mark.parametrize("prefix", ["'/p/'", "base"])
def test_koa_mount_unreadable_prefix(tmp_path, js_mode, prefix):
    routes = _routes(tmp_path, _IMP + "const mount = require('koa-mount');\nconst r = new Router();\n"
                     f"r.get('/x', h);\napp.use(mount({prefix}, r.routes()));\n")
    assert [r.meta.get("path_dynamic") for r in routes] == [True]


def test_composed_routers_are_mounted(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const compose = require('koa-compose');\nconst a = new Router();\n"
                     "const b = new Router();\na.get('/a', h);\nb.get('/b', h);\n"
                     "app.use(compose([a.routes(), b.routes()]));\n")
    assert _paths(routes) == [("/a", ("GET",)), ("/b", ("GET",))] and not any(r.meta.get("unmounted") for r in routes)


def test_unmounted_router_is_marked(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router();\nr.get('/x', h);\nconst s = new Router();\n"
                     "s.get('/y', h);\napp.use(log, s.routes());\n")
    assert [bool(r.meta.get("unmounted")) for r in routes] == [True, True]


def test_router_passed_to_a_function(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const setup = require('./setup');\nsetup(app);\n",
                     **{"setup.js": "const Router = require('@koa/router');\nconst r = new Router();\n"
                                    "r.get('/x', (ctx) => {});\nmodule.exports = (server) => { server.use(r.routes()); };\n"})
    assert _paths(routes) == [("/x", ("GET",))] and not routes[0].meta.get("unmounted")


def test_api_surface_is_off_only_for_rendered_pages(tmp_path, js_mode):
    routes = _routes(tmp_path, _IMP + "const r = new Router();\nr.get('/a', h);\n"
                     "r.get('/b', async (ctx) => { await ctx.render('page') });\napp.use(r.routes());\n")
    assert {r.path: r.meta["api_surface"] for r in routes} == {"/a": True, "/b": False}


def test_redirect_and_unread_router_are_noted(tmp_path, js_mode):
    model = _model(tmp_path, {"app.js": _IMP + "const r = new Router();\nr.redirect('/a', '/b');\n"
                              "r.get('/b', h);\napp.use(r.routes());\n"
                              "const lost = [new Router()];\n"})
    discover(model)
    assert any("redirect()" in n for n in model.notes)
    assert any("no routes were found on" in n for n in model.notes)


def test_koa_route_package_is_noted(tmp_path, js_mode):
    model = _model(tmp_path, {"app.js": _IMP + "const route = require('koa-route');\n"
                              "app.use(route.get('/x', h));\n"})
    discover(model)
    assert any("koa-route" in n for n in model.notes)


@pytest.mark.parametrize("koa,router", [
    ("import * as Koa from 'koa';", "import * as Router from 'koa-router';"),
    ("import * as Koa from 'koa';", "import Router from '@koa/router';"),
    ("import Koa from 'koa';", "import * as Router from '@koa/router';"),
])
def test_namespace_imports_that_are_constructed(tmp_path, js_mode, koa, router):
    src = f"{koa}\n{router}\nconst app = new Koa();\nconst r = new Router();\nr.get('/x', (ctx) => {{}});\napp.use(r.routes());\n"
    routes = discover(_model(tmp_path, {"app.ts": src}))[0]
    assert [(r.path, r.meta.get("unmounted", False)) for r in routes] == [("/x", False)]
