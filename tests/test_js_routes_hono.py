"""Hono route discovery on the JS IR; every test runs on both frontends (js_mode)."""
from pathlib import Path

from checks.jsengine import project
from checks.jsengine.routes_hono import discover

_IMP = "import { Hono } from 'hono'\n"


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _routes(tmp_path, files):
    _w(tmp_path, files)
    return discover(project.get_model(tmp_path))[0]


def test_basic_route_is_detected(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "\nconst app = new Hono()\n\napp.get('/users/:userId', (c) => {\n"
                     "  return c.json({})\n})\n\nexport default app\n",
    })
    assert len(routes) == 1
    assert routes[0].path == "/users/:userId"
    assert routes[0].methods == ["GET"]
    assert routes[0].meta["framework"] == "hono"
    assert routes[0].meta["api_surface"] is True
    assert "unmounted" not in routes[0].meta


def test_route_mount_prefix_composition(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "itemsRoute.js": _IMP + "\nconst items = new Hono()\n\nitems.get('/:itemId', (c) => c.json({}))\n\n"
                               "export default items\n",
        "server.js": _IMP + "import items from './itemsRoute'\n\nconst app = new Hono()\n\n"
                            "app.route('/api/v1', items)\n\nexport default app\n",
    })
    assert [r.path for r in routes] == ["/api/v1/:itemId"]
    assert routes[0].file == "itemsRoute.js"


def test_query_field_captured_as_extra_param(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "\nconst app = new Hono()\n\napp.get('/search', (c) => {\n"
                     "  const userId = c.req.query('userId')\n  return c.json({})\n})\n",
    })
    assert routes[0].extra_param_names == ["userId"]
    assert routes[0].source_file == "server.js"
    assert routes[0].source_start_line == 5


def test_on_with_method_list(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\nconst h = (c) => c.json({})\n"
                     "app.on(['GET', 'post'], '/x', h)\napp.on('PUT', ['/a', '/b'], h)\n",
    })
    assert [(r.path, r.methods) for r in routes] == [
        ("/x", ["GET", "POST"]), ("/a", ["PUT"]), ("/b", ["PUT"])]
    assert all("method_dynamic" not in r.meta for r in routes)


def test_on_with_dynamic_method_covers_all_and_is_flagged(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\napp.on(verbs, '/x', (c) => c.json({}))\n",
    })
    assert len(routes) == 1 and routes[0].meta["method_dynamic"] is True
    assert "DELETE" in routes[0].methods


def test_base_path_prefix(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\nconst api = app.basePath('/api')\n"
                     "api.get('/a', (c) => c.json({}))\napp.get('/root', (c) => c.json({}))\n"
                     "new Hono().basePath('/p').basePath('/q').get('/b', (c) => c.json({}))\n",
    })
    assert sorted(r.path for r in routes) == ["/api/a", "/p/q/b", "/root"]


def test_base_path_composes_with_receiver_and_mounts(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "sub.js": _IMP + "const sub = new Hono()\nsub.get('/s', (c) => c.json({}))\nexport default sub\n",
        "server.js": _IMP + "import sub from './sub'\nconst app = new Hono().basePath('/a')\n"
                     "const v1 = app.basePath('/v1')\napp.get('/x', (c) => c.json({}))\n"
                     "v1.route('/m', sub)\nv1.get('/y', (c) => c.json({}))\n",
    })
    assert sorted(r.path for r in routes) == ["/a/v1/m/s", "/a/v1/y", "/a/x"]


def test_chained_registration_returns_the_app(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\n  .get('/a', (c) => c.json({}))\n"
                     "  .post('/b', (c) => c.json({}))\nexport default app\n",
    })
    assert [(r.path, r.methods) for r in routes] == [("/a", ["GET"]), ("/b", ["POST"])]


def test_use_is_not_a_mount_and_is_an_event(tmp_path, js_mode):
    _w(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\nconst sub = new Hono()\napp.use('/api/*', auth)\n"
                     "app.use(auth)\napp.route('/s', sub)\nsub.get('/x', (c) => c.json({}))\n",
    })
    routes, events = discover(project.get_model(tmp_path))
    assert [r.path for r in routes] == ["/s/x"]
    app_id = next(k for k, v in events.items() if any(e.kind == "use" for e in v))
    assert [(e.kind, e.path) for e in events[app_id]] == [("use", "/api/*"), ("use", None), ("mount", "/s")]


def test_other_hono_entry_points(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "a.js": "import { Hono } from 'hono/tiny'\nconst a = new Hono()\na.get('/t', (c) => c.text('x'))\n",
        "b.js": "import { Hono as H } from 'hono/quick'\nconst b = new H()\nb.get('/q', (c) => c.text('x'))\n",
    })
    assert sorted(r.path for r in routes) == ["/q", "/t"]


def test_handler_by_reference_resolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "h.js": "export const list = (c) => {\n  const q = c.req.query('page')\n  return c.json({})\n}\n",
        "server.js": _IMP + "import { list } from './h'\nconst app = new Hono()\napp.get('/x', list)\n",
    })
    assert routes[0].source_file == "h.js"
    assert routes[0].meta["handler_fid"]
    assert "handler_unresolved" not in routes[0].meta
    assert routes[0].extra_param_names == ["page"]


def test_handler_unresolved_marked(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "import { gone } from './missing'\nconst app = new Hono()\napp.get('/x', gone)\n",
    })
    assert routes[0].meta["handler_unresolved"] is True
    assert routes[0].source_file is None
    assert routes[0].handler_name == "gone"


def test_non_hono_receiver_is_not_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "const app = new Hono()\nconst m = new Map()\nm.get('/x', 1)\n"
                     "unknownThing.get('/y', h)\napp.get('setting')\n",
    })
    assert routes == []


def test_ambiguous_receiver_is_flagged(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "import { other } from 'other'\n"
                     "const app = flag ? new Hono() : other()\napp.get('/x', (c) => c.json({}))\n",
    })
    assert len(routes) == 1 and routes[0].meta["router_ambiguous"] is True


def test_factory_app_mounted(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "build.ts": _IMP + "export function buildApi() {\n  const r = new Hono()\n"
                     "  r.get('/a', (c) => c.json({}))\n  return r\n}\n",
        "server.ts": _IMP + "import { buildApi } from './build'\nconst app = new Hono()\n"
                     "app.route('/api', buildApi())\n",
    })
    assert [r.path for r in routes] == ["/api/a"]


def test_param_receiver_resolved_through_call_site(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "reg.js": "export function register(app) {\n  app.get('/x', (c) => c.json({}))\n}\n",
        "server.js": _IMP + "import { register } from './reg'\nconst app = new Hono()\n"
                     "const api = app.basePath('/api')\nregister(api)\n",
    })
    assert [r.path for r in routes] == ["/api/x"]
    assert "router_unresolved" not in routes[0].meta


def test_param_receiver_never_called_is_reported_unresolved(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "reg.js": "export function register(app) {\n  app.get('/x', (c) => c.json({}))\n"
                  "  app.basePath('/b').get('/y', (c) => c.json({}))\n}\n",
    })
    assert sorted(r.path for r in routes) == ["/b/y", "/x"]
    assert all(r.meta["router_unresolved"] is True for r in routes)
    assert next(r for r in routes if r.path == "/b/y").meta["prefix_unverified"] is True


def test_http_client_get_on_param_is_not_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "client.js": "export function load(http) {\n  return http.get('/api/users', { headers: {} })\n}\n",
    })
    assert routes == []


def test_param_register_with_imported_handler_is_a_route(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "h.js": "export const list = (c) => c.json({})\n",
        "reg.js": "import { list } from './h'\nexport function register(app) {\n  app.get('/x', list)\n}\n",
    })
    assert [r.path for r in routes] == ["/x"]
    assert routes[0].meta["router_unresolved"] is True


def test_child_mounted_via_param_app_is_unverified(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "mount.js": "import child from './child'\nexport function mount(app) {\n  app.route('/x', child)\n}\n",
        "child.js": _IMP + "const r = new Hono()\nr.get('/y', (c) => c.json({}))\nexport default r\n",
    })
    assert [r.path for r in routes] == ["/x/y"]
    assert routes[0].meta["prefix_unverified"] is True


def test_non_literal_mount_prefix_is_dynamic(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "server.js": _IMP + "import cfg from './cfg'\nconst app = new Hono()\nconst API = '/api'\n"
                     "const r = new Hono()\nconst q = new Hono()\nr.get('/a', (c) => c.json({}))\n"
                     "q.get('/b', (c) => c.json({}))\napp.route(API, r)\napp.route(cfg.prefix, q)\n"
                     "app.basePath(cfg.base).get('/c', (c) => c.json({}))\n",
        "cfg.js": "export default { prefix: process.env.P, base: process.env.B }\n",
    })
    assert sorted(r.path for r in routes) == ["/<dynamic>/a", "/<dynamic>/b", "/<dynamic>/c"]
    assert all(r.meta["path_dynamic"] is True for r in routes)


def test_param_prefix_from_call_site(tmp_path, js_mode):
    routes = _routes(tmp_path, {
        "child.js": _IMP + "const r = new Hono()\nr.get('/y', (c) => c.json({}))\nexport default r\n",
        "mount.js": "import r from './child'\nexport function mount(app, prefix) {\n  app.route(prefix, r)\n}\n",
        "main.js": _IMP + "import { mount } from './mount'\nconst app = new Hono()\nmount(app, '/v1')\n",
    })
    assert [r.path for r in routes] == ["/v1/y"]
    assert "path_dynamic" not in routes[0].meta


def test_route_of_unresolved_sub_is_kept_as_event(tmp_path, js_mode):
    _w(tmp_path, {
        "server.js": _IMP + "import { sub } from './missing'\nconst app = new Hono()\napp.route('/s', sub)\n",
    })
    routes, events = discover(project.get_model(tmp_path))
    mounts = [e for evs in events.values() for e in evs if e.kind == "mount"]
    assert routes == [] and len(mounts) == 1
    assert mounts[0].children == [] and mounts[0].meta["child_unresolved"] is True
