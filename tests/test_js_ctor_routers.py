"""An app or router that the constructor of a class keeps in `this.<name>` is read like a class field."""
import json
import time

import pytest

from checks.jsengine import project, routes_express, routes_fastify, routes_hono, routes_koa, rules_auth
from checks.jsengine.auth_fastify import resolve

PKG = json.dumps({"dependencies": {"express": "4", "express-jwt": "8", "koa": "2", "@koa/router": "12",
                                   "koa-jwt": "4", "hono": "4", "fastify": "4"}})
E = ("const express = require('express');\nconst { expressjwt } = require('express-jwt');\n"
     "const requireAuth = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n"
     "const h = (req, res) => res.json({});\nconst app = express();\n")
TS = ("import express from 'express';\nimport { expressjwt } from 'express-jwt';\n"
      "const requireAuth = expressjwt({ secret: 'k', algorithms: ['HS256'] });\n"
      "const h = (req: any, res: any) => res.json({});\nconst app = express();\n")


def _scan(root, files, engine=routes_express):
    files.setdefault("package.json", PKG)
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(root)
    routes, events = engine.discover(model)
    if engine is routes_fastify:
        states = {r.path: resolve(model, r, events).state for r in routes}
    else:
        rules_auth.check(model, routes, events)
        states = {r.path: r.meta["auth"]["state"] for r in routes}
    found = {path: "open" if state == "unprotected" else state for path, state in states.items()}
    return found, [n for n in model.notes if "no routes were found on" in n]


def _routes(root, files, engine=routes_express):
    return _scan(root, files, engine)[0]


BOTH = {"/x": "protected", "/y": "open"}
ROUTES = "this.router.get('/x', requireAuth, h);\n    this.init();\n  }\n  init() {\n    this.router.post('/y', h);\n  }\n"


def _class(body, head="class R {", ctor="this.router = express.Router();\n    "):
    return f"{head}\n  constructor() {{\n    {ctor}{body}}}\n"


@pytest.mark.parametrize("use", [
    "app.use(new R().router);\n",
    "app.use('/', new R().router);\n",
    "const u = new R();\napp.use(u.router);\n",
], ids=["inline", "mounted", "held"])
def test_a_router_of_the_constructor(tmp_path, js_mode, use):
    found, notes = _scan(tmp_path, {"app.js": E + _class(ROUTES) + use})
    assert found == BOTH and notes == []


def test_typescript(tmp_path, js_mode):
    cls = ("class R {\n  public router: express.Router;\n  constructor() {\n    this.router = express.Router();\n"
           "    this.router.get('/x', requireAuth, h);\n    this.init();\n  }\n"
           "  private init(): void {\n    this.router.post('/y', h);\n  }\n}\n")
    assert _routes(tmp_path, {"app.ts": TS + cls + "app.use(new R().router);\n"}) == BOTH


@pytest.mark.parametrize("field", ["declare router: express.Router;", "router!: express.Router;", "private router;"])
def test_a_field_without_a_value(tmp_path, js_mode, field):
    cls = (f"class R {{\n  {field}\n  constructor() {{\n    this.router = express.Router();\n"
           "    this.router.get('/x', requireAuth, h);\n    this.router.post('/y', h);\n  }\n}\n")
    assert _routes(tmp_path, {"app.ts": TS + cls + "app.use(new R().router);\n"}) == BOTH


R_JS = E.replace("const app = express();\n", "") + _class(ROUTES)


@pytest.mark.parametrize("export, load", [
    ("module.exports = new R().router;\n", "const r = require('./r');\n"),
    ("exports.router = new R().router;\n", "const { router: r } = require('./r');\n"),
    ("module.exports = new R();\n", "const u = require('./r');\nconst r = u.router;\n"),
], ids=["commonjs", "named", "instance"])
def test_commonjs_exports(tmp_path, js_mode, export, load):
    assert _routes(tmp_path, {"r.js": R_JS + export, "app.js": E + load + "app.use(r);\n"}) == BOTH


@pytest.mark.parametrize("export, load", [
    ("export default new R().router;\n", "import r from './r';\n"),
    ("export const router = new R().router;\n", "import { router as r } from './r';\n"),
    ("export default new R();\n", "import u from './r';\nconst r = u.router;\n"),
], ids=["default", "named", "instance"])
def test_es_exports(tmp_path, js_mode, export, load):
    r = TS.replace("const app = express();\n", "") + _class(ROUTES) + export
    assert _routes(tmp_path, {"r.ts": r, "app.ts": TS + load + "app.use(r);\n"}) == BOTH


def test_a_method_returns_the_router(tmp_path, js_mode):
    # the mount of a call result is not followed, for a field as for the constructor
    cls = _class(ROUTES + "  getRouter() {\n    return this.router;\n  }\n")
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new R().getRouter());\n"}) == {"/x": "protected",
                                                                                      "/y": "unknown"}


SERVER = ("class Server {\n  public app: express.Application;\n  constructor() {\n    this.app = express();\n"
          "    this.middlewares();\n    this.routes();\n  }\n%s}\nnew Server();\n")


def test_a_server_class(tmp_path, js_mode):
    methods = ("  middlewares() {\n    this.app.use(express.json());\n  }\n"
               "  routes() {\n    this.app.get('/x', requireAuth, h);\n    this.app.get('/y', h);\n  }\n")
    head = TS.replace("const app = express();\n", "")
    found, notes = _scan(tmp_path, {"app.ts": head + SERVER % methods})
    assert found == BOTH and notes == []


def test_a_guard_of_another_method_is_not_proven(tmp_path, js_mode):
    methods = ("  middlewares() {\n    this.app.use(requireAuth);\n  }\n"
               "  routes() {\n    this.app.get('/x', h);\n  }\n")
    assert _routes(tmp_path, {"app.ts": TS + SERVER % methods}) == {"/x": "unknown"}


@pytest.mark.parametrize("body, state", [
    ("this.router.use(requireAuth);\n    this.router.get('/x', h);\n  }\n", "protected"),
    ("this.router.get('/x', h);\n    this.router.use(requireAuth);\n  }\n", "open"),
    ("this.router.get('/x', h);\n    this.lock();\n  }\n  lock() {\n    this.router.use(requireAuth);\n  }\n", "unknown"),
    ("this.lock();\n    this.add();\n  }\n  add() {\n    this.router.get('/x', h);\n  }\n"
     "  lock() {\n    this.router.use(requireAuth);\n  }\n", "unknown"),
    ("this.add();\n    this.lock();\n  }\n  lock() {\n    this.router.use(requireAuth);\n  }\n"
     "  add() {\n    this.router.get('/x', h);\n  }\n", "unknown"),
    ("if (process.env.A) {\n      this.router.use(requireAuth);\n    }\n    this.router.get('/x', h);\n  }\n", "unknown"),
], ids=["before", "after", "later-method", "written-later", "called-later", "condition"])
def test_the_order_of_a_guard(tmp_path, js_mode, body, state):
    assert _routes(tmp_path, {"app.js": E + _class(body) + "app.use(new R().router);\n"}) == {"/x": state}


ONE = "this.router.get('/x', requireAuth, h);\n    this.router.get('/y', h);\n  }\n"


@pytest.mark.parametrize("use", [
    "new R();\napp.use(new R().router);\n",
    "for (const p of ['/a', '/b']) {\n  app.use(p, new R().router);\n}\n",
    "function mk() {\n  return new R().router;\n}\napp.use('/a', mk());\napp.use('/b', mk());\n",
], ids=["twice", "loop", "function"])
def test_a_class_made_more_than_once(tmp_path, js_mode, use):
    # one identity for several objects: nothing they are given is told apart
    assert _routes(tmp_path, {"app.js": E + _class(ONE) + use}) == {"/x": "unknown", "/y": "unknown"}


def test_a_class_made_twice_keeps_no_mount_guard(tmp_path, js_mode):
    cls = _class("this.router.get('/x', h);\n  }\n")
    use = "app.use('/a', requireAuth, new R().router);\napp.use('/b', new R().router);\n"
    assert _routes(tmp_path, {"app.js": E + cls + use}) == {"/x": "unknown"}


def test_a_subclass_adds_routes(tmp_path, js_mode):
    cls = (_class("this.router.get('/x', requireAuth, h);\n  }\n")
           + "class S extends R {\n  constructor() {\n    super();\n    this.router.post('/y', h);\n  }\n}\n")
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new S().router);\n"}) == BOTH


@pytest.mark.parametrize("sub", [
    "class S extends R {\n  constructor() {\n    super();\n    this.router = express.Router();\n  }\n}\n",
    "class S extends R {\n  router = express.Router();\n}\n",
    "class S extends R {\n  router;\n}\n",
], ids=["assigns", "field", "bare-field"])
def test_a_subclass_replaces_the_router(tmp_path, js_mode, sub):
    cls = _class("this.router.get('/x', requireAuth, h);\n  }\n") + sub
    found, notes = _scan(tmp_path, {"app.js": E + cls + "app.use(new S().router);\n"})
    assert found == {} and notes


REFUSED = {
    "twice": "this.router = express.Router();\n    this.router = express.Router();\n    ",
    "condition": "if (process.env.A) {\n      this.router = express.Router();\n    }\n    ",
    "also-condition": "this.router = express.Router();\n    if (process.env.A) this.router = other;\n    ",
    "loop": "for (;;) {\n      this.router = express.Router();\n    }\n    ",
    "try": "try {\n      this.router = express.Router();\n    } catch (e) {}\n    ",
    "callback": "[1].forEach(() => {\n      this.router = express.Router();\n    });\n    ",
    "chained": "this.other = this.router = express.Router();\n    ",
    "return-before": "if (process.env.A) return;\n    this.router = express.Router();\n    ",
    "throw-before": "if (process.env.A) throw new Error();\n    this.router = express.Router();\n    ",
    "used-above": "this.router.use(h);\n    this.router = express.Router();\n    ",
    "method-above": "this.init();\n    this.router = express.Router();\n    ",
    "made-elsewhere": "this.router = mk();\n    ",
}


@pytest.mark.parametrize("ctor", REFUSED.values(), ids=REFUSED.keys())
def test_a_refused_constructor(tmp_path, js_mode, ctor):
    cls = "function mk() {\n  return express.Router();\n}\n" + _class(ROUTES, ctor=ctor)
    found, _ = _scan(tmp_path, {"app.js": E + cls + "app.use(new R().router);\n"})
    assert "protected" not in found.values() and "/y" not in found


def test_an_app_from_a_parameter(tmp_path, js_mode):
    cls = "class S {\n  constructor(app) {\n    this.app = app;\n    this.app.get('/x', requireAuth, h);\n  }\n}\nnew S(app);\n"
    assert _routes(tmp_path, {"app.js": E + cls}) == {}


def test_a_guard_held_by_the_constructor_is_as_before(tmp_path, js_mode):
    cls = ("class R {\n  constructor() {\n    this.router = express.Router();\n    this.auth = expressjwt("
           "{ secret: 'k', algorithms: ['HS256'] });\n    this.router.get('/x', this.auth, h);\n  }\n}\n")
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new R().router);\n"}) == {"/x": "unknown"}


def test_koa(tmp_path, js_mode):
    code = ("const Koa = require('koa');\nconst Router = require('@koa/router');\n"
            "const requireAuth = require('koa-jwt')({ secret: 'k' });\n"
            ""
            "const h = (ctx) => { ctx.body = 1; };\n"
            "class S {\n  constructor() {\n    this.app = new Koa();\n    this.router = new Router();\n"
            "    this.router.get('/x', requireAuth, h);\n    this.router.get('/y', h);\n"
            "    this.app.use(this.router.routes());\n  }\n}\nnew S();\n")
    found, notes = _scan(tmp_path, {"app.js": code}, routes_koa)
    assert found == BOTH and notes == []


def test_hono(tmp_path, js_mode):
    code = ("import { Hono } from 'hono';\nimport { jwt } from 'hono/jwt';\n"
            "const requireAuth = jwt({ secret: 'k' });\n"
            ""
            "class S {\n  app: Hono;\n  constructor() {\n    this.app = new Hono();\n"
            "    this.app.get('/x', requireAuth, (c) => c.text('x'));\n"
            "    this.app.get('/y', (c) => c.text('y'));\n  }\n}\nexport default new S().app;\n")
    found, notes = _scan(tmp_path, {"app.ts": code}, routes_hono)
    assert found == BOTH and notes == []


def test_fastify(tmp_path, js_mode):
    # Fastify has its own reading of classes: the route is listed, and nothing around it is claimed
    code = ("const Fastify = require('fastify');\n"
            "class S {\n  constructor() {\n    this.app = Fastify();\n    this.app.get('/y', async () => 1);\n  }\n}\n"
            "new S().app.listen({ port: 1 });\n")
    assert _routes(tmp_path, {"app.js": code}, routes_fastify) == {"/y": "unknown"}


# -- aimed at a wrong `protected`: the guarded route of the constructor must not be read --------------

GUARDED = "this.router.use(requireAuth);\n    this.router.get('/x', h);\n"
HOSTILE = {
    # (members after the constructor, code after the class)
    "method-writes": ("reset() {\n    this.router = express.Router();\n  }", ""),
    "method-deletes": ("reset() {\n    delete this.router;\n  }", ""),
    "method-logical": ("reset() {\n    this.router ||= express.Router();\n  }", ""),
    "method-destructures": ("reset(o) {\n    [this.router] = o;\n  }", ""),
    "method-object-pattern": ("reset(o) {\n    ({ a: this.router } = o);\n  }", ""),
    "method-for-of": ("reset(o) {\n    for (this.router of o) {}\n  }", ""),
    "computed-write": ("set(k, v) {\n    this[k] = v;\n  }", ""),
    "string-write": ("set(v) {\n    this['router'] = v;\n  }", ""),
    "assign-all": ("set(o) {\n    Object.assign(this, o);\n  }", ""),
    "define": ("set(v) {\n    Object.defineProperty(this, 'router', { value: v });\n  }", ""),
    "self": ("set(v) {\n    const self = this;\n    self.router = v;\n  }", ""),
    "handed-on": ("set() {\n    patch(this);\n  }", ""),
    "nested-function": ("set(v) {\n    (function () { this.router = v; }).call(this);\n  }", ""),
    "getter": ("get router() {\n    return express.Router();\n  }", ""),
    "setter": ("set router(v) {}", ""),
    "method-of-the-name": ("router() {}", ""),
    "static-of-the-name": ("static router = 1;", ""),
    "field-of-the-name": ("router = express.Router();", ""),
    "field-uses": ("x = this.router;", ""),
    "field-calls": ("x = this.peek();\n  peek() {\n    return this.router;\n  }", ""),
    "field-arrow-calls": ("x = (() => this.router)();", ""),
    "outside-inline": ("", "new R().router = express.Router();\n"),
    "outside-held": ("", "const u = new R();\nu.router = express.Router();\n"),
    "outside-alias": ("", "const u = new R();\nconst v = u;\nv.router = express.Router();\n"),
    "outside-handed": ("", "const u = new R();\npatch(u);\n"),
    "outside-assign": ("", "const u = new R();\nObject.assign(u, { router: express.Router() });\n"),
    "outside-prototype": ("", "R.prototype.router = express.Router();\n"),
    "outside-class": ("", "patch(R);\n"),
    "subclass-writes": ("", "class S extends R {\n  reset() {\n    this.router = express.Router();\n  }\n}\n"),
    "subclass-method": ("", "class S extends R {\n  router() {}\n}\n"),
    "subclass-getter": ("", "class S extends R {\n  get router() { return 1; }\n}\n"),
    "subclass-computed": ("", "class S extends R {\n  set(k) {\n    this[k] = 1;\n  }\n}\n"),
}


@pytest.mark.parametrize("member, after", HOSTILE.values(), ids=HOSTILE.keys())
def test_a_name_that_may_hold_something_else(tmp_path, js_mode, member, after):
    cls = _class(GUARDED + "  }\n  " + member + "\n")
    use = after + "app.use('/', new R().router);\n"
    assert _routes(tmp_path, {"app.js": E + cls + use}) == {}


HOSTILE_CTOR = {
    # (what stands before the constructor, its parameters, its code up to the assignment)
    "parameter-default": ("class R {", "a = this.router", ""),
    "arrow-above": ("class R {", "", "this.f = () => this.router;\n    this.f();\n    "),
    "function-above": ("class R {", "", "this.f = function () { return this.router; };\n    this.f();\n    "),
    "two-methods-above": ("class R {\n  a() { this.b(); }\n  b() { this.router.use(h); }", "", "this.a();\n    "),
    "getter-above": ("class R {\n  get a() { return this.router; }", "", "const x = this.a;\n    "),
    "computed-read-above": ("class R {\n  a() {}", "", "this[process.env.M]();\n    "),
    "super-above": ("class R {\n  a() { this.router.use(h); }", "", "R.prototype.a.call(this);\n    "),
    "return-in-switch": ("class R {", "", "switch (process.env.A) { case 'a': return; }\n    "),
    "decorated": ("@dec\nclass R {", "", ""),
    "parameter-property": ("class R {", "private router: any", ""),
}


@pytest.mark.parametrize("head, params, before", HOSTILE_CTOR.values(), ids=HOSTILE_CTOR.keys())
def test_a_constructor_that_may_use_it_first(tmp_path, js_mode, head, params, before):
    cls = (f"{head}\n  constructor({params}) {{\n    {before}this.router = express.Router();\n    "
           + GUARDED + "  }\n}\n")
    assert _routes(tmp_path, {"app.ts": TS + cls + "app.use(new R().router);\n"}) == {}


@pytest.mark.parametrize("cls", [
    "class B {\n  constructor() {\n    this.setup();\n  }\n  setup() {}\n}\n"
    "class R extends B {\n  constructor() {\n    super();\n    this.router = express.Router();\n    " + GUARDED
    + "  }\n  setup() {\n    this.router.use(h);\n  }\n}\n",
    "class B {\n  constructor() {\n    this.router.use(h);\n  }\n}\n"
    "class R extends B {\n  constructor() {\n    super();\n    this.router = express.Router();\n    " + GUARDED
    + "  }\n}\n",
    "class B {\n  x = this.router;\n}\n"
    "class R extends B {\n  constructor() {\n    super();\n    this.router = express.Router();\n    " + GUARDED
    + "  }\n}\n",
    "class B {\n  constructor() {\n    return {};\n  }\n}\n"
    "class R extends B {\n  constructor() {\n    super();\n    this.router = express.Router();\n    " + GUARDED
    + "  }\n}\n",
    "class R extends lib.Base {\n  constructor() {\n    super();\n    this.router = express.Router();\n    " + GUARDED
    + "  }\n}\n",
], ids=["overridden-from-base", "base-constructor", "base-field", "base-returns", "library-base"])
def test_a_base_that_may_use_it_first(tmp_path, js_mode, cls):
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new R().router);\n"}) == {}


@pytest.mark.parametrize("value", [
    "mk()", "cond ? express.Router() : other", "express.Router() || other", "other || express.Router()",
    "express.Router().use(h)", "pool[0]", "new Thing()",
])
def test_a_value_that_is_not_a_creation(tmp_path, js_mode, value):
    cls = "function mk() {\n  return express.Router();\n}\n" + _class(GUARDED + "  }\n",
                                                                    ctor=f"this.router = {value};\n    ")
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new R().router);\n"}) == {}


@pytest.mark.parametrize("cls, use", [
    # a method that another instance does not call
    (_class("this.router.get('/x', h);\n  }\n  lock() {\n    this.router.use(requireAuth);\n  }\n"),
     "const a = new R();\nconst b = new R();\na.lock();\napp.use('/a', a.router);\napp.use('/b', b.router);\n"),
    # a guard of the subclass's constructor, on routes of the base
    (_class("this.router.get('/x', h);\n  }\n")
     + "class S extends R {\n  constructor() {\n    super();\n    this.router.use(requireAuth);\n  }\n}\n",
     "app.use(new S().router);\n"),
    # the guard method is replaced by the subclass
    (_class("this.lock();\n    this.add();\n  }\n  lock() {\n    this.router.use(requireAuth);\n  }\n"
            "  add() {\n    this.router.get('/x', h);\n  }\n") + "class S extends R {\n  lock() {}\n}\n",
     "app.use(new S().router);\n"),
    # the guard stands after the mount of the app
    (_class("this.router.get('/x', h);\n  }\n"), "app.use(new R().router);\napp.use(requireAuth);\n"),
    # an early return before the guard
    (_class("if (process.env.A) {\n      this.router.get('/x', h);\n      return;\n    }\n"
            "    this.router.use(requireAuth);\n  }\n"), "app.use(new R().router);\n"),
], ids=["other-instance", "subclass-guard", "overridden-guard", "after-mount", "route-before-return"])
def test_a_guard_that_does_not_surely_run(tmp_path, js_mode, cls, use):
    found = _routes(tmp_path, {"app.js": E + cls + use})
    assert found and "protected" not in found.values()


# -- many routes in one class --------------------------------------------------------------------------

@pytest.mark.parametrize("form", ["field", "constructor"])
def test_many_routes_in_one_class_are_read_quickly(tmp_path, js_mode, form):
    routes = "".join(f"    this.router.get('/r{i}', h);\n" for i in range(3000))
    if form == "field":
        cls = "class R {\n  router = express.Router();\n  constructor() { this.init(); }\n  init() {\n" + routes + "  }\n}\n"
    else:
        cls = "class R {\n  constructor() {\n    this.router = express.Router();\n" + routes + "  }\n}\n"
    (tmp_path / "app.js").write_text(E + cls + "app.use(new R().router);\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(PKG, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    start = time.perf_counter()
    found, _ = routes_express.discover(model)
    assert time.perf_counter() - start < 5 and len(found) == 3000


# -- `this` in an arrow function ------------------------------------------------------------------------

def _server(body, members="", after="new S();\n", ctor="this.app = express();\n    this.r = express.Router();\n    "):
    return (E.replace("const app = express();\n", "") + "class S {\n  constructor() {\n    " + ctor + body
            + "\n  }\n  " + members + "\n}\n" + after)


MOUNTED = "\n    this.app.use(this.r);"


@pytest.mark.parametrize("body, members, expected", [
    ("this.r.get('/x', requireAuth, h);\n    paths.forEach(p => this.r.get(p, h));" + MOUNTED, "",
     {"/x": "protected", "/<dynamic>": "open"}),
    ("[1].forEach(() => this.r.get('/y', h));" + MOUNTED, "", {"/y": "open"}),
    ("this.go();" + MOUNTED, "go() {\n    db().then(() => [1].forEach(() => this.r.get('/y', h)));\n  }",
     {"/y": "open"}),
], ids=["forEach-path", "constructor", "nested-arrows"])
def test_a_route_in_an_arrow_function(tmp_path, js_mode, body, members, expected):
    assert _routes(tmp_path, {"app.js": _server(body, members)}) == expected


@pytest.mark.parametrize("router", ["router = express.Router();\n  constructor() {",
                                    "constructor() {\n    this.router = express.Router();"],
                         ids=["field", "constructor"])
def test_an_arrow_function_reads_field_and_constructor_alike(tmp_path, js_mode, router):
    cls = f"class R {{\n  {router}\n    [1].forEach(() => this.router.get('/y', h));\n  }}\n}}\n"
    assert _routes(tmp_path, {"app.js": E + cls + "app.use(new R().router);\n"}) == {"/y": "open"}


def test_a_mount_in_an_arrow_function_gives_the_prefix(tmp_path, js_mode):
    users = ("const express = require('express');\nconst users = express.Router();\n"
             "users.get('/open', (req, res) => 1);\nmodule.exports = users;\n")
    app = _server("db().then(() => {\n      this.app.use('/api', users);\n    });").replace(
        "class S {", "const users = require('./users');\nclass S {")
    assert _routes(tmp_path, {"app.js": app, "users.js": users}) == {"/api/open": "open"}


def test_a_second_mount_in_an_arrow_function_is_listed(tmp_path, js_mode):
    body = ("this.r.get('/open', h);\n    this.app.use('/admin', requireAuth, this.r);\n"
            "    [1].forEach(() => this.app.use('/v1', this.r));")
    assert _routes(tmp_path, {"app.js": _server(body)}) == {"/admin/open": "protected", "/v1/open": "open"}


# the same code on a router of the module (`ROUTER` is `r`) and of the constructor (`this.r`)
SHAPES = {
    "both-inside": "[1].forEach(() => {\n ROUTER.use(requireAuth);\n ROUTER.get('/x', h);\n });",
    "empty-list": "[].forEach(() => ROUTER.use(requireAuth));\n ROUTER.get('/x', h);",
    "unread-list": "list.forEach(() => ROUTER.use(requireAuth));\n ROUTER.get('/x', h);",
    "route-later": "ROUTER.use(requireAuth);\n db().then(() => ROUTER.get('/x', h));",
    "guard-later": "db().then(() => ROUTER.use(requireAuth));\n ROUTER.get('/x', h);",
    "many-times": "setInterval(() => ROUTER.use(requireAuth), 1);\n ROUTER.get('/x', h);",
    "never-called": "const f = () => ROUTER.use(requireAuth);\n ROUTER.get('/x', h);",
    "called": "const f = () => ROUTER.use(requireAuth);\n f();\n ROUTER.get('/x', h);",
    "called-after": "const f = () => ROUTER.use(requireAuth);\n ROUTER.get('/x', h);\n f();",
    "listener": "bus.on('x', () => ROUTER.use(requireAuth));\n ROUTER.get('/x', h);",
    "on-the-spot": "(() => ROUTER.use(requireAuth))();\n ROUTER.get('/x', h);",
    "after-route": "ROUTER.get('/x', h);\n [1].forEach(() => ROUTER.use(requireAuth));",
    "after-inside": "db().then(() => {\n ROUTER.get('/x', h);\n ROUTER.use(requireAuth);\n });",
    "condition-inside": "db().then(() => {\n if (a) ROUTER.use(requireAuth);\n ROUTER.get('/x', h);\n });",
    "route-called-late": "const f = () => ROUTER.get('/x', h);\n ROUTER.use(requireAuth);\n f();",
    "route-called-early": "const f = () => ROUTER.get('/x', h);\n f();\n ROUTER.use(requireAuth);",
    "route-level": "db().then(() => ROUTER.get('/x', requireAuth, h));",
}


@pytest.mark.parametrize("shape", SHAPES.values(), ids=SHAPES.keys())
def test_a_guard_in_an_arrow_function_is_no_stronger_than_on_a_module_router(tmp_path, js_mode, shape):
    plain = E + "const r = express.Router();\n " + shape.replace("ROUTER", "r") + "\napp.use(r);\n"
    module = _routes(tmp_path / "m", {"app.js": plain})
    ctor = _server(shape.replace("ROUTER", "this.r") + MOUNTED)
    held = _routes(tmp_path / "c", {"app.js": ctor})
    method = _server("this.go();" + MOUNTED, "go() {\n " + shape.replace("ROUTER", "this.r") + "\n }")
    for found in (held, _routes(tmp_path / "g", {"app.js": method})):
        assert set(found) == {"/x"} == set(module)
        assert found["/x"] in (module["/x"], "unknown")


@pytest.mark.parametrize("body", [
    "[1].forEach(function () { this.r.get('/y', h); });",
    "const o = { go() { [1].forEach(() => this.r.get('/y', h)); } };\n    o.go();",
    "const o = { go: function () { this.r.get('/y', h); } };\n    o.go();",
    "(function () { [1].forEach(() => this.r.get('/y', h)); })();",
    "class I { f = () => this.r.get('/y', h); }\n    new I().f();",
    "class I { static f = [1].map(() => this.r.get('/y', h)); }",
], ids=["function", "object-method", "object-function", "inside-function", "inner-field", "inner-static-field"])
def test_a_this_that_is_not_the_class(tmp_path, js_mode, body):
    assert _routes(tmp_path, {"app.js": _server(body + MOUNTED)}) == {}


@pytest.mark.parametrize("member", [
    "this.auth = requireAuth;", "this.auth = expressjwt({ secret: 'k', algorithms: ['HS256'] });",
], ids=["held", "made"])
def test_a_guard_read_from_this_in_an_arrow_function_stays_unread(tmp_path, js_mode, member):
    body = member + "\n    [1].forEach(() => this.r.get('/x', this.auth, h));" + MOUNTED
    assert _routes(tmp_path, {"app.js": _server(body)}) == {"/x": "unknown"}


# -- two functions on one line -------------------------------------------------------------------------

LOCKING = ("class R {\n  constructor() {\n    this.router = express.Router();\n  }\n"
           "  add() {\n    this.router.get('/x', h);\n  }\n  lock() {\n    this.router.use(requireAuth);\n  }\n}\n"
           "const u = new R();\n")
FUNCTIONS = ("const r = express.Router();\nfunction add() {\n  r.get('/x', h);\n}\n"
             "function lock() {\n  r.use(requireAuth);\n}\n")


@pytest.mark.parametrize("code", [
    LOCKING + "u.add(); u.lock();\napp.use(u.router);\n",
    LOCKING + "u.lock(); u.add();\napp.use(u.router);\n",
    FUNCTIONS + "add(); lock();\napp.use(r);\n",
    FUNCTIONS + "r.use(requireAuth); add();\napp.use(r);\n",
], ids=["route-first", "guard-first", "functions", "module-and-function"])
def test_two_functions_on_one_line_have_no_order(tmp_path, js_mode, code):
    assert _routes(tmp_path, {"app.js": E + code}) == {"/x": "unknown"}


@pytest.mark.parametrize("line, state", [
    ("r.use(requireAuth); r.get('/x', h);", "protected"), ("r.get('/x', h); r.use(requireAuth);", "open"),
], ids=["before", "after"])
def test_one_function_on_one_line_keeps_its_order(tmp_path, js_mode, line, state):
    code = E + "const r = express.Router();\n" + line + "\napp.use(r);\n"
    assert _routes(tmp_path, {"app.js": code}) == {"/x": state}


KOA_COPY = ("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst jwt = require('koa-jwt');\n"
            "const guard = jwt({ secret: 'k' });\nconst h = ctx => { ctx.body = 1; };\nconst app = new Koa();\n"
            "const p = new Router();\nconst r = new Router();\n%s\nr.get('/x', h);\n"
            "function copy() {\n  p.use(r.routes());\n}\n%s\n"
            "app.use(p.routes());\napp.listen(1);\n")
ON_C, ON_R = "p.use('/c', guard);", "r.use(guard);"
PRE = "function pre() {\n  r.prefix('/c');\n}\n"


@pytest.mark.parametrize("guard, order, path, state", [
    (ON_C, "copy(); r.prefix('/c');", "/c/x", "unknown"), (ON_C, PRE + "copy(); pre();", "/c/x", "unknown"),
    (ON_C, PRE + "copy();\npre();", "/c/x", "unknown"),
    (ON_C, PRE + "pre();\ncopy();", "/c/x", "protected"),
    (ON_R, "copy(); r.get('/late', h);", "/late", "unknown"),
], ids=["prefix", "two-functions", "two-lines", "right-order", "late-route"])
def test_a_koa_copy_and_a_change_on_one_line_have_no_order(tmp_path, js_mode, guard, order, path, state):
    assert _routes(tmp_path, {"app.js": KOA_COPY % (guard, order)}, routes_koa)[path] == state
