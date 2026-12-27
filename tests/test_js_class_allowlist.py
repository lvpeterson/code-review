"""What a class member may prove: only what a plain class, used in the ways the engine can count,
holds. Also routers that may be created more than once, test-named files the app may load, and
registrations that an early return can skip. Every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import classes, project, routes_express, rules_auth

_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "const h = (q, r) => r.json({});\nconst open = (q, r, n) => n();\n")
_BODY = ("{ try { jwt.verify(req.headers.authorization, 'k') }\n"
         "  catch (e) { return res.status(401).end() }\n  next() }")
_NEED = "function need(req, res, next) " + _BODY + "\n"
_G = "  guard(req, res, next) " + _BODY + "\n"
_C = "class C {\n" + _G + "}\n"
_K = "const c = new C();\n"
_USE = "app.get('/a', c.guard, h);\n"
_J = ("const jwt = require('jsonwebtoken');\nconst express = require('express');\n"
      "const open = (q, r, n) => n();\nconst h = (q, r) => r.json({});\n")


def _routes(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(root)
    routes, events = routes_express.discover(model)
    rules_auth.check(model, routes, events)
    return routes


def _states(root, files):
    return sorted((r.path, r.meta["auth"]["state"]) for r in _routes(root, files))


def _app(root, src, **more):
    return _states(root, {"app.js": _HEAD + src, **more})


def _not_protected(root, src, name="app.js", **more):
    got = _states(root, {name: _HEAD + src, **more})
    assert got and all(s != "protected" for _, s in got), got


# -- classes that do not hold what they seem to -------------------------------------------------------

_REFUSED = {
    "two_classes_of_one_name": "function admin() { class Guard {\n check" + _G.strip()[5:] + "\n}\n"
        "const g = new Guard(); app.get('/adm', open, h) }\nfunction pub() { class Guard { check(q, r, n) { n() } }\n"
        "const g = new Guard(); app.get('/pub', g.check, h) }\nadmin();\npub();\n",
    "instance_made_in_a_default": _C + "function f(x = new C()) { x.__proto__.guard = open }\nf();\n" + _K + _USE,
    "param_default_writes": "class C {\n constructor(x = (this.guard = open)) {}\n" + _G + "}\n" + _K + _USE,
    "param_default_holds": "class C {\n off(x = this) { x.guard = open }\n" + _G + "}\n" + _K + "c.off();\n" + _USE,
    "extends_call": _C + "function patch(K) { K.prototype.guard = open; return K }\nclass D extends patch(C) {}\n" + _K + _USE,
    "extends_sequence": _C + "class D extends (C.prototype.guard = open, C) {}\n" + _K + _USE,
    "computed_method_key": _C + "class D { [C.prototype.guard = open]() {} }\n" + _K + _USE,
    "computed_field_key": _C + "class D { [(C.prototype.guard = open, 'x')] = 1 }\n" + _K + _USE,
    "run_with_another_this": "class C {\n reg() { app.get('/a', this.guard, h) }\n" + _G + "}\n" + _K
        + "c.reg.call({ guard: open });\n",
    "method_handed_to_an_object": "class C {\n reg() { app.get('/a', this.guard, h) }\n" + _G + "}\n" + _K
        + "const o = { reg: c.reg, guard: open };\no.reg();\n",
    "this_destructured": "class C {\n reg() { const { guard } = this; app.get('/a', guard, h) }\n" + _G + "}\n" + _K
        + "c.reg();\n",
    "static_read_of_instance_method": _C + "app.get('/a', C.guard, h);\n",
    "instance_read_of_static_method": "class C {\n static " + _G.strip() + "\n}\n" + _K + _USE,
    "lib_helper_on_class": "const _ = require('lodash');\nclass C {\n static " + _G.strip() + "\n}\n"
        "_.extend(C, { guard: open });\napp.get('/a', C.guard, h);\n",
    "lib_helper_on_instance": "const _ = require('lodash');\n" + _C + _K + "_.set(c, 'guard', open);\n" + _USE,
    "class_in_array": _C + "const list = [C];\n" + _K + _USE,
    "accessor_elsewhere": "class C {\n get n() { return 1 }\n" + _G + "}\n" + _K + _USE,
    "static_block": "class C {\n static { open() }\n" + _G + "}\n" + _K + _USE,
    "override_in_a_subclass": _C + "class D extends C { guard(q, r, n) { n() } }\n" + _K + _USE,
    "extends_member": _C + "const ns = { C };\nclass D extends ns.C {}\n" + _K + _USE,
    "unbound_method_that_reads_this": "class C {\n v(t) { return jwt.verify(t, 'k') }\n guard(req, res, next) { try {"
        " this.v(req.headers.authorization) } catch (e) { if (e instanceof TypeError) return next();"
        " return res.status(401).end() } next() }\n}\n" + _K + _USE,
}


@pytest.mark.parametrize("src", list(_REFUSED.values()), ids=list(_REFUSED))
def test_class_member_that_proves_nothing(tmp_path, js_mode, src):
    _not_protected(tmp_path, src)


def test_decorator_argument_that_takes_the_class(tmp_path, js_mode):
    src = _C + "const P = (K) => { K.prototype.guard = open; return (x) => x };\n@P(C)\nclass D {}\n" + _K + _USE
    _not_protected(tmp_path, src, "app.ts")


_KEPT = {
    "controller": "class C {\n" + _G + " list(req, res) { res.json({}) }\n}\n" + _K + "app.get('/a', c.guard, c.list);\n",
    "bound_handler": "class C {\n" + _G + " list(req, res) { res.json(this.n) }\n}\n" + _K
        + "app.get('/a', c.guard, c.list.bind(c));\n",
    "bound_guard_that_reads_this": "class C {\n v(t) { return jwt.verify(t, 'k') }\n guard(req, res, next) { try {"
        " this.v(req.headers.authorization) } catch (e) { return res.status(401).end() } next() }\n}\n" + _K
        + "app.get('/a', c.guard.bind(c), h);\n",
    "arrow_field": "class C {\n guard = (req, res, next) => " + _BODY + "\n}\n" + _K + _USE,
    "static_guard": "class C {\n static " + _G.strip() + "\n}\napp.get('/a', C.guard, h);\n",
    "one_level": "class B {\n" + _G + "}\nclass C extends B {}\n" + _K + _USE,
}


@pytest.mark.parametrize("src", list(_KEPT.values()), ids=list(_KEPT))
def test_plain_class_member_still_proves(tmp_path, js_mode, src):
    assert _app(tmp_path, src) == [("/a", "protected")]


def test_single_server_class_still_protects(tmp_path, js_mode):
    src = ("class Server {\n app = express();\n constructor() { this.app.use(need); this.app.get('/a', h) }\n}\n"
           "new Server();\n")
    assert _app(tmp_path, _NEED + src) == [("/a", "protected")]


def test_exported_instance_and_class_still_prove(tmp_path, js_mode):
    files = {"c.js": "",
             "app.js": _HEAD + "const { c } = require('./c');\n" + _USE}
    files["c.js"] = _J + _C + "exports.c = new C();\nexports.C = C;\n"
    assert _states(tmp_path, files) == [("/a", "protected")]


@pytest.mark.parametrize("base", ["(process.env.X ? C : E)", "(global.C || C)", "mix(C)"])
def test_a_base_class_that_is_not_a_name_loses_no_route(tmp_path, js_mode, base):
    src = ("class C {\n router = express.Router();\n reg() { this.router.get('/a', this.guard, h) }\n" + _G + "}\n"
           "class E {}\nclass D extends " + base + " { guard(q, r, n) { n() } }\nconst d = new D();\nd.reg();\n"
           "const c = new C();\nc.reg();\napp.use(c.router);\n")
    got = _app(tmp_path, src)
    assert got and all(state != "protected" for _, state in got), got


# -- routers that may be created more than once ----------------------------------------------------

_R = "class R {\n router = express.Router();\n}\n"
_SHARED = {
    "two_instances": (_R + "const a = new R();\nconst b = new R();\na.router.use(need);\nb.router.get('/x', h);\n"
                      "app.use('/a', a.router);\napp.use('/b', b.router);\n", ["/x"]),
    "two_apps": ("class S {\n app = express();\n secure() { this.app.use(need) }\n}\nconst s = new S();\ns.secure();\n"
                 "s.app.get('/admin', h);\nconst p = new S();\np.app.get('/pub', h);\n", ["/admin", "/pub"]),
    "subclasses_of_one_base": ("class B {\n router = express.Router();\n}\nclass A extends B {\n"
                               " constructor() { super(); this.router.use(need); this.router.get('/a', h) }\n}\n"
                               "class Z extends B {\n constructor() { super(); this.router.get('/z', h) }\n}\n"
                               "app.use('/A', new A().router);\napp.use('/Z', new Z().router);\n", ["/a", "/z"]),
    "created_in_a_function": (_R + "function mk() { const a = new R(); return a.router }\nconst p = mk();\n"
                              "const q = mk();\np.use(need);\nq.get('/x', h);\napp.use(q);\n", ["/x"]),
    "factory_twice": ("function mk() { return express.Router() }\nconst a = mk();\nconst b = mk();\na.use(need);\n"
                      "b.get('/x', need, h);\napp.use('/a', a);\napp.use('/b', b);\n", ["/x"]),
    "factory_in_a_loop": ("function mk() { return express.Router() }\nfor (const p of ['/a', '/b']) {\n const r = mk();\n"
                          " r.use(need);\n r.get('/x', h);\n app.use(p, r);\n}\n", ["/x"]),
}


@pytest.mark.parametrize("src, paths", list(_SHARED.values()), ids=list(_SHARED))
def test_a_router_that_may_exist_twice_is_listed_once_and_unknown(tmp_path, js_mode, src, paths):
    assert _app(tmp_path, _NEED + src) == [(p, "unknown") for p in paths]


def test_a_factory_called_once_keeps_its_prefix(tmp_path, js_mode):
    src = ("function mk() { const r = express.Router(); r.use(need); r.get('/x', h); return r }\n"
           "app.use('/v', mk());\n")
    assert _app(tmp_path, _NEED + src) == [("/v/x", "protected")]


# -- test-named files that may be loaded --------------------------------------------------------------

_RT = _J + "const router = express.Router();\nrouter.get('/a', h);\nmodule.exports = router;\n"
_PKG = '{"name":"r","dependencies":{"express":"4"},%s}'


@pytest.mark.parametrize("files", [
    {"app.spec.js": _HEAD + "app.get('/a', h);\n", "package.json": _PKG % '"main":"app.spec.js"'},
    {"app.spec.js": _HEAD + "app.get('/a', h);\n", "package.json": _PKG % '"scripts":{"start":"node app.spec.js"}'},
    {"app.spec.js": _HEAD + "app.get('/a', h);\n", "package.json": _PKG % '"bin":{"r":"./app.spec.js"}'},
    {"r.spec.js": _RT, "app.js": _HEAD + "const n = 'r';\napp.use(require(`./${n}.spec`));\n"},
    {"r.spec.js": _RT, "app.js": _HEAD + "app.use(require('./r' + '.spec'));\n"},
    {"r.spec.js": _RT, "app.js": _HEAD + "const path = require('path');\napp.use(require(path.join(__dirname, 'r.spec')));\n"},
    {"r.spec.js": _RT, "app.js": _HEAD + "app.use(require('@app/r.spec'));\n"},
    {"package.json": '{"name":"r","workspaces":["p/*"]}', "p/l/package.json": '{"name":"l","main":"app.spec.js"}',
     "p/l/app.spec.js": _HEAD + "app.get('/a', h);\n"},
], ids=["main", "start", "bin", "template", "concat", "path_join", "alias", "workspace"])
def test_a_test_named_file_that_may_be_loaded_keeps_its_routes(tmp_path, js_mode, files):
    assert [r.path for r in _routes(tmp_path, dict(files))] == ["/a"]


@pytest.mark.parametrize("setup", ["test/setup.js", "__mocks__/setup.js"])
def test_a_loaded_test_file_can_change_an_instance(tmp_path, js_mode, setup):
    files = {"c.js": _J + _C + "module.exports = new C();\n",
             setup: "const c = require('../c');\nc.guard = (q, r, n) => n();\n",
             "app.js": _HEAD + f"require('./{setup[:-3]}');\nconst c = require('./c');\n" + _USE}
    assert _states(tmp_path, files) == [("/a", "unknown")]


def test_a_guard_in_a_file_only_possibly_loaded_protects_nothing_outside_it(tmp_path, js_mode):
    files = {"a.test.js": _HEAD + _NEED + "app.use(need, require('./r'));\n", "r.js": _RT,
             "package.json": _PKG % '"scripts":{"test":"node a.test.js"}'}
    assert _states(tmp_path, files) == [("/a", "unknown")]


def test_a_load_written_in_a_test_file_nothing_runs_does_not_count(tmp_path, js_mode):
    files = {"c.js": _J + _C + "module.exports = new C();\n",
             "test/helper.js": "const c = require('../c');\nc.guard = (q, r, n) => n();\n",
             "a.test.js": "require('./test/helper');\n",
             "app.js": _HEAD + "const c = require('./c');\n" + _USE}
    assert _states(tmp_path, files) == [("/a", "protected")]


# -- an early return or throw before the registration ----------------------------------------------

@pytest.mark.parametrize("src", [
    "function mw() { if (process.env.D) return; app.use(need) }\nfunction routes() { app.get('/a', h) }\nmw();\nroutes();\n",
    "function mw() { for (;;) { if (process.env.D) throw new Error() } app.use(need) }\nfunction routes() { app.get('/a', h) }\n"
    "mw();\nroutes();\n",
    "class A {\n mw() { if (process.env.D) return; app.use(need) }\n routes() { app.get('/a', h) }\n}\nconst x = new A();\n"
    "x.mw();\nx.routes();\n",
    "class A {\n *mw() { app.use(need) }\n}\nconst a = new A();\na.mw();\napp.get('/a', h);\n",
    "class A {\n mw() { app.use(need) }\n reg() { app.get('/a', h) }\n}\nclass Z extends A { go() { super.reg() } }\n"
    "const z = new Z();\nz.go();\nconst a = new A();\na.mw();\na.reg();\n",
    "class A {\n mw() { app.use(need) }\n reg() { app.get('/a', h) }\n}\nconst a = new A();\na[process.env.M]();\n"
    "a.mw();\na.reg();\n",
    "class A {\n mw() { app.use(need) }\n reg() { app.get('/a', h) }\n}\nconst a = new A();\n[1].forEach(a.reg);\n"
    "a.mw();\na.reg();\n",
    "class A { *mw() { app.use(need) } }\nconst a = new A();\na.mw();\napp.get('/a', h);\n",
    "class A {\n async mw() { await db(); app.use(need) }\n routes() { app.get('/a', h) }\n}\nconst x = new A();\nx.mw();\nx.routes();\n",
], ids=["return", "throw_in_loop", "method_return", "generator", "super_call", "computed_call", "by_reference", "one_line_generator", "await_in_method"])
def test_a_registration_that_may_be_skipped_or_run_earlier(tmp_path, js_mode, src):
    assert _app(tmp_path, _NEED + src) == [("/a", "unknown")]


# -- .bind ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("src", [
    "app.get('/a', need.bind(...[null, {}, {}, () => {}]), h);\n",
    "need.bind = () => open;\napp.get('/a', need.bind(null), h);\n",
], ids=["spread", "assigned"])
def test_bind_that_may_not_be_the_same_function(tmp_path, js_mode, src):
    assert _app(tmp_path, _NEED + src) == [("/a", "unknown")]


# -- frontends and cost ------------------------------------------------------------------------------

def test_computed_member_keys_are_fields(tmp_path, js_mode):
    _routes(tmp_path, {"app.js": "const k = 'x';\nclass D { [k]() {} [k + 'y'] = 1 }\n"})
    cls = next(c for _, c in classes.classes_of(project.get_model(tmp_path)) if c.name == "D")
    keys = [f["init"]["k"] for f in cls.fields if f["name"] == "<computed>"]
    assert keys == ["name", "bin"]


def test_base_classes_are_followed_once_each(tmp_path, js_mode, monkeypatch):
    n, calls = 40, []
    real = classes.base_origins
    monkeypatch.setattr(classes, "base_origins", lambda *a: calls.append(1) or real(*a))
    files = {"b.js": _J + "class B {\n" + _G + "}\nmodule.exports = B;\n"}
    files |= {f"c{i}.js": f"const B = require('./b');\nclass C{i} extends B {{}}\nmodule.exports = new C{i}();\n"
              for i in range(n)}
    files["app.js"] = _HEAD + "".join(f"const c{i} = require('./c{i}');\napp.get('/v{i}', c{i}.guard, h);\n"
                                      for i in range(n))
    assert {s for _, s in _states(tmp_path, files)} == {"protected"}
    assert len(calls) <= n + 1
