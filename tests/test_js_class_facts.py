"""What the frontends say about class members, routers that are created more than once, and test
files the app may load. Every test that reads source runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import classes, project, routes_express, rules_auth

_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "const h = (q, r) => r.json({});\nconst open = (q, r, n) => n();\n")
_BODY = ("{ try { jwt.verify(req.headers.authorization, 'k') }\n"
         "  catch (e) { return res.status(401).end() }\n  next() }")
_NEED = "function need(req, res, next) " + _BODY + "\n"
_G = "  guard(req, res, next) " + _BODY + "\n"
_K = "const c = new C();\n"
_USE = "app.get('/a', c.guard, h);\n"
_P = "class P {\n  guard(req, res, next) { next() }\n}\n"
_MK = "function mk() { return express.Router() }\n"
_PKG = '{"name":"r","dependencies":{"express":"4"}%s}'


def _write(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _scan(root: Path, files: dict, edit=None):
    _write(root, {"package.json": _PKG % "", **files})
    model = project.get_model(root)
    if edit:
        edit(model)
    routes, events = routes_express.discover(model)
    rules_auth.check(model, routes, events)
    return model, sorted((r.path, r.meta["auth"]["state"]) for r in routes)


def _states(root, src, name="app.js", **more):
    return _scan(root, {name: _HEAD + _NEED + src, **more})[1]


def _not_protected(root, src, name="app.js", **more):
    got = _states(root, src, name, **more)
    assert got and all(s != "protected" for _, s in got), got


# -- member modifiers come from the frontends -----------------------------------------------------

_STATIC_SPELLINGS = {
    "comment": "static /* x */ guard = need;",
    "line_comment": "static // x\n  guard = need;",
    "newline": "static\n  guard = need;",
    "tight": "static/**/guard = need;",
    "after_comment": "/* z */ static guard = need;",
    "after_field": "x = 1; static guard = need;",
    "after_method": "m() {} static guard = need;",
    "quoted": "static 'guard' = need;",
    "escaped": "static gu\\u0061rd = need;",
    "computed": "static [`guard`] = need;",
}


@pytest.mark.parametrize("name", sorted(_STATIC_SPELLINGS))
def test_a_static_field_is_not_an_instance_member(tmp_path, js_mode, name):
    _not_protected(tmp_path, _P + "class C extends P {\n  " + _STATIC_SPELLINGS[name] + "\n}\n" + _K + _USE)


@pytest.mark.parametrize("name", ["comment", "tight", "after_field", "quoted"])
def test_a_static_field_read_from_the_class(tmp_path, js_mode, name):
    src = "class C {\n  " + _STATIC_SPELLINGS[name] + "\n}\napp.get('/a', C.guard, h);\n"
    assert _states(tmp_path, src) == [("/a", "protected")]


@pytest.mark.parametrize("name,member", [
    ("newline", "get\n  guard() { return open }"),
    ("block_comment", "get /* a\n b */ guard() { return open }"),
    ("line_comment", "get // c\n  guard() { return open }"),
    ("comment_in_head", "get guard /*(*/ () { return open }"),
    ("quoted", "get 'guard'() { return open }"),
    ("escaped", "get gu\\u0061rd() { return open }"),
])
def test_an_accessor_is_not_the_base_method(tmp_path, js_mode, name, member):
    _not_protected(tmp_path, "class P {\n" + _G + "}\nclass C extends P {\n  " + member + "\n}\n" + _K + _USE)


def test_an_accessor_keyword_refuses_the_class(tmp_path, js_mode):
    src = "class C {\n  accessor zz = 1;\n" + _G + "}\n" + _K + _USE
    _not_protected(tmp_path, src, "app.ts")


@pytest.mark.parametrize("flag", ["static", "accessor", "computed"])
def test_a_member_whose_modifiers_are_not_told_refuses_the_class(tmp_path, js_mode, flag):
    def drop(model):
        f = model.ir["app.js"]
        setattr(f.function(f.classes[0].methods[0]), flag, None)

    src = "class C {\n" + _G + "}\n" + _K + _USE
    assert _scan(tmp_path, {"app.js": _HEAD + _NEED + src}, drop)[1] != [("/a", "protected")]


def test_member_facts(tmp_path, js_mode):
    src = ("class C {\n  static a = 1;\n  b() {}\n  static *c() {}\n  get d() { return 1 }\n  ['e']() {}\n"
           "  static {}\n  f = () => 1;\n}\nnew C();\n")
    model = _scan(tmp_path, {"app.js": src})[0]
    f = model.ir["app.js"]
    c = f.classes[0]
    assert c.static_block is True
    by_name = {x["name"]: x for x in c.fields}
    assert (by_name["a"]["static"], by_name["a"]["accessor"], by_name["a"]["computed"]) == (True, False, False)
    assert by_name["f"]["static"] is False
    methods = {m.name: m for m in (f.function(x) for x in c.methods)}
    assert (methods["b"].static, methods["b"].generator) == (False, False)
    assert (methods["c"].static, methods["c"].generator) == (True, True)
    assert methods["d"].accessor is True
    assert any(m.computed for m in methods.values())


@pytest.mark.parametrize("member", [
    "*\n  mw() { this.app.use(need) }",
    "* /*z*/ mw() { this.app.use(need) }",
    "async *\n  mw() { this.app.use(need) }",
    "*'mw'() { this.app.use(need) }",
    "mw = function\n * () { this.app.use(need) }",
])
def test_a_generator_does_not_run_when_called(tmp_path, js_mode, member):
    _not_protected(tmp_path, "class S {\n  app = express();\n  " + member + "\n  routes() { this.app.get('/a', h) }\n"
                             "}\nconst x = new S();\nx.mw();\nx.routes();\n")


def test_for_await_lets_the_caller_go_on(tmp_path, js_mode):
    _not_protected(tmp_path, "class S {\n  app = express();\n  async mw() {\n"
                             "    for await (const z of q()) { z() }\n    this.app.use(need);\n  }\n"
                             "  routes() { this.app.get('/a', h) }\n}\nconst x = new S();\nx.mw();\nx.routes();\n")


@pytest.mark.parametrize("member", [
    "constructor() { new.target.guard = open }",
    "constructor() { const T = new.target; T.guard = open }",
    "constructor() { if (process.env.DEV) new . /* a */ target.prototype.guard = open }",
    "x = () => new.target;",
    "m() { return function () { return new.target } }",
])
def test_new_target_refuses_the_class(tmp_path, js_mode, member):
    _not_protected(tmp_path, "class C {\n" + _G + "  " + member + "\n}\n" + _K + _USE)


# -- a router is created once ---------------------------------------------------------------------

_M = "class F {\n  mk() { return express.Router() }\n}\nconst f = new F();\n"
_TWO = "a.use(need);\nb.get('/x', h);\napp.use(b);\n"
_TWICE = {
    "two_fields": _MK + "class S {\n  pub = mk();\n  priv = mk();\n}\nconst s = new S();\ns.priv.use(need);\n"
        "s.pub.get('/x', h);\napp.use(s.pub);\n",
    "two_fields_ctor": _MK + "class S {\n  pub = mk();\n  priv = mk();\n"
        "  constructor() { this.priv.use(need); this.pub.get('/x', h); app.use(this.pub) }\n}\nnew S();\n",
    "ctor_assign": _MK + "class S {\n  constructor() { this.pub = mk(); this.priv = mk(); this.priv.use(need);"
        " this.pub.get('/x', h); app.use(this.pub) }\n}\nnew S();\n",
    "static_fields": _MK + "class S {\n  static pub = mk();\n  static priv = mk();\n}\nS.priv.use(need);\n"
        "S.pub.get('/x', h);\napp.use(S.pub);\n",
    "param_default": _MK + "const a = mk();\na.use(need);\nfunction reg(r = mk()) { r.get('/x', h); app.use(r) }\n"
        "reg();\n",
    "call": _MK + "const a = mk();\nconst b = mk.call(null);\n" + _TWO,
    "bind": _MK + "const a = mk();\nconst b = mk.bind(null)();\n" + _TWO,
    "comma": _MK + "const a = mk();\nconst b = (0, mk)();\n" + _TWO,
    "conditional_callee": _MK + "const a = mk();\nconst b = (process.env.X ? mk : mk)();\n" + _TWO,
    "alias": _MK + "const mk2 = mk;\nconst a = mk();\nconst b = mk2();\n" + _TWO,
    "shorthand": _MK + "const o = { mk };\nconst a = mk();\nconst b = o.mk();\n" + _TWO,
    "new": "function Mk() { return express.Router() }\nconst a = new Mk();\nconst b = new Mk();\n" + _TWO,
    "method_bind": _M + "const a = f.mk();\nconst b = f.mk.bind(f)();\n" + _TWO,
    "method_bound_variable": _M + "const g = f.mk.bind(f);\nconst a = g();\nconst b = g();\n" + _TWO,
    "method_call": _M + "const a = f.mk();\nconst b = f.mk.call(f);\n" + _TWO,
    "method_computed": _M + "const k = 'mk';\nconst a = f.mk();\nconst b = f[k]();\n" + _TWO,
    "method_in_fields": "class F {\n  mk() { return express.Router() }\n  a = this.mk();\n  b = this.mk();\n}\n"
        "const f = new F();\nf.a.use(need);\nf.b.get('/x', h);\napp.use(f.b);\n",
    "arrow_field": "class F {\n  mk = () => express.Router();\n  a = this.mk();\n  b = this.mk();\n}\n"
        "const f = new F();\nf.a.use(need);\nf.b.get('/x', h);\napp.use(f.b);\n",
    "static_arrow": "class F {\n  static mk = () => express.Router();\n}\nconst a = F.mk();\nconst b = F.mk();\n" + _TWO,
    "object_method_in_fields": "const o = { mk() { return express.Router() } };\nclass S {\n  a = o.mk();\n"
        "  b = o.mk();\n}\nconst s = new S();\ns.a.use(need);\ns.b.get('/x', h);\napp.use(s.b);\n",
    "arrow_in_method": "class F {\n  go() { const mk = () => express.Router(); const a = mk(); const b = mk();"
        " a.use(need); b.get('/x', h); app.use(b) }\n}\nnew F().go();\n",
    "factory_in_a_field": _MK + "class S {\n  r = mk();\n}\nconst s = new S();\ns.r.use(need);\ns.r.get('/x', h);\n"
        "app.use(s.r);\n",
    "factory_in_a_constructor": _MK + "class S {\n  constructor() { const r = mk(); r.use(need); r.get('/x', h);"
        " app.use(r) }\n}\nnew S();\n",
    "returned_function": "function make() { return () => express.Router() }\nconst mk = make();\nconst a = mk();\n"
        "const b = mk();\n" + _TWO,
    "extends": _MK + "const a = mk();\nclass Q extends mk().constructor {}\nconst b = mk();\n" + _TWO,
    "one_line_fields": "class S { a = express.Router(); b = express.Router() }\nconst s = new S();\ns.a.use(need);\n"
        "s.b.get('/x', h);\napp.use(s.b);\n",
    "one_line_variables": "const a = express.Router(), b = express.Router();\n" + _TWO,
}
# the second router is not resolved at all, so its routes are not listed
_UNLISTED = {"arrow_field", "call", "ctor_assign", "method_call", "method_computed", "method_in_fields", "new"}


@pytest.mark.parametrize("name", sorted(_TWICE))
def test_two_routers_are_not_one(tmp_path, js_mode, name):
    got = _states(tmp_path, _TWICE[name])
    assert bool(got) != (name in _UNLISTED) and all(s != "protected" for _, s in got), got


_CRUD = ("function crud(model) {\n  const r = express.Router();\n  r.get('/', h);\n  r.get('/:id', need, h);\n"
         "  return r;\n}\n")


def test_a_factory_used_twice_keeps_its_paths(tmp_path, js_mode):
    got = _states(tmp_path, _CRUD + "app.use('/users', crud('u'));\napp.use('/posts', need, crud('p'));\n")
    assert got == [("/posts", "protected"), ("/posts/:id", "protected"),
                   ("/users", "unprotected"), ("/users/:id", "protected")]


def test_a_factory_in_another_file_mounted_twice(tmp_path, js_mode):
    v = ("const express = require('express');\nconst h = (q, r) => r.json({});\n"
         "module.exports = () => { const r = express.Router(); r.get('/x', h); return r };\n")
    got = _states(tmp_path, "const mk = require('./v');\napp.use('/v1', mk());\napp.use('/v2', need, mk());\n",
                  **{"v.js": v})
    assert got == [("/v1/x", "unprotected"), ("/v2/x", "protected")]


def test_an_app_factory_called_twice(tmp_path, js_mode):
    a = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\n"
         "const h = (q, r) => r.json({});\n" + _NEED + "function createApp() {\n  const app = express();\n"
         "  app.locals.title = 'x';\n  app.use(need);\n  app.get('/a', h);\n  return app;\n}\n"
         "module.exports = createApp;\n")
    got = _scan(tmp_path, {"app.js": a, "server.js": "const createApp = require('./app');\ncreateApp().listen(1);\n",
                           "lambda.js": "const createApp = require('./app');\ncreateApp();\n"})[1]
    assert got == [("/a", "protected")]


def test_a_local_child_router_of_a_factory(tmp_path, js_mode):
    src = ("function mk() {\n  const r = express.Router();\n  const c = express.Router();\n  c.get('/y', h);\n"
           "  r.use(need);\n  r.use('/c', c);\n  return r;\n}\napp.use('/a', mk());\napp.use('/b', mk());\n")
    assert _states(tmp_path, src) == [("/a/c/y", "protected"), ("/b/c/y", "protected")]


def _factory(body, calls, params="g"):
    return "function mk(" + params + ") {\n  const r = express.Router();\n  " + body + "\n  return r;\n}\n" + calls


_AB = "app.use('/a', mk(need));\napp.use('/b', mk(open));\n"
# a mount that gets no guard must not be told it has one
_DEPENDS = {
    "handler_parameter": _factory("r.get('/x', g, h);", _AB),
    "use_parameter": _factory("r.use(g);\n  r.get('/x', h);", _AB),
    "use_if_parameter": _factory("if (g) r.use(g);\n  r.get('/x', h);", "app.use('/a', mk(need));\napp.use('/b', mk());\n"),
    "default": _factory("r.use(g);\n  r.get('/x', h);", "app.use('/a', mk());\napp.use('/b', mk(open));\n", "g = need"),
    "spread": _factory("r.use(g);\n  r.get('/x', h);", "app.use('/a', mk());\napp.use('/b', mk(...[open]));\n", "g = need"),
    "option": _factory("if (g.auth) r.use(need);\n  r.get('/x', h);", "app.use('/a', mk({ auth: true }));\napp.use('/b', mk({}));\n"),
    "outside_use": _factory("r.get('/x', h);", "const a = mk(), b = mk();\na.use(need);\nb.get('/y', h);\napp.use('/a', a);\napp.use('/b', b);\n"),
    "given_to_a_helper": _factory("r.get('/x', h);", "function s(z) { z.use(need) }\nconst a = mk(), b = mk();\ns(a);\nb.get('/y', h);\napp.use('/b', b);\n"),
    "given_to_a_helper_inside": "function s(z) { if (!z.n) { z.use(need) } }\n" + _factory("s(r);\n  r.get('/x', h);", _AB),
    "kept_outside": "let last;\n" + _factory("r.get('/x', h);\n  last = r;", "const a = mk();\nlast.use(need);\nconst b = mk();\napp.use('/b', b);\n"),
    "outer_state": "let R;\nfunction mk(g) {\n  R = express.Router();\n  if (g) R.use(need);\n  R.get('/x', h);\n  return R;\n}\n" + _AB,
    "path_from_parameter": _factory("r.use(g, need);\n  r.get('/a/x', h);\n  r.get('/b/x', h);", "app.use('/one', mk('/a'));\napp.use('/two', mk('/b'));\n"),
    "child_from_parameter": _factory("r.use(need);\n  r.use('/c', g);", "const x = express.Router();\nx.get('/y', h);\nconst z = express.Router();\nz.get('/z', h);\napp.use('/a', mk(x));\napp.use('/b', mk(z));\napp.use('/open', x);\n"),
    "mounted_on_a_parameter": "function mk(parent, g) {\n  const r = express.Router();\n  r.get('/x', h);\n  parent.use('/p', g, r);\n}\nconst p1 = express.Router(), p2 = express.Router();\nmk(p1, need);\nmk(p2, open);\napp.use('/a', p1);\napp.use('/b', p2);\n",
}


@pytest.mark.parametrize("name", sorted(_DEPENDS))
def test_a_guard_that_depends_on_the_call(tmp_path, js_mode, name):
    got = _states(tmp_path, _DEPENDS[name])
    open_ = [(p, s) for p, s in got if p not in ("/a/x", "/a/c/y", "/one/a/x", "/two/b/x")]
    assert got and all(s != "protected" for _, s in open_), got


def test_routes_without_their_path_are_noted_once(tmp_path, js_mode):
    src = _factory("r.get('/x', h);\n  r.get('/z', h);", "const a = mk(), b = mk();\na.use(need);\n"
                   "app.use('/a', a);\napp.use('/b', b);\n")
    model = _scan(tmp_path, {"app.js": _HEAD + _NEED + src})[0]
    notes = [n for n in model.notes if "used more than once" in n]
    assert notes == ["2 routes on a router used more than once are listed without their full path"]


# -- test-named files the app may load ------------------------------------------------------------

_CJ = _HEAD + _NEED + "class C {\n  guard = need;\n}\nmodule.exports = new C();\n"
_MU = "const c = require('../c');\nc.guard = (q, r, n) => n();\n"
_LOADS = {
    "require_alias": ("const rq = require;\nrq(process.env.Z);", ""),
    "module_require": ("module.require(process.env.Z);", ""),
    "create_require": ("const rq = require('module').createRequire(__filename);\nrq('./__mocks__/z');", ""),
    "imported_create_require": ("const { createRequire: cr } = require('module');\ncr(__filename)(process.env.Z);", ""),
    "class_field": ("class Q { x = require(process.env.Z) }\nnew Q();", ""),
    "parameter_default": ("function q(x = require(process.env.Z)) {}\nq();", ""),
    "literal_in_field": ("class Q { x = require('./__mocks__/z') }\nnew Q();", ""),
    "literal_in_default": ("function q(x = require('./__mocks__/z')) {}\nq();", ""),
    "literal_in_extends": ("class Q extends require('./__mocks__/z') {}", ""),
    "package_imports": ("require('#z');", ',"imports":{"#z":"./__mocks__/z.js"}'),
    "script_glob": ("", ',"scripts":{"start":"node -r ./__mocks__/*.js app.js"}'),
    "script_brace_glob": ("", ',"scripts":{"start":"node -r ./__mocks__/*.{js,cjs} app.js"}'),
    "nyc_glob": ("", ',"scripts":{"start":"nyc node ./__mocks__/*.js"}'),
    "c8_glob": ("", ',"scripts":{"start":"c8 node ./__mocks__/*.js"}'),
    "require_method": ("loader.require(process.env.Z);", ""),
    "require_main": ("require.main.require('./__mocks__/z');", ""),
    "require_main_computed": ("if (require.main === module) app.listen(1);\nrequire.main.require(process.env.Z);", ""),
    "require_main_kept": ("const m = require.main;\nm.require(process.env.Z);", ""),
    "require_main_chosen": ("const m = require.main || module;\nm['req' + 'uire'](process.env.Z);", ""),
    "require_main_member": ("require.main[process.env.K](process.env.Z);", ""),
    "internal_load": ("require('module')._load(process.env.Z);", ""),
    "literal_internal_load": ("require('module')._load('./__mocks__/z');", ""),
    "meta_glob": ("const m = import.meta.glob('./__mocks__/*.js', { eager: true });", ""),
    "require_dir": ("require('require-dir')('./__mocks__');", ""),
    "require_all": ("const all = require('require-all');\nall(__dirname + '/__mocks__');", ""),
    "require_directory": ("require('require-directory')(module, './__mocks__');", ""),
    "require_glob": ("require('require-glob').sync('./__mocks__/*.js');", ""),
}


def _loaded(root, line, pkg):
    return _scan(root, {"app.js": _HEAD + _NEED + line + "\nconst c = require('./c');\n" + _USE, "c.js": _CJ,
                        "__mocks__/z.js": _MU, "package.json": _PKG % pkg})[1]


@pytest.mark.parametrize("name", sorted(_LOADS))
def test_a_test_file_that_may_be_loaded_counts(tmp_path, js_mode, name):
    got = _loaded(tmp_path, *_LOADS[name])
    assert got != [("/a", "protected")], got


@pytest.mark.parametrize("line,pkg", [
    ("if (require.main === module) app.listen(1);", ""),
    ("if (module != require.main) app.listen(1);", ""),
    ("const root = require('path').dirname(require.main.filename);", ""),
    ("if (module === require.cache[__filename]) app.listen(1);", ""),
    ("", ',"scripts":{"test":"nyc mocha __mocks__/*.js","cover":"npx c8 --all -r=lcov mocha __mocks__/*.js"}'),
    ("const p = require.resolve('express');", ""),
    ("", ',"scripts":{"lint":"eslint **/*.js","format":"prettier --write \\"**/*.js\\"","test":"mocha __mocks__/*.js"}'),
])
def test_a_test_file_nothing_loads_does_not_count(tmp_path, js_mode, line, pkg):
    assert _loaded(tmp_path, line, pkg) == [("/a", "protected")]
