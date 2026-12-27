"""Class members: methods, fields, statics, `this`, and everything that leaves one unknown. Every test
runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import classes, project, routes_express, rules_auth

_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "const h = (q, r) => r.json({});\nconst open = (q, r, n) => n();\n")
_BODY = ("{ try { jwt.verify(req.headers.authorization, 'k') }\n"
         "  catch (e) { return res.status(401).end() }\n  next() }")
_GUARD = "  guard(req, res, next) " + _BODY + "\n"
_C = "class C {\n" + _GUARD + "  list(req, res) { res.json({ n: req.query.name }) }\n}\n"


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _routes(tmp_path, files):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    routes, events = routes_express.discover(model)
    rules_auth.check(model, routes, events)
    return {r.path: r for r in routes}


def _state(tmp_path, src, **more):
    return _routes(tmp_path, {"app.js": _HEAD + src, **more})["/a"].meta["auth"]["state"]


def _handler_line(route):
    return route.source_file, route.source_start_line


@pytest.mark.parametrize("handler", ["c.list", "c.list.bind(c)"])
def test_instance_method_handler_resolves(tmp_path, js_mode, handler):
    src = _HEAD + _C + f"const c = new C();\napp.get('/o', {handler});\napp.get('/a', c.guard, h);\n"
    got = _routes(tmp_path, {"app.js": src})
    assert _handler_line(got["/o"]) == ("app.js", src.splitlines().index("  list(req, res) { res.json({ n: req.query.name }) }") + 1)
    assert got["/o"].extra_param_names == ["name"]
    assert "handler_unresolved" not in got["/o"].meta
    assert got["/a"].meta["auth"]["state"] == "protected"


def test_static_and_inherited_methods_resolve(tmp_path, js_mode):
    files = {
        "base.js": "const jwt = require('jsonwebtoken');\nclass Base {\n" + _GUARD + "}\nmodule.exports = Base;\n",
        "app.js": _HEAD + "const Base = require('./base');\nclass Mid extends Base {}\nclass C extends Mid {\n"
                  "  static check(req, res, next) " + _BODY + "\n}\nconst c = new C();\n"
                  "app.get('/a', c.guard, h);\napp.get('/s', C.check, h);\n",
    }
    got = _routes(tmp_path, files)
    assert {p: r.meta["auth"]["state"] for p, r in got.items()} == {"/a": "protected", "/s": "protected"}
    model = project.get_model(tmp_path)
    rel, cls = next((r, c) for r, c in classes.classes_of(model) if c.name == "C")
    assert classes.method(model, rel, cls, "guard")[0] == "base.js"
    assert classes.method(model, rel, cls, "missing") is None
    assert [o.kind for o in classes.base_origins(model, rel, cls)] == ["class"]


def test_field_arrow_resolves(tmp_path, js_mode):
    src = ("class C {\n  guard = (req, res, next) => " + _BODY + ";\n  static other = open;\n}\n"
           "const c = new C();\napp.get('/a', c.guard, h);\napp.get('/o', C.other, h);\n")
    got = _routes(tmp_path, {"app.js": _HEAD + src})
    assert {p: r.meta["auth"]["state"] for p, r in got.items()} == {"/a": "protected", "/o": "unprotected"}


def test_exported_instance_and_class(tmp_path, js_mode):
    files = {"c.js": "const jwt = require('jsonwebtoken');\n" + _C + "module.exports = new C();\n",
             "d.ts": "import jwt from 'jsonwebtoken';\nexport class D {\n  static guard(req, res, next) " + _BODY + "\n}\n",
             "app.js": _HEAD + "const c = require('./c');\nconst { D } = require('./d');\n"
                       "app.get('/a', c.guard, h);\napp.get('/b', D.guard, h);\n"}
    got = _routes(tmp_path, files)
    assert {p: r.meta["auth"]["state"] for p, r in got.items()} == {"/a": "protected", "/b": "protected"}


def test_this_member_resolves_inside_method(tmp_path, js_mode):
    src = ("class C {\n  router = express.Router();\n  register() {\n"
           "    this.router.get('/a', this.guard, this.list.bind(this));\n  }\n" + _GUARD +
           "  list(req, res) { res.json({}) }\n}\nconst c = new C();\nc.register();\napp.use('/v', c.router);\n")
    got = _routes(tmp_path, {"app.js": _HEAD + src})
    assert got["/v/a"].meta["auth"]["state"] == "protected"
    assert got["/v/a"].source_start_line is not None


def test_reassigned_this_member_is_unknown(tmp_path, js_mode):
    src = ("class C {\n  router = express.Router();\n  constructor() { this.guard = open }\n  register() {\n"
           "    this.router.get('/a', this.guard, h);\n  }\n" + _GUARD +
           "}\nconst c = new C();\napp.use(c.router);\n")
    got = _routes(tmp_path, {"app.js": _HEAD + src})
    assert got["/a"].meta["auth"]["state"] == "unknown"
    assert any("guard is reassigned" in r for r in got["/a"].meta["auth"]["reasons"])


# -- everything that may put something else there ------------------------------------------------------

_CHANGES = {
    "instance_write": "c.guard = open;\n",
    "instance_computed": "c[process.env.K] = open;\n",
    "instance_assign": "Object.assign(c, { guard: open });\n",
    "instance_define": "Object.defineProperty(c, 'guard', { value: open });\n",
    "instance_alias": "const d = c;\nd.guard = open;\n",
    "instance_handed_on": "function f(x) { x.guard = open }\nf(c);\n",
    "instance_proto": "const p = c.__proto__;\np.guard = open;\n",
    "instance_get_proto": "Object.getPrototypeOf(c).guard = open;\n",
    "instance_constructor": "c.constructor.prototype.guard = open;\n",
    "other_instance": "const d = new C();\nd.__proto__.guard = open;\n",
    "other_instance_write": "new C().constructor.prototype.guard = open;\n",
    "prototype_write": "C.prototype.guard = open;\n",
    "prototype_assign": "Object.assign(C.prototype, { guard: open });\n",
    "prototype_alias": "const p = C.prototype;\np.guard = open;\n",
    "static_write": "C.guard = open;\n",
    "class_alias": "const D = C;\nD.prototype.guard = open;\n",
    "class_handed_on": "function f(x) { x.prototype.guard = open }\nf(C);\n",
    "factory": "function make() { return new C() }\nmake().guard = open;\n",
    "held_in_object": "const o = { c: new C() };\no.c.guard = open;\n",
}


@pytest.mark.parametrize("change", list(_CHANGES), ids=list(_CHANGES))
def test_a_changed_instance_or_class_is_unknown(tmp_path, js_mode, change):
    src = "const jwt2 = jwt;\n" + _C + "const c = new C();\n" + _CHANGES[change] + "app.get('/a', c.guard, h);\n"
    assert _state(tmp_path, src) == "unknown"


def test_the_unchanged_control_is_protected(tmp_path, js_mode):
    src = _C + "const c = new C();\napp.get('/o', c.list);\napp.get('/a', c.guard, h);\n"
    assert _state(tmp_path, src) == "protected"


@pytest.mark.parametrize("writer", [
    "const c = require('./c');\nc.guard = (q, r, n) => n();\n",
    "const c = require('./c');\nc.__proto__.guard = (q, r, n) => n();\n",
    "require('./c').guard = (q, r, n) => n();\n",
    "const c = require('./c');\nObject.assign(c, { guard: (q, r, n) => n() });\n",
], ids=["write", "proto", "direct", "assign"])
def test_an_instance_changed_by_an_importer_is_unknown(tmp_path, js_mode, writer):
    files = {"c.js": "const jwt = require('jsonwebtoken');\n" + _C + "module.exports = new C();\n", "m.js": writer}
    assert _state(tmp_path, "require('./m');\nconst c = require('./c');\napp.get('/a', c.guard, h);\n",
                  **files) == "unknown"


_MEMBERS = {
    "constructor_write": "  constructor() { this.guard = open }\n" + _GUARD,
    "method_write": "  off() { this.guard = open }\n" + _GUARD,
    "arrow_write": "  off() { return () => { this.guard = open } }\n" + _GUARD,
    "field_write": "  x = (this.guard = open);\n" + _GUARD,
    "computed_write": "  set_(k, v) { this[k] = v }\n" + _GUARD,
    "assign_this": "  constructor(o) { Object.assign(this, o) }\n" + _GUARD,
    "alias_this": "  off() { const me = this; me.guard = open }\n" + _GUARD,
    "handed_this": "  constructor() { setup(this) }\n" + _GUARD,
    "returns_value": "  constructor() { return { guard: open } }\n" + _GUARD,
    "parameter_property": "  constructor(guard) {}\n" + _GUARD,
    "getter": "  get guard() " + "{ return open }\n",
    "getter_and_method": "  get guard() { return open }\n" + _GUARD,
    "computed_member": "  ['gu' + 'ard'](q, r, n) { n() }\n" + _GUARD,
    "defined_twice": _GUARD + "  guard = open;\n",
    "static_and_instance": _GUARD + "  static guard(q, r, n) { n() }\n",
}


@pytest.mark.parametrize("body", list(_MEMBERS), ids=list(_MEMBERS))
def test_a_member_the_class_may_replace_is_unknown(tmp_path, js_mode, body):
    src = "class C {\n" + _MEMBERS[body] + "}\nconst c = new C();\napp.get('/a', c.guard, h);\n"
    assert _state(tmp_path, src) != "protected"


@pytest.mark.parametrize("classes_", [
    "class B {\n  constructor() { this.guard = open }\n}\nclass C extends B {\n" + _GUARD + "}\n",
    "class B {\n  guard = open;\n}\nclass C extends B {\n" + _GUARD + "}\n",
    "class B {\n" + _GUARD + "}\nclass C extends B {\n  guard(q, r, n) { n() }\n}\n",
    "const { Base } = require('some-lib');\nclass C extends Base {\n" + _GUARD + "}\n",
    "class C extends mix(Object) {\n" + _GUARD + "}\n",
    "@Injectable()\nclass C {\n" + _GUARD + "}\n",
    "class C {\n  @Skip()\n" + _GUARD + "}\n",
    "const C = class {\n" + _GUARD + "};\n",
    "let C = class D {\n" + _GUARD + "};\n",
    "class C {\n" + _GUARD + "}\nC = Other;\n",
    "class A extends B {}\nclass B extends A {}\nclass C extends A {}\n",
], ids=["base_constructor", "base_field", "subclass_override", "library_base", "mixin", "class_decorator",
        "member_decorator", "class_expression", "named_expression", "class_reassigned", "cycle"])
def test_an_inherited_or_decorated_member_that_cannot_be_followed(tmp_path, js_mode, classes_):
    src = classes_ + "const c = new C();\napp.get('/a', c.guard, h);\n"
    name = "app.ts" if "@" in classes_ else "app.js"
    got = _routes(tmp_path, {name: _HEAD + src})["/a"].meta["auth"]["state"]
    assert got != "protected"


def test_a_subclass_override_leaves_this_unknown_in_the_base(tmp_path, js_mode):
    src = ("class B {\n  router = express.Router();\n  register() { this.router.get('/a', this.guard, h) }\n" + _GUARD +
           "}\nclass C extends B {\n  guard(q, r, n) { n() }\n}\nconst c = new C();\nc.register();\napp.use(c.router);\n")
    got = _routes(tmp_path, {"app.js": _HEAD + src})
    assert all(r.meta["auth"]["state"] != "protected" for r in got.values())


_BINDS = ("class C {\n  ok(q) { return jwt.verify(q.headers.authorization, 'k') }\n"
          "  guard(req, res, next) { try { this.ok(req) } catch (e) { return res.status(401).end() } next() }\n}\n"
          "const c = new C();\n")
_TO_ANOTHER = "app.get('/a', c.guard.bind({ ok: () => 1 }), h);\n"
_TO_ITSELF = "app.get('/b', c.guard.bind(c), h);\n"


@pytest.mark.parametrize("use, expected", [
    (_TO_ANOTHER, {"/a": "unknown"}),
    (_TO_ITSELF, {"/b": "protected"}),
    # the method reads `this` and one reference gives it another object: it proves nothing anywhere
    (_TO_ANOTHER + _TO_ITSELF, {"/a": "unknown", "/b": "unknown"}),
], ids=["another", "itself", "both"])
def test_bind_to_another_object_is_unknown(tmp_path, js_mode, use, expected):
    got = _routes(tmp_path, {"app.js": _HEAD + _BINDS + use})
    assert {p: r.meta["auth"]["state"] for p, r in got.items()} == expected


def test_an_object_held_by_a_field_is_unknown(tmp_path, js_mode):
    src = (_C + "class H {\n  mw = { auth: new C().guard };\n}\nconst i = new H();\ni.mw.auth = open;\n"
           "app.get('/a', i.mw.auth, h);\n")
    assert _state(tmp_path, src) != "protected"


@pytest.mark.parametrize("src", [
    "class A extends B.x {}\nclass B extends A.x {}\napp.get('/a', new A().guard, h);\n",
    "class A extends B.x { m() { app.get('/a', this.guard, h) } }\nclass B extends A.x {}\n",
    "class A { guard = new B().guard }\nclass B { guard = new A().guard }\napp.get('/a', new A().guard, h);\n",
], ids=["bases", "this", "fields"])
def test_classes_that_refer_to_each_other_end(tmp_path, js_mode, src):
    assert _state(tmp_path, src) == "unknown"


@pytest.mark.parametrize("extra, change", [
    ("class D extends C {}\n", "D.prototype.__proto__.guard = open;\n"),
    ("class D extends C {}\nconst d = new D();\n", "d.__proto__.__proto__.guard = open;\n"),
    ("", "C.prototype.constructor.prototype.guard = open;\n"),
    ("", "[c.guard] = [open];\n"), ("", "for (c.guard of [open]) {}\n"), ("", "c.guard ||= open;\n"),
    ("class K { m = c; off() { this.m.guard = open } }\n", ""), ("function f(z = c) { z.guard = open }\nf();\n", ""),
], ids=["subclass_prototype", "subclass_instance", "prototype_loop", "array_pattern", "for_of", "logical", "field_holder",
        "default_holder"])
def test_more_ways_to_change_a_member(tmp_path, js_mode, extra, change):
    assert _state(tmp_path, _C + "const c = new C();\n" + extra + change + "app.get('/a', c.guard, h);\n") == "unknown"
