"""Cross-file value origins; every test runs on both frontends (js_mode)."""
import json
from pathlib import Path

import pytest

from checks.jsengine import bindings, project
from checks.jsengine.bindings import Origin
from checks.jsengine.ir import iter_calls


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _arg(model, rel, method, idx):
    """(expr, fn) of argument `idx` of the first `<x>.<method>(...)` call in `rel`."""
    f = model.ir[rel]
    for fn in f.functions:
        for c in iter_calls(fn):
            cal = c["callee"]
            if c["k"] == "call" and cal.get("k") == "member" and cal.get("prop") == method:
                return c["args"][idx], fn
    raise AssertionError(f"no .{method}() call in {rel}")


def _origins(tmp_path, files, rel, method, idx):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    expr, fn = _arg(model, rel, method, idx)
    return model, expr, fn, bindings.origins(model, rel, expr, fn)


def test_router_from_factory_function(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "routes/build.ts": "import express from 'express';\n"
                           "export function buildApi() { const r = express.Router(); r.get('/a', h); return r }\n",
        "server.ts": "import { buildApi } from './routes/build';\nconst api = buildApi();\napp.use('/api', api)\n",
    }, "server.ts", "use", 1)
    assert len(got) == 1
    assert got[0].kind == "call" and got[0].key == "npm:express#Router"
    assert got[0].file == "routes/build.ts"
    assert bindings.object_identity(got[0]) == f"routes/build.ts:{got[0].line}:npm:express#Router"


def test_commonjs_module_object_member(tmp_path, js_mode):
    model, expr, fn, got = _origins(tmp_path, {
        "controller.js": "exports.getOrders = (req, res) => {}\n",
        "routes.js": "const c = require('./controller');\nrouter.get('/o', c.getOrders)\n",
    }, "routes.js", "get", 1)
    rel, target = bindings.resolve_function(model, "routes.js", expr, fn)
    assert rel == "controller.js"
    assert target.id == "controller.js#f1"


def test_conditional_gives_two_origins(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "mw.js": "exports.a = function a(req, res, next) {}\nexports.b = function b(req, res, next) {}\n",
        "app.js": "const { a, b } = require('./mw');\nconst mw = flag ? a : b;\napp.use(mw)\n",
    }, "app.js", "use", 0)
    assert sorted(o.kind for o in got) == ["func", "func"]
    assert {o.file for o in got} == {"mw.js"}


def test_cycle_is_unknown_not_crash(tmp_path, js_mode):
    _w(tmp_path, {"a.js": "module.exports = require('./b').x\n", "b.js": "exports.x = require('./a')\n"})
    model = project.get_model(tmp_path)
    top = model.ir["a.js"].function(model.ir["a.js"].top)
    expr = top.body[0]["value"]
    got = bindings.origins(model, "a.js", expr, top)
    assert got and all(o.kind == "unknown" for o in got)


def test_unresolved_import_is_unknown(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "app.ts": "import { thing } from './missing';\napp.use(thing)\n",
    }, "app.ts", "use", 0)
    assert [o.kind for o in got] == ["unknown"]


def test_esm_namespace_and_default_imports(tmp_path, js_mode):
    model, expr, fn, got = _origins(tmp_path, {
        "ctl.ts": "export const list = (req, res) => {};\nexport default function main() {}\n",
        "r.ts": "import * as c from './ctl';\nimport d from './ctl';\nrouter.get('/a', c.list);\nrouter.get('/b', d);\n",
    }, "r.ts", "get", 1)
    assert bindings.resolve_function(model, "r.ts", expr, fn)[0] == "ctl.ts"
    f = model.ir["r.ts"]
    calls = [c for c in iter_calls(f.function(f.top))]
    default_arg = calls[1]["args"][1]
    rel, target = bindings.resolve_function(model, "r.ts", default_arg, f.function(f.top))
    assert (rel, target.name) == ("ctl.ts", "main")


def test_module_exports_object_member_and_function(tmp_path, js_mode):
    model, expr, fn, got = _origins(tmp_path, {
        "h.js": "function list() {}\nmodule.exports = { list };\n",
        "r.js": "const { list } = require('./h');\nrouter.get('/a', list)\n",
    }, "r.js", "get", 1)
    assert bindings.resolve_function(model, "r.js", expr, fn)[0] == "h.js"


def test_npm_origins(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "a.js": "const { Router } = require('express');\nconst jwt = require('jsonwebtoken');\n"
                "app.use(jwt.verify, Router())\n",
    }, "a.js", "use", 0)
    assert got == [Origin("npm", "npm:jsonwebtoken#verify", "a.js", got[0].line)]


def test_param_default_is_param_origin(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "a.js": "function build(guard = noop) { app.use(guard) }\n",
    }, "a.js", "use", 0)
    assert [o.kind for o in got] == ["param"]


def test_bind_resolves_to_receiver(tmp_path, js_mode):
    model, expr, fn, got = _origins(tmp_path, {
        "a.js": "function h() {}\nrouter.get('/a', h.bind(ctx))\n",
    }, "a.js", "get", 1)
    assert [o.kind for o in got] == ["func"]
    assert bindings.resolve_function(model, "a.js", expr, fn)[1].name == "h"


def test_missing_declaration_is_unknown_with_reason(tmp_path, js_mode):
    _w(tmp_path, {"a.js": "function h() {}\nrouter.get('/a', h)\n"})
    model = project.get_model(tmp_path)
    expr, fn = _arg(model, "a.js", "get", 1)
    bad = json.loads(json.dumps(expr))
    bad["sym"] = "a.js#h@99"
    bad["id"] = "other"
    got = bindings.origins(model, "a.js", bad, fn)
    assert got == [Origin("unknown", "declaration a.js#h@99 not found", "a.js", bad["line"])]


def test_reassigned_variable_collects_all_values(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "a.js": "function x() {}\nfunction y() {}\nlet m = x;\nif (f) { m = y }\napp.use(m)\n",
    }, "a.js", "use", 0)
    assert sorted(o.kind for o in got) == ["func", "func"]


def test_method_call_on_library_instance_keeps_its_receiver(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "app.js": "import { Hono } from 'hono';\nconst app = new Hono();\n"
                  "const api = app.basePath('/api');\nsink.use(api.basePath('/v1'))\n",
    }, "app.js", "use", 0)
    assert [(o.kind, o.key, o.arg) for o in got] == [("method", "basePath", "/v1")]
    inner = got[0].base
    assert (inner.kind, inner.key, inner.arg) == ("method", "basePath", "/api")
    assert (inner.base.kind, inner.base.key) == ("new", "npm:hono#Hono")
    assert bindings.object_identity(got[0]) != bindings.object_identity(inner)


def test_reassignment_inside_an_expression_is_unknown(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "app.js": "const { expressjwt } = require('express-jwt');\n"
                  "let mw = expressjwt({ secret: 's' });\n"
                  "process.env.DEV && (mw = (req, res, next) => next());\n"
                  "app.get('/a', mw, h)\n",
    }, "app.js", "get", 1)
    assert any(o.kind == "unknown" for o in got)
    assert not any(o.kind == "call" for o in got)


def test_compound_and_destructuring_writes_are_unknown(tmp_path, js_mode):
    for body in ("m2 ||= noop;", "[m2] = [noop];", "({ m2 } = { m2: noop });"):
        root = tmp_path / str(abs(hash(body)))
        _, _, _, got = _origins(root, {
            "app.js": "const { expressjwt } = require('express-jwt');\nconst noop = (q, s, n) => n();\n"
                      f"let m2 = expressjwt({{ secret: 's' }});\n{body}\napp.get('/b', m2, h)\n",
        }, "app.js", "get", 1)
        assert any(o.kind == "unknown" for o in got), body
        assert not any(o.kind == "call" for o in got), body


def test_file_index_is_built_once_per_file(tmp_path, js_mode, monkeypatch):
    _w(tmp_path, {
        "a.js": "const x = require('express');\nconst r = x.Router();\napp.use(r)\n",
    })
    model = project.get_model(tmp_path)
    expr, fn = _arg(model, "a.js", "use", 0)
    built = []
    real = bindings._Index
    monkeypatch.setattr(bindings, "_Index", lambda f: built.append(f.path) or real(f))
    bindings.origins(model, "a.js", expr, fn)
    bindings.origins(model, "a.js", expr, fn)
    assert built.count("a.js") == 1


# -- re-exports and default-export values ----------------------------------------------------------

def _use0(tmp_path, files, rel="app.js"):
    """Origins of the argument of the first `.use()` of `rel`."""
    return _origins(tmp_path, files, rel, "use", 0)[3]


def _kinds(got):
    return sorted((o.kind, o.file) for o in got)


_X = "export function a(req, res, next) {}\nexport default function d(req, res, next) {}\n"


@pytest.mark.parametrize("barrel,use", [
    ("export { a } from './x'\n", "import { a } from './barrel'\napp.use(a)\n"),
    ("export { a as b } from './x'\n", "import { b } from './barrel'\napp.use(b)\n"),
    ("export * as ns from './x'\n", "import { ns } from './barrel'\napp.use(ns.a)\n"),
    ("export * as ns from './x'\n", "import * as all from './barrel'\napp.use(all.ns.a)\n"),
    ("export * from './mid'\n", "import { a } from './barrel'\napp.use(a)\n"),
    ("export * from './mid'\n", "import * as all from './barrel'\napp.use(all.a)\n"),
    ("export * from './mid'\n", "const { a } = require('./barrel')\napp.use(a)\n"),
    ("export { d as a } from './mid2'\n", "import { a } from './barrel'\napp.use(a)\n"),
])
def test_barrel_reexports_resolve(tmp_path, js_mode, barrel, use):
    got = _use0(tmp_path, {"x.js": _X, "mid.js": "export * from './x'\n",
                           "mid2.js": "export { default as d } from './x'\n", "barrel.js": barrel, "app.js": use})
    assert _kinds(got) == [("func", "x.js")]


def test_export_star_cycle_is_safe(tmp_path, js_mode):
    files = {"a.js": "export * from './b'\n", "b.js": "export * from './a'\nexport * from './c'\n",
             "c.js": "export function f() {}\n", "app.js": "import { f, nope } from './a'\napp.use(f)\nx.get(nope)\n"}
    model, *_, got = _origins(tmp_path, files, "app.js", "use", 0)
    assert _kinds(got) == [("func", "c.js")]
    expr, fn = _arg(model, "app.js", "get", 0)
    assert [o.kind for o in bindings.origins(model, "app.js", expr, fn)] == ["unknown"]
    assert bindings.export_names(model, "a.js") == {"f"}


def test_export_star_of_package_is_unknown(tmp_path, js_mode):
    # a package starred after the hit cannot replace it (one starred before can: test_js_auth.py)
    files = {"barrel.js": "export * from './x'\nexport * from 'some-pkg'\n", "x.js": _X,
             "app.js": "import { guard, a } from './barrel'\napp.use(guard)\nx.get(a)\n"}
    model, *_, got = _origins(tmp_path, files, "app.js", "use", 0)
    assert [(o.kind, o.key) for o in got] == [("unknown", "may come from export * of some-pkg")]
    expr, fn = _arg(model, "app.js", "get", 0)
    assert _kinds(bindings.origins(model, "app.js", expr, fn)) == [("func", "x.js")]


def test_two_export_stars_keep_both(tmp_path, js_mode):
    got = _use0(tmp_path, {"x.js": "export function a() {}\n", "y.js": "export function a() {}\n",
                           "barrel.js": "export * from './x'\nexport * from './y'\n",
                           "app.js": "import { a } from './barrel'\napp.use(a)\n"})
    assert _kinds(got) == [("func", "x.js"), ("func", "y.js")]


def test_explicit_export_wins_over_export_star(tmp_path, js_mode):
    got = _use0(tmp_path, {"x.js": "export function a() {}\n", "y.js": "export function a() {}\n",
                           "barrel.js": "export * from './x'\nexport { a } from './y'\n",
                           "app.js": "import { a } from './barrel'\napp.use(a)\n"})
    assert _kinds(got) == [("func", "y.js")]


def test_default_is_not_taken_from_export_star(tmp_path, js_mode):
    got = _use0(tmp_path, {"x.js": _X, "barrel.js": "export * from './x'\n",
                           "app.js": "import d from './barrel'\napp.use(d)\n"})
    assert [(o.kind, o.key) for o in got] == [("module", "barrel.js")]


def test_export_names_follow_reexports(tmp_path, js_mode):
    _w(tmp_path, {"x.js": "export const a = 1\nexport default 2\n", "c.js": "exports.c = 1\n",
                  "barrel.js": "export * from './x'\nexport * from './c'\nexport { a as b, default as e } from './x'\n"
                               "export * as ns from './c'\nexport * from 'pkg'\nexport const own = 1\n"})
    model = project.get_model(tmp_path)
    assert bindings.export_names(model, "barrel.js") == {"a", "c", "b", "e", "ns", "own"}
    assert bindings.export_origins(model, "barrel.js", "absent")[0].kind == "unknown"
    assert bindings.export_origins(model, "x.js", "absent") is None
    assert bindings.export_origins(model, "c.js", "c") is not None


def test_exported_name_hides_export_star(tmp_path, js_mode):
    got = _use0(tmp_path, {"x.js": "export function a() {}\n",
                           "barrel.js": "export * from './x'\nif (process.env.DEV) exports.a = make()\n",
                           "app.js": "import { a } from './barrel'\napp.use(a)\n"})
    assert got and all(o.kind == "unknown" for o in got), got


def test_default_export_call_is_evaluated(tmp_path, js_mode):
    got = _use0(tmp_path, {"x.js": "import express from 'express'\nexport default express()\n",
                           "app.js": "import server from './x'\napp.use(server)\n"})
    assert [(o.kind, o.key, o.file) for o in got] == [("call", "npm:express#default", "x.js")]


@pytest.mark.parametrize("barrel,use", [
    ("export { auth } from './x'\n", "import { auth } from './barrel'\napp.use(auth)\n"),
    ("export { auth as b } from './x'\n", "import { b } from './barrel'\napp.use(b)\n"),
    ("export * from './x'\n", "import { auth } from './barrel'\napp.use(auth)\n"),
    ("export * as ns from './x'\n", "import { ns } from './barrel'\napp.use(ns.auth)\n"),
    ("import { auth } from './x'\nexport { auth }\n", "import { auth } from './barrel'\napp.use(auth)\n"),
    ("import { auth } from './x'\nexport default auth\n", "import auth from './barrel'\napp.use(auth)\n"),
])
def test_export_written_twice_stays_unknown_through_reexports(tmp_path, js_mode, barrel, use):
    got = _use0(tmp_path, {
        "x.js": "function need(q, r, n) {}\nexports.auth = need\nif (process.env.DEV) exports.auth = (q, r, n) => n()\n",
        "barrel.js": barrel, "app.js": use})
    assert got and all(o.kind == "unknown" for o in got), got


@pytest.mark.parametrize("barrel,writer", [
    ("export * as ns from './x'\n", "import { ns } from './barrel'\nns.auth = (q, r, n) => n()\n"),
    ("export * as ns from './x'\n", "import * as all from './barrel'\nall.ns.auth = (q, r, n) => n()\n"),
    ("export { ns } from './mid'\n", "import { ns } from './barrel'\nns.auth = (q, r, n) => n()\n"),
    ("export * from './x'\n", "const all = require('./barrel')\nall.auth = (q, r, n) => n()\n"),
    ("export { auth as b } from './x'\n", "const all = require('./barrel')\nall.b = (q, r, n) => n()\n"),
])
def test_member_written_through_a_barrel_is_unknown(tmp_path, js_mode, barrel, writer):
    got = _use0(tmp_path, {"x.js": "exports.auth = function need(q, r, n) {}\n",
                           "mid.js": "export * as ns from './x'\n", "barrel.js": barrel, "w.js": writer,
                           "app.js": "const x = require('./x')\napp.use(x.auth)\n"})
    assert got and all(o.kind == "unknown" for o in got), got


@pytest.mark.parametrize("barrel,writer", [
    ("export * from './x'\n", "import { opts } from './barrel'\nopts.fn = null\n"),
    ("export { opts as o } from './x'\n", "import { o } from './barrel'\no.fn = null\n"),
    ("export * as ns from './x'\n", "import { ns } from './barrel'\nns.opts.fn = null\n"),
    ("import { opts } from './x'\nexport { opts }\n", "import { opts } from './barrel'\nopts.fn = null\n"),
    ("import { opts } from './x'\nexport default opts\n", "import o from './barrel'\no.fn = null\n"),
    ("export * from './x'\n", "import * as all from './barrel'\ntake(all)\n"),
])
def test_object_changed_through_a_barrel_is_unknown(tmp_path, js_mode, barrel, writer):
    files = {"x.js": "function need() {}\nexport const opts = { fn: need }\n", "barrel.js": barrel,
             "app.js": "import { opts } from './x'\napp.use(opts.fn)\n"}
    assert _kinds(_use0(tmp_path, dict(files))) == [("func", "x.js")]
    project.reset_cache()
    got = _use0(tmp_path, {**files, "w.js": writer})
    assert got and all(o.kind == "unknown" for o in got), got


@pytest.mark.parametrize("writer", [
    "import o from './x'\no.fn = null\n",
    "import * as m from './x'\nm.default.fn = null\n",
    "import { o } from './barrel'\no.fn = null\n",
])
def test_default_export_object_changed_elsewhere_is_unknown(tmp_path, js_mode, writer):
    got = _use0(tmp_path, {"x.js": "function need() {}\nexport default { fn: need }\n",
                           "barrel.js": "export { default as o } from './x'\n", "w.js": writer,
                           "app.js": "import o from './x'\napp.use(o.fn)\n"})
    assert got and all(o.kind == "unknown" for o in got), got


# -- properties of library instances, and the expression that defines a value --------------------------

def test_destructured_library_property_is_prop(tmp_path, js_mode):
    files = {"auth.ts": "import NextAuth from 'next-auth';\nexport const { auth, handlers } = NextAuth({});\n",
             "app.ts": "import { auth, handlers } from './auth';\nr.use(auth);\nr.use(auth());\nr.use(handlers.GET);\n"
                       "r.use(auth.bind(a, b));\n"}
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    fn = model.ir["app.ts"].function(model.ir["app.ts"].top)
    uses = [c["args"][0] for c in iter_calls(fn) if c["callee"].get("prop") == "use"]
    got = [bindings.origins(model, "app.ts", e, fn) for e in uses]
    assert [[(o.kind, o.key) for o in g] for g in got[:3]] == [
        [("prop", "auth")], [("method", "auth")], [("prop", "handlers.GET")]]
    assert {g[0].base.key for g in got[:3]} == {"npm:next-auth#default"}
    assert got[3][0].kind == "unknown"


def test_nested_library_member_is_dotted(tmp_path, js_mode):
    _, _, _, got = _origins(tmp_path, {
        "app.ts": "import { betterAuth } from 'better-auth';\nconst auth = betterAuth({});\n"
                  "r.use(auth.api.getSession());\n",
    }, "app.ts", "use", 0)
    assert [(o.kind, o.key, o.base.key) for o in got] == [("method", "api.getSession", "npm:better-auth#betterAuth")]


def _deep(tmp_path, files):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    expr, fn = _arg(model, "app.js", "use", 0)
    got = bindings.resolve_value(model, "app.js", expr, fn, deep=True)
    return got and (got[0]["k"], got[1])


@pytest.mark.parametrize("files", [
    {"app.js": "const f = () => 1;\nconst g = f;\nr.use(g);\n"},
    {"app.js": "const o = { a: { b: () => 1 } };\nr.use(o.a.b);\n"},
    {"m.js": "module.exports = () => 1;\n", "app.js": "const f = require('./m');\nr.use(f);\n"},
    {"m.js": "exports.f = () => 1;\n", "app.js": "const { f } = require('./m');\nr.use(f);\n"},
    {"m.js": "export default () => 1;\n", "i.js": "export { default as f } from './m';\n",
     "app.js": "import { f } from './i';\nr.use(f);\n"},
    {"m.js": "export const f = () => 1;\n", "app.js": "import * as m from './m';\nr.use(m.f);\n"},
], ids=["name", "member", "require", "destructured", "barrel", "namespace"])
def test_resolve_value_follows_to_the_defining_expression(tmp_path, js_mode, files):
    assert _deep(tmp_path, files)[0] == "func"


@pytest.mark.parametrize("files", [
    {"app.js": "let f = () => 1;\nif (x) f = () => 2;\nr.use(f);\n"},
    {"app.js": "function g(f) { r.use(f) }\n"},
    {"app.js": "r.use(missing);\n"},
    {"m.js": "exports.f = () => 1;\nif (x) exports.f = () => 2;\n", "app.js": "const { f } = require('./m');\nr.use(f);\n"},
    {"app.js": "const o = { a: () => 1 };\no.a = () => 2;\nr.use(o.a);\n"},
], ids=["reassigned", "parameter", "undefined", "export_twice", "member_written"])
def test_resolve_value_gives_up(tmp_path, js_mode, files):
    assert _deep(tmp_path, files) is None


# -- enums are objects ------------------------------------------------------------------------

_CONST = "const E = { A: 'x', B: 'y' };\n"
_ENUM = "enum E { A = 'x', 'B' = 'y' }\n"

# (files with {decl} standing for the declaration of E; the value `.get(<value>)` of r.ts must read)
_ENUM_READS = [
    ({"r.ts": "{decl}r.get(E.A);\n"}, "x"),
    ({"r.ts": "{decl}r.get(E['B']);\n"}, "y"),
    ({"e.ts": "export {decl}", "r.ts": "import { E } from './e';\nr.get(E.A);\n"}, "x"),
    ({"e.ts": "{decl}export { E };\n", "r.ts": "import { E } from './e';\nr.get(E.A);\n"}, "x"),
    ({"e.ts": "export {decl}", "i.ts": "export { E as F } from './e';\n",
      "r.ts": "import { F } from './i';\nr.get(F.A);\n"}, "x"),
    ({"e.ts": "export {decl}", "i.ts": "export * from './e';\n",
      "r.ts": "import { E } from './i';\nr.get(E.A);\n"}, "x"),
    ({"e.ts": "export {decl}", "r.ts": "import * as ns from './e';\nr.get(ns.E.A);\n"}, "x"),
    ({"r.ts": "{decl}Object.assign(E, other);\nr.get(E.A);\n"}, None),
    ({"r.ts": "{decl}E.A = 'z';\nr.get(E.A);\n"}, None),
    ({"r.ts": "{decl}E['A'] = 'z';\nr.get(E.A);\n"}, None),
    ({"r.ts": "{decl}change(E);\nr.get(E.A);\n"}, None),
    ({"e.ts": "export {decl}", "w.ts": "import { E } from './e';\nE.A = 'z';\n",
      "r.ts": "import { E } from './e';\nimport './w';\nr.get(E.A);\n"}, None),
]


def _read(tmp_path, files):
    _w(tmp_path, files)
    model = project.get_model(tmp_path)
    expr, fn = _arg(model, "r.ts", "get", 0)
    found = bindings.resolve_value(model, "r.ts", expr, fn, deep=True)
    return None if found is None or found[0].get("k") not in ("str", "num") else found[0]["v"]


@pytest.mark.parametrize("decl", [_CONST, _ENUM, "const " + _ENUM], ids=["object", "enum", "const-enum"])
@pytest.mark.parametrize("files,want", _ENUM_READS)
def test_enum_member_reads_like_an_object_member(tmp_path, js_mode, decl, files, want):
    assert _read(tmp_path, {k: v.replace("{decl}", decl) for k, v in files.items()}) == want


@pytest.mark.parametrize("src", [
    "enum E { A = 'x' }\nenum E { A = 'y' }\nr.get(E.A);\n",
    "enum E { A = 'x' }\nr.get(E.A);\nenum E { B = 'y' }\n",
    "enum E { A = 'x' }\nnamespace E { export function f() {} }\nr.get(E.A);\n",
    "namespace N { export enum E { A = 'x' } r.get(E.A); }\nnamespace N { export enum E { A = 'y' } }\n",
    "declare enum E { A = 'x' }\nr.get(E.A);\n",
    "const A = 'outer';\nenum E { A = 'x', B = A }\nr.get(E.B);\n",
    "const A = 'outer';\nenum E { A = 'x', B = A || 'z' }\nr.get(E.B);\n",
    "enum E { A = 'x', ['A'] = f() }\nr.get(E.A);\n",
    "enum E { A = 'x', [k] = 'y' }\nr.get(E.A);\n",
    "enum E { A = 'x', @@ }\nr.get(E.A);\n",
])
def test_enum_member_that_stays_unread(tmp_path, js_mode, src):
    assert _read(tmp_path, {"r.ts": src}) is None


@pytest.mark.parametrize("member,want", [
    ("A", 0), ("B", 1), ("C", 10), ("D", 11), ("F", None), ("G", None), ("H", -2), ("I", -1),
    ("J", "s"), ("K", None),
])
def test_enum_numbers_are_counted_only_from_literals(tmp_path, js_mode, member, want):
    src = f"enum E {{ A, B, C = 10, D, G = 1 << 2, F, H = -2, I, J = 's', K }}\nr.get(E.{member});\n"
    if member not in ("H", "I"):
        assert _read(tmp_path, {"r.ts": src}) == want
        return
    _w(tmp_path, {"r.ts": src})
    f = project.get_model(tmp_path).ir["r.ts"]
    value = next(p["value"] for p in f.function(f.top).body[0]["init"]["props"] if p["key"] == member)
    got = -value["e"]["v"] if value["k"] == "unary" else value["v"]
    assert got == want


def test_enum_keeps_the_calls_of_its_initialisers(tmp_path, js_mode):
    _w(tmp_path, {"r.ts": "export enum E { A = first(), B = second(A), [third()] = 1 }\n"
                          "namespace N { export const enum F { C = fourth() } }\n"
                          "declare enum G { D = 1 }\n"})
    model = project.get_model(tmp_path)
    f = model.ir["r.ts"]
    calls = [c["callee"]["id"] for fn in f.functions for c in iter_calls(fn)]
    assert sorted(calls) == ["first", "fourth", "second", "third"]
    top = f.function(f.top).body
    assert [s["name"] for s in top if s["k"] == "var"] == ["E"]
    assert top[0]["sym"] == "r.ts#E@1" and top[0]["init"]["k"] == "obj"
    assert [p["key"] for p in top[0]["init"]["props"]] == ["A", "B", None]
    assert [(x.name, x.sym) for x in f.exports] == [("E", "r.ts#E@1")]
