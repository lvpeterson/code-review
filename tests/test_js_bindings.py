"""Cross-file value origins; every test runs on both frontends (js_mode)."""
import json
from pathlib import Path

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
