"""Handlers behind wrappers; every test runs on both frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import handlers, project, routes_express, routes_hono, rules_auth
from checks.jsengine.ir import iter_calls

_HEAD = ("const express = require('express');\nconst asyncHandler = require('express-async-handler');\n"
         "const app = express();\n")
_GUARD = ("const jwt = require('jsonwebtoken');\nfunction requireAuth(req, res, next) {\n"
          "  try { jwt.verify(req.headers.authorization, 'k') }\n"
          "  catch (e) { return res.status(401).end() }\n  next() }\n")
_FN = "async function list(req, res) { res.json({ q: req.query.term }) }\n"


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _model(tmp_path, files):
    _w(tmp_path, files)
    return project.get_model(tmp_path)


def _handler(model, rel="app.js"):
    """resolve_handler of the last argument of the first `.get(` call of `rel`."""
    for fn in model.ir[rel].functions:
        for c in iter_calls(fn):
            if c["k"] == "call" and c["callee"].get("prop") == "get":
                return handlers.resolve_handler(model, rel, c["args"][-1], fn)
    raise AssertionError("no .get() call")


@pytest.mark.parametrize("use, count", [
    ("asyncHandler(list)", 1), ("withA(withB(list))", 2), ("withA(asyncHandler(list))", 2), ("list", 0),
    ("wrapped", 1), ("list.bind(null)", 0),
])
def test_wrapped_handler_unwraps(tmp_path, js_mode, use, count):
    src = _HEAD + _FN + "const wrapped = asyncHandler(list);\n" + f"app.get('/a', {use});\n"
    model = _model(tmp_path, {"app.js": src})
    got = _handler(model)
    assert got.fn.name == "list" and len(got.wrappers) == count
    if use.startswith("withA(withB"):
        assert [w.call["callee"]["id"] for w in got.wrappers] == ["withA", "withB"]
    route = routes_express.discover(model)[0][0]
    assert route.source_start_line == got.fn.line and route.meta["handler_fid"] == got.fn.id
    assert route.meta["api_surface"] and route.extra_param_names == ["term"]
    assert "handler_unresolved" not in route.meta


def test_wrapped_default_export(tmp_path, js_mode):
    files = {"c.ts": "import asyncHandler from 'express-async-handler';\n"
                     "export default asyncHandler(async (req, res) => { res.json({}) });\n",
             "d.js": _FN + "module.exports = { list: asyncHandler(list) };\n",
             "app.js": _HEAD + "const c = require('./c');\nconst d = require('./d');\n"
                       "app.get('/a', c);\napp.get('/b', d.list);\n"}
    model = _model(tmp_path, files)
    routes = {r.path: r for r in routes_express.discover(model)[0]}
    assert (routes["/a"].source_file, routes["/a"].source_start_line) == ("c.ts", 2)
    assert (routes["/b"].source_file, routes["/b"].source_start_line) == ("d.js", 1)


@pytest.mark.parametrize("use", ["both(list, other)", "unknown(1)", "missing", "asyncHandler(pick[name])"])
def test_two_handler_arguments_is_none(tmp_path, js_mode, use):
    src = _HEAD + _FN + "const other = (q, r) => r.end();\n" + f"app.get('/a', {use});\n"
    model = _model(tmp_path, {"app.js": src})
    assert _handler(model) is None
    assert routes_express.discover(model)[0][0].meta["handler_unresolved"]


def test_wrapper_depth_is_limited(tmp_path, js_mode):
    model = _model(tmp_path, {"app.js": _HEAD + _FN + "app.get('/a', " + "w(" * 6 + "list" + ")" * 6 + ");\n"})
    assert _handler(model) is None


def test_first_party_wrapper_closure_and_param_are_recorded(tmp_path, js_mode):
    files = {"w.js": "exports.wrap = function (inner) {\n  return (req, res, next) => inner(req, res).catch(next)\n};\n"
                     "exports.role = (name) => (next2) => {\n  return function run(req, res) { next2(req, res) }\n};\n",
             "app.js": _HEAD + _FN + "const { wrap, role } = require('./w');\n"
                       "app.get('/a', wrap(role('admin')(list)));\n"}
    got = _handler(_model(tmp_path, files))
    assert got.fn.name == "list"
    outer, inner = got.wrappers
    assert (outer.param, outer.closure[0], outer.closure[1].line) == ("inner", "w.js", 2)
    assert (inner.param, inner.closure[1].name) == ("next2", "run")
    assert [o.kind for o in outer.origins] == ["func"]


def test_a_call_with_no_handler_argument_is_the_returned_function(tmp_path, js_mode):
    src = _HEAD + "function make(n) { return (req, res) => res.json(n) }\napp.get('/a', make(1));\n"
    got = _handler(_model(tmp_path, {"app.js": src}))
    assert got.fn.line == 4 and got.wrappers == []


@pytest.mark.parametrize("use", ["requireAuth(list)", "asyncHandler(requireAuth)", "wrapAuth(list)"])
def test_wrapper_adds_no_auth_in_express(tmp_path, js_mode, use):
    src = _HEAD + _GUARD + _FN + "function wrapAuth(f) { return (q, r, n) => requireAuth(q, r, () => f(q, r)) }\n" \
        + f"app.get('/a', {use});\n"
    model = _model(tmp_path, {"app.js": src})
    routes, events = routes_express.discover(model)
    rules_auth.check(model, routes, events)
    assert routes[0].meta["auth"]["state"] != "protected"


def test_hono_wrapped_handler(tmp_path, js_mode):
    src = ("import { Hono } from 'hono'\nconst app = new Hono()\nconst list = (c) => c.json({})\n"
           "app.get('/a', trace(list))\n")
    model = _model(tmp_path, {"app.ts": src})
    route = routes_hono.discover(model)[0][0]
    assert route.source_start_line == 3
    rules_auth.check(model, [route], {})
