"""Whether the first argument of a `use` or a mount is middleware or a path, a guard on one of
several routers, and routers made on one line. Every test that reads source runs on both
frontends (js_mode)."""
from pathlib import Path

import pytest

from checks.jsengine import once, project, routes_express, routes_hono, rules_auth
from checks.jsengine.bindings import Origin

_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "const h = (q, r) => r.json({});\n")
_NEED = ("function need(req, res, next) { try { jwt.verify(req.headers.authorization, 'k') }\n"
         "  catch (e) { return res.status(401).end() }\n  next() }\n")
_PKG = '{"name":"r","dependencies":{"express":"4","hono":"4"}}'


def _scan(root: Path, files: dict, framework=routes_express, edit=None):
    for rel, text in {"package.json": _PKG, **files}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(root)
    if edit:
        edit(model)
    routes, events = framework.discover(model)
    rules_auth.check(model, routes, events)
    return sorted((r.path, r.meta["auth"]["state"]) for r in routes)


def _app(root, src, **more):
    return _scan(root, {"app.js": _HEAD + _NEED + src, **more})


# -- the first of several arguments ----------------------------------------------------------------

_PATHS = {
    "concat": ("const v = process.env.V;\n", "'/api' + v"),
    "cond": ("", "process.env.A ? '/x' : '/y'"),
    "or": ("", "process.env.P || '/x'"),
    "nullish": ("", "process.env.P ?? '/x'"),
    "env": ("", "process.env.P"),
    "regexp": ("", "new RegExp('^/x')"),
    "path_join": ("const path = require('path');\n", "path.posix.join('/a', process.env.P)"),
    "path_member": ("const path = require('node:path');\n", "path.sep"),
    "url": ("const url = require('url');\n", "url.parse(process.env.P).pathname"),
    "util": ("const { format } = require('util');\n", "format('/%s', process.env.P)"),
    "concat_method": ("const cfg = require('config');\n", "'/api'.concat(cfg.prefix)"),
    "replace_method": ("const lib = require('some-lib');\n", "lib.base.replace('a', 'b')"),
    "join_method": ("const lib = require('some-lib');\n", "lib.parts.join('/')"),
    "settings_get": ("const cfg = require('config');\n", "cfg.get('prefix')"),
    "settings_get_through_a_name": ("const cfg = require('nconf');\nconst P = cfg.get('prefix');\n", "P"),
    "settings_member": ("const cfg = require('config');\n", "cfg.prefix"),
    "other_package_get": ("const s = require('settings-lib');\n", "s.get('prefix')"),
    "tagged": ("const t = require('some-lib');\n", "t`/x`"),
    "package_or_string": ("const lib = require('some-lib');\n", "process.env.M ? lib() : '/x'"),
    "function_that_may_return_a_path": ("function p(x) { if (x) return '/x'; return (q, r, n) => n() }\n",
                                        "p(process.env.A)"),
    "own_object": ("class B {}\n", "new B()"),
    "spread": ("const l = process.env.L.split(',');\n", "...l"),
}


@pytest.mark.parametrize("name", sorted(_PATHS))
def test_a_guard_on_a_path_that_cannot_be_read_covers_nothing_for_certain(tmp_path, js_mode, name):
    pre, arg = _PATHS[name]
    got = _app(tmp_path, pre + f"app.use({arg}, need);\napp.get('/z', h);\n")
    assert got == [("/z", "unknown")], got


_MIDDLEWARE = {
    "package_call": ("const cors = require('cors');\n", "cors()"),
    "two_packages": ("const helmet = require('helmet');\n", "helmet(), express.json()"),
    "package_member_call": ("const passport = require('passport');\n", "passport.initialize()"),
    "session": ("const session = require('express-session');\n", "session({ secret: 's' })"),
    "conditional": ("const morgan = require('morgan');\n",
                    "process.env.X ? morgan('dev') : (q, r, n) => n()"),
    "either": ("const morgan = require('morgan');\n", "process.env.M || morgan('dev') , morgan('dev')"),
    "own_function": ("const log = (q, r, n) => n();\n", "log"),
    "own_factory": ("const mk = () => (q, r, n) => n();\n", "mk()"),
    "router": ("const sub = express.Router();\n", "sub"),
}


@pytest.mark.parametrize("name", sorted(set(_MIDDLEWARE) - {"either", "router"}))
def test_a_guard_after_middleware_covers_everything(tmp_path, js_mode, name):
    pre, arg = _MIDDLEWARE[name]
    got = _app(tmp_path, pre + f"app.use({arg}, need);\napp.get('/z', h);\n")
    assert got == [("/z", "protected")], got


@pytest.mark.parametrize("arg", ["'/x'", "P", "/^\\/x/", "['/x', '/y']"])
def test_literal_and_constant_paths(tmp_path, js_mode, arg):
    got = _app(tmp_path, f"const P = '/x';\napp.use({arg}, need);\napp.get('/z', h);\n")
    assert got[0][1] != "protected", got


def test_a_list_of_middleware(tmp_path, js_mode):
    got = _app(tmp_path, "const cors = require('cors');\napp.use([cors(), need]);\napp.get('/z', h);\n")
    assert got == [("/z", "protected")], got


def test_a_parameter_given_middleware_and_a_path(tmp_path, js_mode):
    got = _app(tmp_path, "function reg(p) { app.use(p, need) }\nreg(process.env.P);\napp.get('/z', h);\n")
    assert got == [("/z", "unknown")], got


@pytest.mark.parametrize("name", ["concat", "path_join", "settings_get", "regexp"])
def test_a_mount_on_a_path_that_cannot_be_read_keeps_its_routes(tmp_path, js_mode, name):
    pre, arg = _PATHS[name]
    got = _app(tmp_path, pre + "const r = express.Router();\nr.get('/z', h);\n"
               f"app.use({arg}, need, r);\n")
    assert got and got[0][0] == "/<dynamic>/z", got


_HONO = ("import { Hono } from 'hono';\nimport jwt from 'jsonwebtoken';\nimport path from 'path';\n"
         "import config from 'config';\nconst app = new Hono();\nconst h = (c) => c.json({});\n"
         "const need = async (c, next) => { try { jwt.verify(c.req.header('authorization'), 'k') }\n"
         "  catch (e) { return c.json({}, 401) }\n  await next() };\n")


@pytest.mark.parametrize("arg", ["'/api' + process.env.V", "path.join('/a', 'b')", "config.get('prefix')",
                                 "process.env.P || '/x'"])
def test_hono_guard_on_a_path_that_cannot_be_read(tmp_path, js_mode, arg):
    got = _scan(tmp_path, {"app.ts": _HONO + f"app.use({arg}, need);\napp.get('/z', h);\n"}, routes_hono)
    assert got == [("/z", "unknown")], got


@pytest.mark.parametrize("arg", ["config.prefix", "path.sep", "config.get('prefix')"])
def test_hono_mount_on_a_path_that_cannot_be_read(tmp_path, js_mode, arg):
    src = _HONO + f"const sub = new Hono();\nsub.get('/z', h);\napp.route({arg}, sub);\n"
    got = _scan(tmp_path, {"app.ts": src}, routes_hono)
    assert [p for p, _ in got] == ["/<dynamic>/z"], got


# -- a guard on one of several routers --------------------------------------------------------------

_TWO = "const a = express.Router();\nconst b = express.Router();\n"
_MOUNT = "a.get('/x', h);\nb.get('/y', h);\napp.use('/a', a);\napp.use('/b', b);\n"

_SEVERAL = {
    "conditional": "(process.env.X ? a : b).use(need);\n",
    "either": "(a || b).use(need);\n",
    "reassigned": "let r = b;\nr = a;\nr.use(need);\n",
    "reassigned_in_a_branch": "let r = b;\nif (process.env.X) r = a;\nr.use(need);\n",
    "argument": "function sec(r) { r.use(need) }\nsec(process.env.X ? a : b);\n",
    "router_or_unknown": "(process.env.X ? a : b.other).use(need);\n(process.env.Y ? b : a.other).use(need);\n",
}


@pytest.mark.parametrize("name", sorted(_SEVERAL))
def test_a_guard_on_one_of_several_routers(tmp_path, js_mode, name):
    got = _app(tmp_path, _TWO + _SEVERAL[name] + _MOUNT)
    assert got == [("/a/x", "unknown"), ("/b/y", "unknown")], got


@pytest.mark.parametrize("name", sorted(_SEVERAL))
def test_a_guard_each_router_also_gets_still_counts(tmp_path, js_mode, name):
    got = _app(tmp_path, _TWO + "a.use(need);\nb.use(need);\n" + _SEVERAL[name] + _MOUNT)
    assert got == [("/a/x", "protected"), ("/b/y", "protected")], got


def test_a_route_on_one_of_several_routers_is_listed_for_each(tmp_path, js_mode):
    got = _app(tmp_path, _TWO + "(process.env.X ? a : b).get('/z', h);\napp.use('/a', a);\napp.use('/b', b);\n")
    assert got == [("/a/z", "unprotected"), ("/b/z", "unprotected")], got


def test_a_helper_given_each_router_in_turn(tmp_path, js_mode):
    got = _app(tmp_path, _TWO + "function reg(r) { r.use(need); r.get('/w', h) }\nreg(a);\nreg(b);\n"
               "app.use('/a', a);\napp.use('/b', b);\n")
    assert got == [("/a/w", "protected"), ("/b/w", "protected")], got


# -- two routers made on one line -------------------------------------------------------------------

_LINES = {
    "conditional": ("const a = express.Router();{}const b = express.Router();\n"
                    "(process.env.X ? a : b).use(need);\n" + _MOUNT),
    "made_in_place": ("const r = process.env.X ? express.Router() : {}express.Router();\n"
                      "r.use(need);\nr.get('/x', h);\napp.use('/a', r);\n"),
    "reassigned": ("let r = express.Router();{}r = express.Router();\nr.get('/x', h);\napp.use('/a', r);\n"),
}


@pytest.mark.parametrize("name", sorted(_LINES))
def test_one_line_equals_two_lines(tmp_path, js_mode, name):
    one = _app(tmp_path / "one", _LINES[name].replace("{}", " "))
    two = _app(tmp_path / "two", _LINES[name].replace("{}", "\n"))
    assert one == two


def test_the_creation_column_takes_part_in_equality():
    at = lambda col: Origin("call", "npm:express#Router", "a.js", 1, site={"col": col})
    assert at(1) != at(20) and at(1) == at(1) and len({at(1), at(20), at(1)}) == 2
    bare = Origin("call", "npm:express#Router", "a.js", 1, site={})
    assert bare == Origin("call", "npm:express#Router", "a.js", 1)


# -- a field whose `static` fact is absent ----------------------------------------------------------

@pytest.mark.parametrize("fact", ["absent", None])
def test_a_field_without_the_static_fact_is_not_one_router(tmp_path, js_mode, fact):
    def edit(model):
        for cls in model.ir["app.js"].classes:
            for field in cls.fields:
                field.pop("static", None) if fact == "absent" else field.update(static=None)

    src = ("class C { r = express.Router() }\nconst c = new C();\nc.r.use(need);\nc.r.get('/x', h);\n"
           "app.use('/a', c.r);\n")
    got = _scan(tmp_path, {"app.js": _HEAD + _NEED + src}, edit=edit)
    assert got and all(s != "protected" for _, s in got), got
