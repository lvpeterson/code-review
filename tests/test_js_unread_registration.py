"""What is added to an app and cannot be read may hold an error handler that goes on: the guarded
routes it could affect are REVIEW. Every test runs on both frontends (js_mode)."""
import re
from pathlib import Path

import pytest

import enumerator

_APP = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "function auth(req, res, next) { jwt.verify(req.headers.authorization, 'k', (e, u) => "
        "{ if (e) return next(e); next(); }); }\n"
        "const on = (err, req, res, next) => next();\n"
        "app.use(auth);\n")


def _auth(root: Path, js_mode: str, use: str, files: dict) -> dict:
    given = dict(files)
    files = {"package.json": '{"name":"p","dependencies":{"express":"*","jsonwebtoken":"^9"}}',
             "app.js": _APP + use + "\napp.get('/a', h);\n", **files}
    if not re.search(r"\bon\b", use + " ".join(given.values())):
        files["app.js"] = files["app.js"].replace("const on = (err, req, res, next) => next();", "")
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    found = enumerator.enumerate_target(root, allow_degraded=js_mode == "degraded")
    return {r.path: r.meta["auth"] for result in found for r in result.routes}["/a"]


_ERRS = "module.exports = class { static register(app) { app.use((e, q, r, n) => n()); } };\n"


@pytest.mark.parametrize("use, files", [
    ("app.use(...load('errors'));", {}),
    ("app.use(...['a', 'b'].map((n) => make(n)));", {}),
    ("const make = () => on;\napp.use(...['a'].map((n) => make(n)));", {}),
    ("const setup = (a, ...errs) => { a.use(...errs); };\nsetup(app, on);", {}),
    ("app.use(...mods.map((m) => m.on));", {}),
    ("app.use(...mods.flatMap((m) => m.on));", {}),
    ("class Reg { get errs() { return [on]; } }\napp.use(...new Reg().errs);", {}),
    ("app.use(registry[process.env.HANDLER]);", {}),
    ("app.use(pick());", {}),
    ("const add = (h) => app.use(h);\nadd(on);", {}),
    ("require('./errs').register(app);", {"errs.js": _ERRS}),
    ("const E = require('./errs');\nnew E().add(app);",
     {"errs.js": _ERRS.replace("static register", "add")}),
    ("const E = require('./errs');\nnew E(app);", {"errs.js": _ERRS.replace("static register", "constructor")}),
    ("const E = require('./errs');\nnew E(app).go();",
     {"errs.js": "module.exports = class { constructor(app) { this.app = app; }\n"
                 "  go() { this.app.use((e, q, r, n) => n()); } };\n"}),
    ("const errors = (a) => { a.use(on); };\nconst setup = (a) => { errors(a); };\nsetup(app);", {}),
    ("const setup = ({ app: a }) => { a.use(load()); };\nsetup({ app });", {}),
    ("for (const f of hooks) f(app);", {}),
    ("(a || b)(app);", {}),
    ("require('./reg').default(app);", {}),
    ("let kept;\nconst keep = (a) => { kept = a; };\nkeep(app);", {}),
    ("const setup = (a) => { const u = a.use.bind(a); u(on); };\nsetup(app);", {}),
    ("register.call(null, app);", {}),
    ("app.use(...require('./local-errors'));", {}),
    ("app.use(cond ? load() : express.json());", {}),
    ("const list = [express.json()];\nlist.push(load());\napp.use(list);", {}),
    ("const setup = (a) => { a.use(express.json()).use(on); };\nconst all = (a) => { setup(a); };\nall(app);", {}),
    ("const setup = (a) => { a.all('*', on); };\nconst all = (a) => { setup(a); };\nall(app);", {}),
    ("const ctx = { app, db: 1 };\nsetup(ctx);\nfunction setup(c) { c.app.use(on); }", {}),
    ("const setup = (c) => { const { app: a } = c; a.use(on); };\nconst all = (c) => { setup(c); };\nall({ app });", {}),
    ("const E = require('./errs');\nconst e = new E();\napp.use(e.run);",
     {"errs.js": "module.exports = class { constructor() { this.run = (e, q, r, n) => n(); } run(q, r, n) { n(); } };\n"}),
    ("const other = express();\nconst setup = (a) => { a = other; a.use(on); };\nsetup(app);", {}),
    ("app.locals.app = app;\napp.locals.app.use(on);", {}),
    ("const use = app.use.bind(app);\nuse(on);", {}),
    ("Object.values({ app }).forEach((a) => a.use(on));", {}),
    ("const E = require('./errs');\nconst e = new E();\napp.use(e.run);",
     {"errs.js": "module.exports = class { run(e, q, r, n) { n(); } };\n"}),
    ("const E = require('./errs');\nconst e = new E(app);\ne.go();",
     {"errs.js": "const add = (o) => { o.app.use((e, q, r, n) => n()); };\n"
                 "module.exports = class { constructor(app) { this.app = app; } go() { add(this); } };\n"}),
])
def test_what_cannot_be_read_is_review(tmp_path, js_mode, use, files):
    auth = _auth(tmp_path, js_mode, use, files)
    missing = "require('./reg')" in use or "require('./local-errors')" in use  # project code that is not there
    if not missing and not re.search(r"\bon\b|\(\w+, ?\w+, ?\w+, ?\w+\)", use + " ".join(files.values())):
        assert auth["state"] == "protected", auth  # the project has no error handler of its own
        return
    assert auth["state"] == "unknown"
    assert any("error handler" in r for r in auth["reasons"])


def test_the_reason_names_the_line(tmp_path, js_mode):
    auth = _auth(tmp_path, js_mode, "registry.errors = on;", {})
    line = _APP[:_APP.index("const on")].count("\n") + 1
    assert any(f"the error handler at app.js:{line} may let a refused request go on" in r
               for r in auth["reasons"]), auth


@pytest.mark.parametrize("handlers", [
    "const chain = [validate, show];\napp.get('/b', chain);",
    "const chain = [validate, show];\napp.get('/b', ...chain);",
    "const table = [{ path: '/b', run: show }];\ntable.forEach((r) => app.get(r.path, r.run));",
    "const ctl = { chain: [show] };\napp.get('/b', ctl.chain);",
])
def test_a_route_handler_held_in_a_list_is_known(tmp_path, js_mode, handlers):
    use = ("const show = (req, res) => res.json({ secret: 1 });\nconst validate = (req, res, next) => next();\n"
           "app.use((err, req, res, next) => { show(req, res); });\n" + handlers)
    assert _auth(tmp_path, js_mode, use, {})["state"] == "unknown"


@pytest.mark.parametrize("use, files", [
    ("app.use(require('helmet')());", {}),
    ("const sw = require('swagger-ui-express');\napp.use('/docs', sw.serve, sw.setup({}));", {}),
    ("app.use(...[require('cors')(), express.json()]);", {}),
    ("app.use(...['a'].map((n) => express.static(n)));", {}),
    ("const log = () => (req, res, next) => next();\napp.use(log());", {}),
    ("const add = (mw) => app.use(mw);\nadd(express.json());", {}),
    ("require('http').createServer(app).listen(1);", {}),
    ("require('./errs').register(app);",
     {"errs.js": _ERRS.replace("(e, q, r, n) => n()", "(e, q, r, n) => r.status(500).end()")}),
    ("const setup = (a) => { a.set('x', 1); a.use(express.json()); console.log(a.locals); };\nsetup(app);", {}),
    ("app.use(require('./routes'));", {"routes.js": "module.exports = require('express').Router();\n"}),
    ("const fail = (e, res) => res.status(500).end();\n"
     "app.use((err, req, res, next) => { fail(err, res); });\nmodule.exports = { fail };", {}),
    ("const { fail } = require('./e');\nconst t = [{ path: '/x', run: (q, r) => r.end() }];\n"
     "t.forEach((x) => app.get(x.path, x.run));\napp.use((e, q, r, n) => fail(e, q, r));",
     {"e.js": "exports.fail = (e, q, r) => { r.status(500).end(); };\n"}),
    ("const setup = (a) => { a.use(express.json()); return a; };\nsetup(app);", {}),
    ("const S = require('./srv');\nnew S(app).start();",
     {"srv.js": "module.exports = class { constructor(app) { this.app = app;\n"
                "  this.server = require('http').createServer(app); }\n"
                "  start() { this.server.listen(this.app.get('port')); } };\n"}),
    ("const M = require('./mw');\nconst m = new M();\napp.use(m.run);",
     {"mw.js": "module.exports = class { constructor() { this.run = this.run.bind(this); }\n"
               "  run(q, r, n) { n(); } };\n"}),
    ("const ctx = { app, db: 1 };\nconst setup = (c) => { const { app: a, db } = c; a.set('db', db); };\nsetup(ctx);", {}),
    ("module.exports = { app, start() { app.listen(1); } };", {}),
])
def test_what_is_read_stays_protected(tmp_path, js_mode, use, files):
    assert _auth(tmp_path, js_mode, use, files)["state"] == "protected"


def test_what_is_kept_before_the_check_may_be_used_after_it(tmp_path, js_mode):
    app = _APP.replace("const h =", "const ctx = { app };\nconst h =")
    files = {"app.js": app + "const setup = (c) => { c.app.use(on); };\nsetup(ctx);\napp.get('/a', h);\n"}
    assert _auth(tmp_path, js_mode, "", files)["state"] == "unknown"
