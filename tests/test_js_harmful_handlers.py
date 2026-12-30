"""An Express error handler that may let a refused request go on is judged from the handler itself: unless
every place it is mentioned adds it to the app in sight, the guarded routes are REVIEW. Every test runs on
both frontends (js_mode)."""
from pathlib import Path

import pytest

import enumerator

_HEAD = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
         "const h = (req, res) => res.json({});\n"
         "function auth(req, res, next) { jwt.verify(req.headers.authorization, 'k', (e, u) => "
         "{ if (e) return next(e); next(); }); }\n"
         "app.use(auth);\napp.get('/a', h);\n")
_ON = "const on = (err, req, res, next) => next();\n"


def _auth(root: Path, js_mode: str, code: str, files: dict) -> dict:
    files = {"package.json": '{"name":"p","dependencies":{"express":"*","jsonwebtoken":"^9"}}',
             "app.js": _HEAD + code + "\n", **files}
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    found = enumerator.enumerate_target(root, allow_degraded=js_mode == "degraded")
    return {r.path: r.meta["auth"] for result in found for r in result.routes}["/a"]


@pytest.mark.parametrize("code, files", [
    ("const add = app.use.bind(app);\nadd(on);", {}),
    ("const x = require('express-ws')(app);\nx.app.use(on);", {}),
    ("const _ = require('lodash');\napp.use(_.last([on]));", {}),
    ("const _ = require('lodash');\n_.forEach([on], (m) => app.use(m));", {}),
    ("require('util').promisify((a, cb) => { a.use(on); cb(); })(app);", {}),
    ("function add(a) { a.use(on); }\nadd(app.disable('x'));", {}),
    ("const all = [on];\nall.forEach((m) => app.use(m));", {}),
    ("registry.errors = on;", {}),
    ("register(app, on);", {}),
    ("const make = () => on;\napp.use(make());", {}),
    ("class E { handle(err, req, res, next) { next(); } }\nregister(app, new E().handle);", {}),
    ("const fs = require('fs');\nfs.readdirSync('./mw').forEach((f) => app.use(require('./mw/' + f)));",
     {"mw/a.js": "module.exports = (err, req, res, next) => next();\n"}),
    ("require('./errors')(app);",
     {"errors.js": "module.exports = (a) => { a.use((e, q, r, n) => n()); };\nmodule.exports.x = 1;\n",
      "package.json": '{"name":"p","dependencies":{"express":"*"}}'}),
    ("const wrap = require('some-wrapper');\napp.use(wrap((e, q) => q.go(), (e, q, r, n) => n()));", {}),
    ("const errors = require('./missing');\napp.use(errors);", {}),
], ids=lambda v: v[:50] if isinstance(v, str) else "")
def test_harmful_handler_out_of_sight_is_review(tmp_path, js_mode, code, files):
    auth = _auth(tmp_path, js_mode, _ON + code, files)
    assert auth["state"] == "unknown", auth
    assert "may let a refused request go on" in auth["source"]


def test_reason_names_the_handler(tmp_path, js_mode):
    auth = _auth(tmp_path, js_mode, _ON + "register(app, on);", {})
    assert "app.js:8" in auth["source"], auth


@pytest.mark.parametrize("code", [
    "app.use((err, req, res, next) => res.status(500).end());\nregister(app);",
    _ON + "app.use('/other', on);",
    "app.use((err, req, res, next, opts = {}) => res.status(500).end());",
    "const total = [1].reduce((sum, x, i, all) => sum + x / all.length, 0);",
    "const passport = require('passport');\nconst S = require('passport-local');\n"
    "passport.use(new S({}, async (a, b, c, done) => done(null, c)));",
    "const io = require('socket.io')(1);\nio.on('connection', (s) => { s.on('m', (a, b, c, ack) => ack()); });",
    "const send = (res, code, message, data) => res.status(code).json({ message, data });\n"
    "module.exports = { send };\napp.get('/b', (q, r) => send(r, 200, 'ok', {}));",
    "const wrap = require('express-async-handler');\n"
    "app.use(wrap(async (req, res, next) => { req.t = 1; next(); }));",
    "app.use(require('helmet')());\nconst mw = load('errors');",
], ids=lambda v: v[:50])
def test_nothing_harmful_out_of_sight_stays_protected(tmp_path, js_mode, code):
    auth = _auth(tmp_path, js_mode, code, {})
    assert auth["state"] == "protected", auth
