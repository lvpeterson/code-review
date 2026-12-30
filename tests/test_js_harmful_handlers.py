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
    ("[app, express()].forEach((a) => a.use(on));", {}),
    ("for (const a of [app, express()]) a.use(on);", {}),
    ("const add = (...m) => app.use(...m);\nadd(express.json(), on);", {}),
    ("const add = (m) => app.use(m);\nadd(express.json());\n[on].forEach(add);", {}),
    ("const add = (m = on) => app.use(m);\nadd();", {}),
    ("const f = ((a, m) => a.use(m)).bind(null, app);\nf(on);", {}),
    ("const _ = require('lodash');\napp.use(_.once(on));", {}),
    ("const _ = require('lodash');\nconst e = _.ary(on, 4);\napp.use(e);", {}),
    ("const setup = require('lodash').once((a) => { a.use(on); });\nsetup(app);", {}),
    ("app.use((err, req, res, next, o = {}) => next());", {}),
    ("app.use((err, req, res, next, ...o) => next());", {}),
    ("const five = (o, err, req, res, next) => next();\napp.use(five.bind(null, {}));", {}),
    ("[(err, req, res, next) => { (req.goOn || next)(); }].forEach((x) => app.use(x));", {}),
    ("function errors(s) { s.app.use(on); }\nconst make = () => ({ app });\nerrors({ app: express() });\n"
     "errors(make());", {}),
    ("class E { constructor(a) { this.app = a; this.app.use(on); } }\nnew E(express());\nnew E(app);", {}),
    ("class E { constructor(a) { this.a = a; } on(err, req, res, next) { next(); }\n"
     "  go(n) { this.a.use(this[n]); } }\nnew E(app).go('on');", {}),
    ("const m = require('./mw');\nObject.values(m).forEach((x) => app.use(x));\nm.on(1, 2, 3, () => 1);",
     {"mw.js": "exports.on = (err, req, res, next) => next();\n"}),
    ("const m = require('./mw');\napp.use(m[process.env.H]);\nm.on(1, 2, 3, () => 1);",
     {"mw.js": "exports.on = (err, req, res, next) => next();\n"}),
    ("const fs = require('fs');\nfs.readdirSync('./mw').forEach((f) => app.use(require('./mw/' + f)));\n"
     "require('./mw/a')(1, 2, 3, () => 1);", {"mw/a.js": "module.exports = (err, req, res, next) => next();\n"}),
    ("const wrap = require('wrap-err');\napp.use(wrap((err, r, next) => { log(err); next(); }));", {}),
    ("const { errors } = require('@acme/errors');\nerrors(app);",
     {"packages/errors/package.json": '{"name":"@acme/errors","main":"index.js"}',
      "packages/errors/index.js": "exports.errors = (a) => { a.use((e, q, r, n) => n()); };\n"}),
], ids=lambda v: v[:50] if isinstance(v, str) else "")
def test_harmful_handler_out_of_sight_is_review(tmp_path, js_mode, code, files):
    auth = _auth(tmp_path, js_mode, _ON + code, files)
    assert auth["state"] == "unknown", auth
    assert "may let a refused request go on" in auth["source"]


def test_typescript_parameter_property(tmp_path, js_mode):
    files = {"errs.ts": "import { Application } from 'express';\nexport class Errs {\n"
                        "  constructor(private app: Application) {}\n"
                        "  install() { this.app.use((e: any, q: any, r: any, n: any) => n()); }\n}\n"}
    auth = _auth(tmp_path, js_mode, "const { Errs } = require('./errs');\nnew Errs(app).install();", files)
    assert auth["state"] == "unknown" and "errs.ts:4" in auth["source"], auth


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
    "const S = require('passport-local');\nconst s = new S({}, (a, b, c, done) => { done(null, c); });\n"
    "require('passport').use(s);",
    "const wrap = require('express-async-handler');\n"
    "app.use(wrap(async (req, res, next) => { res.locals.x = 1; next(); }));",
    "require('yargs').command('a', 'b', {}, (a, b, c, d) => { d(a); }).option('x');",
], ids=lambda v: v[:50])
def test_nothing_harmful_out_of_sight_stays_protected(tmp_path, js_mode, code):
    auth = _auth(tmp_path, js_mode, code, {})
    assert auth["state"] == "protected", auth


_ROUTER = "const r = require('express').Router();\nr.get('/x', (q, s) => s.json({}));\nmodule.exports = r;\n"
_LATE = "module.exports = (err, req, res, next) => { next(); };\n"


@pytest.mark.parametrize("code, files", [
    ("const t = [{ path: '/u', route: require('./u') }];\nt.forEach((r) => app.use(r.path, r.route));", {"u.js": _ROUTER}),
    ("const t = { u: require('./u') };\nfor (const [k, r] of Object.entries(t)) app.use('/' + k, r);", {"u.js": _ROUTER}),
    ("const fs = require('fs');\nfs.readdirSync('./routes').forEach((f) => app.use('/' + f, require('./routes/' + f)));",
     {"routes/u.js": _ROUTER}),
    ("const fs = require('fs');\nfs.readdirSync('./routes').forEach((f) => require('./routes/' + f)(app));",
     {"routes/u.js": "module.exports = (a) => { a.get('/x', (q, s) => s.json({})); };\n"}),
    ("const fs = require('fs');\nfs.readdirSync('./mw').forEach((f) => app.use(require('./mw/' + f)));",
     {"mw/a.js": "module.exports = (err, req, res, next) => { res.status(500).end(); };\n"}),
    ("app.use(require('./late'));", {"late.js": _LATE}),
    ("const late = require('./late');\napp.use(late);", {"late.js": _LATE}),
    ("require('passport').use(require('./g'));",
     {"g.js": "const S = require('passport-local');\nmodule.exports = new S({}, async (a, b, c, done) => done(null, c));\n"}),
    ("const db = require('./models');",
     {"models/index.js": "const fs = require('fs');\nconst path = require('path');\nconst db = {};\n"
                         "fs.readdirSync(__dirname).forEach((f) => { db[f] = require(path.join(__dirname, f))(db); });\n"
                         "module.exports = db;\n",
      "models/user.js": "module.exports = (s) => s;\n", "dist/app.js": "x = 1;\n"}),
])
def test_tables_folders_and_late_handlers_stay_protected(tmp_path, js_mode, code, files):
    auth = _auth(tmp_path, js_mode, code, files)
    assert auth["state"] == "protected", auth


_MW = {"mw.js": "exports.on = (err, req, res, next) => next();\n"}
_GONE = "const gone = require('./dist/gone');\n"


@pytest.mark.parametrize("code, files", [
    # a package hands the handler back, or calls the project with it
    ("const _ = require('lodash');\n_.each(require('./mw'), (m) => app.use(m));", _MW),
    ("const _ = require('lodash');\nconst mw = require('./mw');\nconst add = (m) => app.use(m);\n_.each(mw, add);", _MW),
    ("const walk = require('some-walk');\nconst mw = require('./mw');\nwalk(mw, (m) => app.use(m));", _MW),
    ("app.use(require('./e').onErr);",
     {"e.js": "const _ = require('lodash');\n_.extend(exports, { onErr: (err, req, res, next) => next() });\n"}),
    ("app.use(require('./e').onErr);",
     {"e.js": "require('some-copy')(module.exports, { onErr: (err, req, res, next) => next() });\n"}),
    (_ON + "const { Container } = require('typedi');\nContainer.set('e', on);\napp.use(Container.get('e'));", {}),
    (_ON + "const box = require('some-box');\nbox.put('e', on);\napp.use(box.get('e'));", {}),
    (_ON + "const E = require('events');\nconst bus = new E();\nbus.on('e', (f) => app.use(f));\nbus.emit('e', on);", {}),
    (_ON + "require('some-errors')(app, on);", {}),
    # a package makes something of the app
    (_ON + "const k = require('some-ws')(app);\nk.app.use(on);", {}),
    (_ON + "const { addAsync } = require('@awaitjs/express');\nconst a2 = addAsync(app);\na2.useAsync(on);", {}),
    (_ON + "const Kit = require('some-kit');\nconst k = new Kit({ app });\nk.add(on);", {}),
    (_ON + "const { NestFactory } = require('@nestjs/core');\nconst { ExpressAdapter } = require('@nestjs/platform-express');\n"
     "class M {}\nNestFactory.create(M, new ExpressAdapter(app)).then(() => 1);\n"
     "(async () => { const n = await NestFactory.create(M, new ExpressAdapter(app)); n.use(on); })();", {}),
    (_ON + "function install(a) { const k = require('some-ws')(a); k.server.use(on); }\ninstall(app);", {}),
    # project code that is not read
    ("app.use(require('./dist/gone'));", {}),
    ("app.use(require('./dist/gone').on);", {}),
    ("require('./dist/gone')(app);", {}),
    ("require('./dist/gone').go({ app });", {}),
    (_GONE + "new gone(app);", {}),
    (_GONE + "class K { constructor(a) { this.app = a; } go() { gone(this.app); } }\nnew K(app).go();", {}),
    (_GONE + "const other = app;\ngone(other);", {}),
    (_GONE + "[gone].forEach((m) => app.use(m));", {}),
    (_GONE + "gone.forEach((m) => app.use(m));", {}),
    (_GONE + "const add = (m) => app.use(m);\nadd(gone);", {}),
    ("app.use(require('./i').e);", {"i.js": "exports.e = require('./dist/gone');\n"}),
    ("app.use(require('./i').e);", {"i.js": "export * from './dist/gone';\n"}),
    ("(async () => { const s = await import('./dist/gone'); s.default(app); })();", {}),
    ("const m = [require('./dist/gone'), require('./dist/two')];\napp.use(...m);", {}),
    (_GONE + "const log = (q, s, n) => n();\nconst m = [log, gone];\napp.use(m);", {}),
    ("app.use(require('./l'));", {"l.js": _GONE + "module.exports = [gone];\n"}),
    ("const m = { ...require('./dist/gone') };\napp.use(m.on);", {}),
    ("const m = Object.assign({}, require('./dist/gone'));\napp.use(m.on);", {}),
    ("const wrap = require('express-async-handler');\nconst w = wrap(require('./dist/gone'));\napp.use(w);", {}),
    ("const E = require('./dist/gone');\nconst e = new E();\napp.use(e.handle);", {}),
    # an object of functions that is used whole
    ("const m = { on(err, req, res, next) { next(); } };\nm.on(1, 2, 3, () => 1);\n"
     "Object.values(m).forEach((x) => app.use(x));", {}),
    ("Object.values(require('./m').m).forEach((x) => app.use(x));",
     {"m.js": "export const m = { on(err, req, res, next) { next(); } };\nm.on(1, 2, 3, () => 1);\n"}),
    ("Object.values(require('./m').default).forEach((x) => app.use(x));\nconsole.on(1);",
     {"m.js": "const m = { on(err, req, res, next) { next(); } };\nexport default m;\n"}),
    ("const { x } = require('./i');\nObject.values(x).forEach((f) => app.use(f));\nconsole.on(1);",
     {"m.js": "const m = { on(err, req, res, next) { next(); } };\nexport default m;\n",
      "i.js": "export { default as x } from './m';\n"}),
    (_ON + "app.param = function (n, f) { this.use(f); };\napp.param('x', on);", {}),
    ("const { m: { ...x } } = require('./m');\nObject.values(x).forEach((f) => app.use(f));",
     {"m.js": "export const m = { on(err, req, res, next) { next(); } };\nm.on(1, 2, 3, () => 1);\n"}),
    ("function go({ m: { ...x } }) { Object.values(x).forEach((f) => app.use(f)); }\ngo(require('./m'));",
     {"m.js": "export const m = { on(err, req, res, next) { next(); } };\nm.on(1, 2, 3, () => 1);\n"}),
    # `param` of something that is no router, and a handler that is also added elsewhere
    (_ON + "const box = { param(n, f) { app.use(f); } };\nbox.param('id', on);", {}),
    (_ON + "app.param('id', on);\nregister(app, on);", {}),
], ids=lambda v: v[-50:] if isinstance(v, str) else "")
def test_handler_that_may_come_back_is_review(tmp_path, js_mode, code, files):
    auth = _auth(tmp_path, js_mode, code, files)
    assert auth["state"] == "unknown", auth
    assert "refused request go on" in auth["source"], auth


_LOAD = "(req, res, next, id) => { req.item = id; next(); }"
_IO = "io.on('connection', (s) => { s.on('m', (a, b, c, ack) => { ack(a); }); });"
_USERS = "const r = require('express').Router();\nconst c = require('./c');\nr.param('id', c.load);\nmodule.exports = r;\n"


@pytest.mark.parametrize("code, files", [
    (f"app.param('id', {_LOAD});", {}),
    (f"const r = express.Router();\nr.param(['id', 'x'], {_LOAD});\napp.use('/u', r);", {}),
    ("class K { constructor() { this.r = express.Router(); this.r.param('id', this.load.bind(this)); }\n"
     "  load(req, res, next, id) { req.item = id; next(); } }\nnew K();", {}),
    ("app.use('/u', require('./u'));", {"u.js": _USERS, "c.js": f"exports.load = {_LOAD};\n"}),
    ("app.use('/u', require('./u'));", {"u.js": _USERS, "c.js": f"const c = {{ load: {_LOAD} }};\nmodule.exports = c;\n"}),
    ("const server = require('http').createServer(app);\nconst io = require('socket.io')(server);\n" + _IO, {}),
    ("const io = require('socket.io')(app.listen(3000));\n" + _IO, {}),
    ("const passport = require('passport');\nconst S = require('passport-local');\nconst config = require('config');\n"
     "passport.use(new S({}, (a, b, c, done) => done(null, c)));\napp.use(config.get('p'), passport.initialize());", {}),
    ("const _ = require('lodash');\n_.forEach([1], (a, b, c, d) => { d(a); });", {}),
    (_GONE + "gone.connect(1).then(() => {});\napp.listen(gone.port);", {}),
    ("const { Client } = require('./dist/gone');\nconst db = new Client();\napp.use('/u', require('./u')(db));",
     {"u.js": "module.exports = (db) => { const r = require('express').Router(); return r; };\n"}),
], ids=lambda v: v[-50:] if isinstance(v, str) else "")
def test_common_correct_forms_stay_protected(tmp_path, js_mode, code, files):
    auth = _auth(tmp_path, js_mode, code, files)
    assert auth["state"] == "protected", auth
