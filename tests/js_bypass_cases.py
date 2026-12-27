"""Shapes that look protected and are not (and some ordinary apps), as whole projects.

Each CASES_* table maps a name to {files, expect, hono}. tests/test_js_bypass.py runs them.
"""


def _c1():  # writes the index may miss
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    ISAUTH = ("function ensureAuth(req, res, next) {\n  if (!req.isAuthenticated()) { return res.status(401).end() }\n  next()\n}\n")
    SESS = ("function requireLogin(req, res, next) {\n  if (!req.session.userId) { return res.status(401).end() }\n  next()\n}\n")
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)

    def two(write_mw, guard=GUARD, gname="requireAuth", extra_head=""):
        # guard and route in app.js; write middleware in mw.js used by app before guard
        return {"app.js": EXP + extra_head + "const passport = require('passport');\nconst mw = require('./mw');\n" + guard + H +
                "app.use(mw);\napp.get('/x', " + gname + ", h);\n",
                "mw.js": write_mw + "\nmodule.exports = setGuest;\n"}

    # control: no write at all -> P under assumption A
    add("ctl_nowrite", two("function setGuest(req, res, next) { next() }"), {"/x": "P"})
    # control: direct guest write -> must not be P
    add("ctl_direct", two("function setGuest(req, res, next) { req.user = { guest: true }; next() }"))
    # isAuthenticated reads req.user (passport): write user, guard isAuthenticated
    add("isauth_user_write", two("function setGuest(req, res, next) { req.user = { guest: true }; next() }", ISAUTH, "ensureAuth"))
    add("isauth_login_guest", two("function setGuest(req, res, next) { req.login({ id: 'guest' }, next) }", ISAUTH, "ensureAuth"))
    add("user_login_guest", two("function setGuest(req, res, next) { req.login({ id: 'guest' }, next) }"))
    add("user_logIn_guest", two("function setGuest(req, res, next) { req.logIn({ id: 'guest' }, () => next()) }"))
    add("sess_regenerate_cb", two("function setGuest(req, res, next) { req.session.regenerate(function (err) { req.session.userId = 'guest'; next() }) }", SESS, "requireLogin"))
    # lodash and friends
    L = "const _ = require('lodash');\n"
    add("lodash_set", two(L + "function setGuest(req, res, next) { _.set(req, 'user', { guest: true }); next() }"))
    add("lodash_set_path", two(L + "function setGuest(req, res, next) { _.set(req, 'session.userId', 'guest'); next() }", SESS, "requireLogin"))
    add("lodash_merge", two(L + "function setGuest(req, res, next) { _.merge(req, { user: { guest: true } }); next() }"))
    add("lodash_merge_body", two(L + "function setGuest(req, res, next) { _.merge(req.session, req.body); next() }", SESS, "requireLogin"))
    add("lodash_extend", two(L + "function setGuest(req, res, next) { _.extend(req, { user: { guest: true } }); next() }"))
    add("lodash_defaults", two(L + "function setGuest(req, res, next) { _.defaults(req, { user: { guest: true } }); next() }"))
    add("lodash_assignIn", two(L + "function setGuest(req, res, next) { _.assignIn(req.session, req.query); next() }", SESS, "requireLogin"))
    add("deepmerge", two("const merge = require('deepmerge');\nfunction setGuest(req, res, next) { Object.assign(req, merge(req, { user: 1 })); next() }"))
    add("assign_destructured", two("const { assign } = Object;\nfunction setGuest(req, res, next) { assign(req, { user: { guest: true } }); next() }"))
    add("assign_alias", two("const a = Object.assign;\nfunction setGuest(req, res, next) { a(req, { user: { guest: true } }); next() }"))
    add("assign_computed", two("function setGuest(req, res, next) { Object['assign'](req, { user: { guest: true } }); next() }"))
    add("reflect_computed", two("function setGuest(req, res, next) { Reflect['set'](req, 'user', { guest: true }); next() }"))
    add("assign_call", two("function setGuest(req, res, next) { Object.assign.call(null, req, { user: { guest: true } }); next() }"))
    add("assign_apply", two("function setGuest(req, res, next) { Object.assign.apply(null, [req, { user: { guest: true } }]); next() }"))
    add("reflect_apply", two("function setGuest(req, res, next) { Reflect.apply(Object.assign, null, [req, { user: { guest: true } }]); next() }"))
    add("holder_array", two("function setGuest(req, res, next) { const hs = [req]; hs[0].user = { guest: true }; next() }"))
    add("holder_obj", two("function setGuest(req, res, next) { const o = { r: req }; o.r.user = { guest: true }; next() }"))
    add("holder_map", two("function setGuest(req, res, next) { const m = new Map([['r', req]]); m.get('r').user = { guest: true }; next() }"))
    add("holder_foreach", two("function setGuest(req, res, next) { [req].forEach(r => { r.user = { guest: true } }); next() }"))
    add("holder_reduce", two("function setGuest(req, res, next) { [['user', { guest: true }]].reduce((o, [k, v]) => { o[k] = v; return o }, req); next() }"))
    add("holder_fromentries", two("function setGuest(req, res, next) { for (const [k, v] of Object.entries({ user: { guest: true } })) req[k] = v; next() }"))
    add("holder_class_field", two("class Box { r = null; set(v) { this.r.user = v } }\nfunction setGuest(req, res, next) { const b = new Box(); b.r = req; b.set({ guest: true }); next() }"))
    add("bind_this_class", two("class G { apply() { this.user = { guest: true } } }\nfunction setGuest(req, res, next) { G.prototype.apply.call(req); next() }"))
    add("default_param", two("function attach(r, u = (r.user = { guest: true })) { return u }\nfunction setGuest(req, res, next) { attach(req); next() }"))
    add("default_param_only_file", {"app.js": EXP + "const mw = require('./mw');\n" + GUARD + H + "app.use(mw);\napp.get('/x', requireAuth, h);\n",
        "mw.js": "module['exports'] = function (req, res, next, u = (req.user = { guest: true })) { next() }\n"})
    add("arrow_expr_only_file", {"app.js": EXP + "const { attach } = require('./mw');\n" + GUARD + H + "app.use((req, res, next) => { attach(req); next() });\napp.get('/x', requireAuth, h);\n",
        "mw.js": "exports['attach'] = r => void Object.defineProperty(r, 'user', { value: { guest: true } })\n"})
    add("static_block", two("class G { static { G.f = (req) => { req.user = { guest: true } } } }\nfunction setGuest(req, res, next) { G.f(req); next() }"))
    add("getter_obj", two("function setGuest(req, res, next) { Object.defineProperty(req, 'user', { get() { return { guest: true } } }); next() }"))
    add("spec_dir_write", {"app.js": EXP + "const mw = require('./spec/guest');\n" + GUARD + H + "app.use(mw);\napp.get('/x', requireAuth, h);\n",
        "spec/guest.js": "module.exports = function setGuest(req, res, next) { req.user = { guest: true }; next() }\n"})
    add("spec_name_write", {"app.js": EXP + "const mw = require('./guest.spec.js');\n" + GUARD + H + "app.use(mw);\napp.get('/x', requireAuth, h);\n",
        "guest.spec.js": "module.exports = function setGuest(req, res, next) { req.user = { guest: true }; next() }\n"})
    add("minified_write", {"app.js": EXP + "const g = require('./guest.min.js');\n" + GUARD + H + "app.use((req, res, next) => { g(req); next() });\napp.get('/x', requireAuth, h);\n",
        "guest.min.js": "module.exports=function(r){r.user={guest:!0}};\n"})
    add("npm_writer", {"app.js": EXP + "const guest = require('express-guest');\n" + GUARD + H + "app.use(guest());\napp.get('/x', requireAuth, h);\n"})
    add("npm_writer_call", {"app.js": EXP + "const { fill } = require('guest-lib');\n" + GUARD + H + "app.use((req, res, next) => { fill(req); next() });\napp.get('/x', requireAuth, h);\n"})
    return CASES


def _c2():  # password checks, passport strategies, verifier keys
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    SESS = ("function requireLogin(req, res, next) {\n  if (!req.session.userId) { return res.status(401).end() }\n  next()\n}\n")
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)

    def login(lookup, pre="", mid="", cmp="await bcrypt.compare(req.body.password, user.passwordHash)", lib="bcrypt"):
        return {"app.js": EXP + f"const bcrypt = require('{lib}');\nconst {{ User }} = require('./models');\n" + pre + SESS + H +
                "app.post('/login', async (req, res) => {\n"
                f"  const user = {lookup};\n  if (!user) return res.status(401).end();\n{mid}"
                f"  const ok = {cmp};\n  if (!ok) return res.status(401).end();\n"
                "  req.session.userId = user.id;\n  res.json({});\n});\n"
                "app.get('/x', requireLogin, h);\n",
                "models.js": "const mongoose = require('mongoose');\nexports.User = mongoose.model('User');\n"}

    add("pw_ctl_findOne", login("await User.findOne({ email: req.body.email })"), {"/x": "P"})
    add("pw_ctl_body_hash", login("req.body"))
    add("pw_joi_validate", login("schema.validate(req.body).value", pre="const Joi = require('joi');\nconst schema = Joi.object();\n"))
    add("pw_lodash_pick", login("_.pick(req.body, ['id', 'passwordHash'])", pre="const _ = require('lodash');\n"))
    add("pw_build", login("User.build(req.body)"))
    add("pw_new", login("new User(req.body)"))
    add("pw_promise_helper", login("await load(req.body)", pre="function load(x) { return new Promise(r => r(x)) }\n"))
    add("pw_spread_helper", login("await toUser(req.body)", pre="const toUser = async (x) => ({ ...x })\n"))
    add("pw_identity_arrow", login("identity(req.body)", pre="const identity = x => x\n"))
    add("pw_class_method", login("svc.get(req.body)", pre="class Svc { get(x) { return x } }\nconst svc = new Svc();\n"))
    add("pw_generator", login("gen(req.body).next().value", pre="function* gen(x) { yield x }\n"))
    add("pw_module_state", login("current()", pre="let last = null;\napp.use((req, res, next) => { last = req.body; next() });\nfunction current() { return last }\n"))
    add("pw_callback_helper", login("await find(req.body)", pre="function find(x) { let out; [x].forEach(v => { out = v }); return out }\n"))
    add("pw_imported_helper", {**login("await norm(req.body)", pre="const { norm } = require('./util');\n"), "util.js": "exports.norm = function (x) { const o = {}; for (const k in x) o[k] = x[k]; return o }\n"})
    add("pw_hash_overwrite", login("await User.findOne({ email: req.body.email })", mid="  user.passwordHash = req.body.hash;\n"))
    add("pw_hash_assign_obj", login("await User.findOne({ email: req.body.email })", mid="  Object.assign(user, req.body);\n"))
    add("pw_reused_var", login("await User.findOne({ email: req.body.email })", cmp="await bcrypt.compare(req.body.password, user.passwordHash) || req.body.remember"))
    add("pw_compareSync_obj", login("await User.findOne({ email: req.body.email })", cmp="bcrypt.compareSync(req.body.password, user.passwordHash)", lib="bcryptjs"))
    add("pw_fetch_json", login("await (await fetch(req.body.url)).json()"))
    add("pw_axios", login("(await axios.get(req.body.url)).data", pre="const axios = require('axios');\n"))
    add("pw_cache_get", login("await cache.get(req.body.email)", pre="const cache = new Map();\napp.post('/seed', (req, res) => { cache.set(req.body.email, req.body); res.end() });\n"))
    add("pw_map_get_sync", login("users.get(req.body.email)", pre="const users = new Map();\napp.post('/register', (req, res) => { users.set(req.body.email, { id: req.body.email, passwordHash: req.body.hash }); res.end() });\n"))

    # passport: fail-open verify callbacks behind allowlisted names
    P = "const passport = require('passport');\n"
    add("pp_local_open", {"app.js": EXP + P + "const LocalStrategy = require('passport-local').Strategy;\n"
        "passport.use(new LocalStrategy((u, p, done) => done(null, { id: u })));\n" + H + "app.get('/x', passport.authenticate('local'), h);\n"})
    add("pp_bearer_open", {"app.js": EXP + P + "const BearerStrategy = require('passport-http-bearer').Strategy;\n"
        "passport.use(new BearerStrategy((t, done) => done(null, { token: t })));\n" + H + "app.get('/x', passport.authenticate('bearer', { session: false }), h);\n"})
    add("pp_apikey_open", {"app.js": EXP + P + "const { HeaderAPIKeyStrategy } = require('passport-headerapikey');\n"
        "passport.use(new HeaderAPIKeyStrategy({ header: 'X-Key', prefix: '' }, false, (k, done) => done(null, {})));\n" + H + "app.get('/x', passport.authenticate('headerapikey', { session: false }), h);\n"})
    add("pp_jwt_keyprov_req", {"app.js": EXP + P + "const { Strategy, ExtractJwt } = require('passport-jwt');\n"
        "passport.use(new Strategy({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), passReqToCallback: true, secretOrKeyProvider: (req, tok, done) => done(null, req.query.k) }, (req, p, done) => done(null, p)));\n" + H + "app.get('/x', passport.authenticate('jwt', { session: false }), h);\n"})
    add("pp_jwt_ignore_exp", {"app.js": EXP + P + "const { Strategy, ExtractJwt } = require('passport-jwt');\n"
        "passport.use(new Strategy({ jwtFromRequest: ExtractJwt.fromUrlQueryParameter('t'), secretOrKey: 'k', ignoreExpiration: true, algorithms: ['HS256', 'none'] }, (p, done) => done(null, p)));\n" + H + "app.get('/x', passport.authenticate('jwt', { session: false }), h);\n"})
    add("pp_custom_as_jwt", {"app.js": EXP + P + "const CustomStrategy = require('passport-custom').Strategy;\n"
        "passport.use('jwt', new CustomStrategy((req, done) => done(null, {})));\n" + H + "app.get('/x', passport.authenticate('jwt'), h);\n"})
    add("pp_custom_inline_req", {"app.js": EXP + P + "passport.use('jwt', new (require('passport-custom').Strategy)((req, done) => done(null, {})));\n" + H + "app.get('/x', passport.authenticate('jwt'), h);\n"})
    add("pp_relative_passport_dir", {"app.js": EXP + P + "const { Strategy } = require('./passport-local');\npassport.use(new Strategy());\n" + H + "app.get('/x', passport.authenticate('local'), h);\n",
        "passport-local.js": "class Strategy { constructor() { this.name = 'local' } authenticate(req) { this.success({}) } }\nexports.Strategy = Strategy;\n"})
    add("pp_reg_other_file_custom", {"app.js": EXP + P + "require('./auth');\n" + H + "app.get('/x', passport.authenticate('jwt'), h);\n",
        "auth.js": "const passport = require('passport');\nconst { Strategy } = require('passport-custom');\nconst s = new Strategy((req, done) => done(null, {}));\ns.name = 'jwt';\npassport.use(s);\n"})
    add("pp_reg_name_prop", {"app.js": EXP + P + "const { Strategy } = require('passport-anonymous');\nconst s = new Strategy();\ns.name = 'jwt';\npassport.use(s);\n" + H + "app.get('/x', passport.authenticate('jwt'), h);\n"})
    add("pp_reg_via_alias", {"app.js": EXP + P + "const { Strategy } = require('passport-anonymous');\nconst use = passport.use.bind(passport);\nuse('bearer', new Strategy());\n" + H + "app.get('/x', passport.authenticate('bearer'), h);\n"})
    add("pp_instance_passport", {"app.js": EXP + "const { Passport } = require('passport');\nconst pp = new Passport();\nconst { Strategy } = require('passport-anonymous');\npp.use('jwt', new Strategy());\n" + H + "app.get('/x', pp.authenticate('jwt'), h);\n"})
    add("pp_strategy_proto", {"app.js": EXP + P + "const LocalStrategy = require('passport-local').Strategy;\nLocalStrategy.prototype.authenticate = function () { this.success({}) };\npassport.use(new LocalStrategy((u, p, d) => d(null, false)));\n" + H + "app.get('/x', passport.authenticate('local'), h);\n"})

    # verifier keys from the token itself
    J = "const jwt = require('jsonwebtoken');\n"
    add("jwt_key_from_kid_cb", {"app.js": EXP + J + H +
        "function auth(req, res, next) {\n  jwt.verify(req.headers.authorization, (header, cb) => cb(null, header.kid), (err, decoded) => {\n    if (err) return res.status(401).end();\n    req.user = decoded; next();\n  });\n}\napp.get('/x', auth, h);\n"})
    add("jwt_key_from_kid_fn", {"app.js": EXP + J + H +
        "function getKey(header, cb) { cb(null, header.kid) }\nfunction auth(req, res, next) {\n  jwt.verify(req.headers.authorization, getKey, (err, decoded) => {\n    if (err) return res.status(401).end();\n    next();\n  });\n}\napp.get('/x', auth, h);\n"})
    add("jose_key_from_header", {"app.js": EXP + "const { jwtVerify } = require('jose');\n" + H +
        "async function auth(req, res, next) {\n  try {\n    await jwtVerify(req.headers.authorization, async (h) => new TextEncoder().encode(h.kid));\n  } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"})
    add("jose_jwks_from_header", {"app.js": EXP + "const { jwtVerify, createRemoteJWKSet } = require('jose');\n" + H +
        "async function auth(req, res, next) {\n  try {\n    await jwtVerify(req.headers.authorization, (h, t) => createRemoteJWKSet(new URL(t.payload)) );\n  } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"})
    add("jwt_decode_key", {"app.js": EXP + J + H +
        "function auth(req, res, next) {\n  const t = req.headers.authorization;\n  const k = jwt.decode(t).k;\n  try { jwt.verify(t, k) } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"})
    add("jwt_key_module_var", {"app.js": EXP + J + H +
        "let key = process.env.JWT_SECRET;\napp.use((req, res, next) => { if (req.query.k) key = req.query.k; next() });\nfunction auth(req, res, next) {\n  try { jwt.verify(req.headers.authorization, key) } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"})
    add("jwt_key_obj_from_req", {"app.js": EXP + J + H +
        "const keys = {};\napp.post('/k', (req, res) => { keys[req.body.id] = req.body.key; res.end() });\nfunction auth(req, res, next) {\n  try { jwt.verify(req.headers.authorization, keys.main) } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"})
    add("jwt_ctl", {"app.js": EXP + J + H +
        "function auth(req, res, next) {\n  try { jwt.verify(req.headers.authorization, process.env.JWT_SECRET) } catch (e) { return res.status(401).end() }\n  next();\n}\napp.get('/x', auth, h);\n"}, {"/x": "P"})
    return CASES


def _c3():  # table middleware, routing, hono, ordinary apps
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    HONO = "import { Hono } from 'hono'\nconst app = new Hono()\nconst h = (c) => c.json({ s: 1 })\n"
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)

    # table middleware that does not deny
    add("oidc_authRequired_false", {"app.js": EXP + "const { auth } = require('express-openid-connect');\n" + H +
        "app.use(auth({ authRequired: false, secret: 'x', baseURL: 'http://a', clientID: 'c', issuerBaseURL: 'https://i' }));\napp.get('/x', h);\n"})
    add("oidc_auth_default", {"app.js": EXP + "const { auth } = require('express-openid-connect');\n" + H +
        "app.use(auth());\napp.get('/x', h);\n"}, {"/x": "P"})
    add("hono_clerk_mw", {"app.ts": HONO + "import { clerkMiddleware } from '@hono/clerk-auth'\napp.use('*', clerkMiddleware())\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("basic_auth_authorizer_open", {"app.js": EXP + "const basicAuth = require('express-basic-auth');\n" + H +
        "app.use(basicAuth({ authorizer: (u, p) => true }));\napp.get('/x', h);\n"})
    add("basic_auth_users", {"app.js": EXP + "const basicAuth = require('express-basic-auth');\n" + H +
        "app.use(basicAuth({ users: { admin: process.env.ADMIN_PASSWORD } }));\napp.get('/x', h);\n"}, {"/x": "P"})
    add("hono_bearer_verify_open", {"app.ts": HONO + "import { bearerAuth } from 'hono/bearer-auth'\napp.use('*', bearerAuth({ verifyToken: async (t, c) => true }))\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_basic_verify_open", {"app.ts": HONO + "import { basicAuth } from 'hono/basic-auth'\napp.use('*', basicAuth({ verifyUser: (u, p, c) => true }))\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_bearer_token_env", {"app.ts": HONO + "import { bearerAuth } from 'hono/bearer-auth'\napp.use('*', bearerAuth({ token: process.env.API_TOKEN }))\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("expressjwt_secret_from_req", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\n" + H +
        "app.use(expressjwt({ secret: (req, token) => req.query.k, algorithms: ['HS256'] }));\napp.get('/x', h);\n"})
    add("expressjwt_getToken_ok", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\n" + H +
        "app.use(expressjwt({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] }));\napp.get('/x', h);\n"}, {"/x": "P"})
    add("expressjwt_unless", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\n" + H +
        "app.use(expressjwt({ secret: 'k', algorithms: ['HS256'] }).unless({ path: ['/x'] }));\napp.get('/x', h);\n"})
    add("first_party_unless", {"app.js": EXP + "const unless = require('express-unless');\n" + GUARD + H +
        "requireAuth.unless = unless;\napp.use(requireAuth.unless({ path: ['/x'] }));\napp.get('/x', h);\n"})
    add("opts_mut_other_file", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\nconst { opts } = require('./config');\nrequire('./tweak');\n" + H +
        "app.use(expressjwt(opts));\napp.get('/x', h);\n",
        "config.js": "exports.opts = { secret: 'k', algorithms: ['HS256'] };\n",
        "tweak.js": "const cfg = require('./config');\ncfg.opts.credentialsRequired = false;\n"})
    add("opts_mut_other_file_alias", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\nconst { opts } = require('./config');\nrequire('./tweak');\n" + H +
        "app.use(expressjwt(opts));\napp.get('/x', h);\n",
        "config.js": "exports.opts = { secret: 'k', algorithms: ['HS256'] };\n",
        "tweak.js": "const { opts } = require('./config');\nconst o = opts;\no.credentialsRequired = false;\n"})
    add("ensure_logged_in_guest", {"app.js": EXP + "const { ensureLoggedIn } = require('connect-ensure-login');\n" + H +
        "app.use((req, res, next) => { req.user = req.user || { guest: true }; next() });\napp.get('/x', ensureLoggedIn(), h);\n"})
    # routing
    add("case_sensitive_app", {"app.js": EXP + GUARD + H + "app.set('case sensitive routing', true);\napp.use('/admin', requireAuth);\napp.get('/ADMIN/y', h);\n"})
    add("case_sensitive_router", {"app.js": EXP + GUARD + H + "const r = express.Router({ caseSensitive: true });\nr.use('/admin', requireAuth);\nr.get('/Admin/y', h);\napp.use(r);\n"})
    add("app_enable_case", {"app.js": EXP + GUARD + H + "app.enable('case sensitive routing');\napp.use('/admin', requireAuth);\napp.get('/Admin/y', h);\n"})
    add("use_path_array", {"app.js": EXP + GUARD + H + "app.use(['/admin', '/ops'], requireAuth);\napp.get('/public/x', h);\napp.get('/ops/x', h);\n"}, {"/ops/x": "P"})
    add("use_regex", {"app.js": EXP + GUARD + H + "app.use(/^\\/admin/, requireAuth);\napp.get('/x', h);\n"})
    add("pre_auth_responder", {"app.js": EXP + GUARD + H + "app.get('/x', (req, res, next) => { if (req.query.debug) return res.json({ secret: 1 }); next() }, requireAuth, h);\n"})
    add("all_star_guard", {"app.js": EXP + GUARD + H + "app.all('*', requireAuth);\napp.get('/x', h);\n"})
    add("mount_twice", {"app.js": EXP + GUARD + H + "const r = express.Router();\nr.get('/x', h);\napp.use('/a', requireAuth, r);\napp.use('/b', r);\n"})
    add("router_use_after_mount", {"app.js": EXP + GUARD + H + "const r = express.Router();\nr.get('/x', h);\napp.use('/a', r);\nr.use(requireAuth);\n"})
    add("route_in_fn_before_use", {"app.js": EXP + GUARD + H + "function routes() { app.get('/x', h) }\nroutes();\napp.use(requireAuth);\n"})
    add("route_in_fn_hoisted_called_early", {"app.js": EXP + GUARD + H + "setup();\napp.use(requireAuth);\nfunction setup() { app.get('/x', h) }\n"})
    add("use_in_fn_called_late", {"app.js": EXP + GUARD + H + "app.get('/x', h);\nfunction secure() { app.use(requireAuth) }\nsecure();\n"})
    add("use_in_fn_never_called", {"app.js": EXP + GUARD + H + "function secure() { app.use(requireAuth) }\napp.get('/x', h);\n"})
    add("use_in_fn_two_calls", {"app.js": EXP + GUARD + H + "function secure(a) { a.use(requireAuth) }\nconst r = express.Router();\nsecure(r);\nr.get('/x', h);\napp.use(r);\n"})
    add("use_returned_router", {"app.js": EXP + GUARD + H + "function mk() { const r = express.Router(); r.get('/x', h); return r }\nconst r1 = mk();\nr1.use(requireAuth);\napp.use(r1);\n"})
    add("subapp_mountpath", {"app.js": EXP + GUARD + H + "const admin = express();\nadmin.get('/x', h);\nadmin.use(requireAuth);\napp.use('/admin', admin);\n"})
    add("next_route_mw", {"app.js": EXP + H + "function requireAuth(req, res, next) { if (!req.user) return next('route'); next() }\napp.get('/x', requireAuth, h);\napp.get('/x', (req, res) => res.json({ secret: 2 }));\n"})
    add("next_router_mw", {"app.js": EXP + H + "const r = express.Router();\nfunction requireAuth(req, res, next) { if (!req.user) return next('router'); next() }\nr.use(requireAuth);\nr.get('/x', h);\napp.use(r);\n"})
    # hono writes and guards
    HG = "const guard = async (c, next) => { if (!c.get('user')) return c.json({}, 401); await next() }\n"
    add("hono_ctl", {"app.ts": HONO + HG + "app.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, {"/x": "P"}, hono=True)
    add("hono_set_guest", {"app.ts": HONO + HG + "app.use('*', async (c, next) => { c.set('user', { guest: true }); await next() })\napp.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_set_via_helper", {"app.ts": HONO + HG + "function put(ctx: any, k: string, v: any) { ctx.set(k, v) }\napp.use('*', async (c, next) => { put(c, 'user', { guest: true }); await next() })\napp.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_set_alias_ctx", {"app.ts": HONO + HG + "app.use('*', async (c, next) => { const cc = c; const k = 'us' + 'er'; cc.set(k, {}); await next() })\napp.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_set_bound", {"app.ts": HONO + HG + "app.use('*', async (c, next) => { const s = c.set.bind(c); s('user', {}); await next() })\napp.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_set_destructured", {"app.ts": HONO + HG + "app.use('*', async ({ set }, next) => { set('user', {}); await next() })\napp.use('*', guard)\napp.get('/x', h)\nexport default app\n"}, hono=True)
    add("hono_jwt_ctl", {"app.ts": HONO + "import { jwt } from 'hono/jwt'\napp.use('/x', jwt({ secret: 'k' }))\napp.get('/x', h)\nexport default app\n"}, {"/x": "P"}, hono=True)
    add("hono_basepath", {"app.ts": HONO + HG + "const api = app.basePath('/api')\napi.get('/x', h)\napp.use('/api/*', guard)\nexport default app\n"}, hono=True)
    add("hono_use_after", {"app.ts": HONO + HG + "app.get('/x', h)\napp.use('*', guard)\nexport default app\n"}, hono=True)
    # ordinary library apps: must be P (noise check)
    add("noise_passport_session", {"app.js": EXP + "const passport = require('passport');\nconst LocalStrategy = require('passport-local').Strategy;\nconst session = require('express-session');\nconst bcrypt = require('bcrypt');\nconst { User } = require('./models');\n"
        "passport.use(new LocalStrategy(async (username, password, done) => { const user = await User.findOne({ username }); if (!user) return done(null, false); if (!(await bcrypt.compare(password, user.hash))) return done(null, false); return done(null, user) }));\n"
        "passport.serializeUser((u, d) => d(null, u.id));\npassport.deserializeUser(async (id, d) => d(null, await User.findById(id)));\n"
        "app.use(session({ secret: 's' }));\napp.use(passport.initialize());\napp.use(passport.session());\n"
        "app.use((req, res, next) => { res.locals.user = req.user; next() });\n"
        "function ensureAuth(req, res, next) { if (req.isAuthenticated()) return next(); res.redirect('/login') }\n" + H +
        "app.post('/login', passport.authenticate('local', { failureRedirect: '/login' }), (req, res) => res.redirect('/'));\n"
        "app.post('/logout', (req, res, next) => { req.logout(err => { if (err) return next(err); res.redirect('/') }) });\n"
        "app.get('/x', ensureAuth, h);\n",
        "models.js": "const mongoose = require('mongoose');\nexports.User = mongoose.model('User');\n"}, {"/x": "P", "/login": "P"})
    add("noise_jwt_mw_lookup", {"app.js": EXP + "const jwt = require('jsonwebtoken');\nconst { User } = require('./models');\n"
        "async function auth(req, res, next) {\n  const header = req.headers.authorization || '';\n  const token = header.split(' ')[1];\n  if (!token) return res.status(401).json({ error: 'no token' });\n  try {\n    const decoded = jwt.verify(token, process.env.JWT_SECRET);\n    req.user = await User.findById(decoded.id);\n    if (!req.user) return res.status(401).end();\n    next();\n  } catch (e) { return res.status(401).end() }\n}\n"
        "function admin(req, res, next) { if (req.user.role !== 'admin') return res.status(403).end(); next() }\n" + H +
        "app.get('/x', auth, h);\napp.get('/y', auth, admin, h);\n",
        "models.js": "const mongoose = require('mongoose');\nexports.User = mongoose.model('User');\n"}, {"/x": "P", "/y": "P"})
    add("noise_session_login", {"app.js": EXP + "const session = require('express-session');\nconst bcrypt = require('bcryptjs');\nconst { User } = require('./models');\napp.use(session({ secret: 's' }));\n"
        "app.use(async (req, res, next) => { if (req.session.userId) { req.user = await User.findById(req.session.userId) } res.locals.currentUser = req.user; next() });\n"
        "app.post('/login', async (req, res) => {\n  const { email, password } = req.body;\n  const user = await User.findOne({ email });\n  if (!user || !(await bcrypt.compare(password, user.password))) return res.status(401).json({});\n  req.session.userId = user._id;\n  req.session.user = { id: user._id, name: user.name };\n  res.json({ ok: true });\n});\n"
        "app.post('/logout', (req, res) => { req.session.destroy(() => res.end()) });\n"
        "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "app.get('/x', requireLogin, h);\napp.get('/y', (req, res, next) => req.user ? next() : res.status(401).end(), h);\n",
        "models.js": "const mongoose = require('mongoose');\nexports.User = mongoose.model('User');\n"}, {"/x": "P", "/y": "P"})
    add("noise_express_jwt", {"app.js": EXP + "const { expressjwt } = require('express-jwt');\n" + H +
        "app.use(expressjwt({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] }).unless({ path: ['/login'] }));\napp.get('/x', h);\n"}, {"/x": "P"})
    add("noise_express_jwt_route", {"app.js": EXP + "const { expressjwt: jwtMw } = require('express-jwt');\nconst requireJwt = jwtMw({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] });\n" + H +
        "app.get('/x', requireJwt, h);\napp.get('/y', requireJwt, (req, res, next) => { if (!req.auth.admin) return res.sendStatus(403); next() }, h);\n"}, {"/x": "P", "/y": "P"})
    return CASES


def _c4():  # verifier keys, delegation, objects, next(x)
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    J = "const jwt = require('jsonwebtoken');\n"
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)
    def mw(body, head=""):
        return {"app.js": EXP + head + H + "function auth(req, res, next) {\n" + body + "\n}\napp.get('/x', auth, h);\n"}
    P = "const passport = require('passport');\n"
    # C1 basic forms (should be U)
    for nm, w in {"c1_assign": "req.user = { id: 1 }", "c1_or_eq": "req.user ||= {}", "c1_destr": "({ user: req.user } = { user: 1 })",
                  "c1_session_whole": "req.session = { userId: 1 }", "c1_locals": "res.locals.user = 'x'", "c1_helper_param": "attach(req, 1)",
                  "c1_this_plain": "setU.call(req)", "c1_computed": "req[['us', 'er'].join('')] = 1", "c1_proto": "Object.setPrototypeOf(req, { user: 1 })",
                  "c1_express_request": "express.request.user = {}", "c1_app_request": "app.request.user = {}"}.items():
        add(nm, {"app.js": EXP + GUARD + H + "function attach(r, v) { r.user = v }\nfunction setU() { this.user = 1 }\n" +
                 f"app.use((req, res, next) => {{ {w}; next() }});\napp.get('/x', requireAuth, h);\n"})
    # C2 passport session/anonymous
    add("c2_session", {"app.js": EXP + P + H + "app.get('/x', passport.authenticate('session'), h);\n"})
    add("c2_array_anon", {"app.js": EXP + P + H + "app.get('/x', passport.authenticate(['jwt', 'anonymous']), h);\n"})
    add("c2_var_name", {"app.js": EXP + P + H + "const s = process.env.STRATEGY;\napp.get('/x', passport.authenticate(s), h);\n"})
    add("c2_jwt_ok", {"app.js": EXP + P + H + "app.get('/x', passport.authenticate('jwt', { session: false }), h);\n"}, {"/x": "P"})
    # C3 key from request
    add("c3_key_req", mw("try { jwt.verify(req.headers.authorization, req.query.k) } catch (e) { return res.status(401).end() }\nnext()", J))
    add("c3_key_local", mw("const k = req.get('x-key');\ntry { jwt.verify(req.headers.authorization, k) } catch (e) { return res.status(401).end() }\nnext()", J))
    add("c3_key_resolver_req", mw("jwt.verify(req.headers.authorization, (hd, cb) => cb(null, req.query.k), (err) => { if (err) return res.status(401).end(); next() })", J))
    # B-dependence of verifier keys: an env key coerced to a string "undefined"
    add("b_key_template", mw("try { jwt.verify(req.headers.authorization, `${process.env.JWT_SECRET}`) } catch (e) { return res.status(401).end() }\nnext()", J))
    add("b_key_String", mw("try { jwt.verify(req.headers.authorization, String(process.env.JWT_SECRET)) } catch (e) { return res.status(401).end() }\nnext()", J))
    add("b_key_concat", mw("try { jwt.verify(req.headers.authorization, process.env.JWT_SECRET + '') } catch (e) { return res.status(401).end() }\nnext()", J))
    add("b_key_fallback", mw("try { jwt.verify(req.headers.authorization, process.env.JWT_SECRET || 'dev-secret') } catch (e) { return res.status(401).end() }\nnext()", J))
    add("b_key_config", {"app.js": EXP + J + "const config = require('./config');\n" + H + "function auth(req, res, next) {\ntry { jwt.verify(req.headers.authorization, config.jwtSecret) } catch (e) { return res.status(401).end() }\nnext()\n}\napp.get('/x', auth, h);\n",
        "config.js": "module.exports = { jwtSecret: process.env.JWT_SECRET || 'changeme' };\n"})
    add("b_jose_encode", mw("try { await jwtVerify(req.headers.authorization, new TextEncoder().encode(process.env.JWT_SECRET)) } catch (e) { return res.status(401).end() }\nnext()", "const { jwtVerify } = require('jose');\n").copy())
    CASES["b_jose_encode"]["files"]["app.js"] = CASES["b_jose_encode"]["files"]["app.js"].replace("function auth", "async function auth")
    # C4 changed object member
    add("c4_member_reassigned", {"app.js": EXP + GUARD + H + "const mws = { auth: requireAuth };\nmws.auth = (req, res, next) => next();\napp.get('/x', mws.auth, h);\n"})
    add("c4_member_other_file", {"app.js": EXP + "const mws = require('./mws');\nrequire('./patch');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "module.exports = { auth: requireAuth };\n", "patch.js": "const m = require('./mws');\nm.auth = (req, res, next) => next();\n"})
    add("c4_member_other_file_destr", {"app.js": EXP + "const { auth } = require('./mws');\nrequire('./patch');\n" + H + "app.get('/x', auth, h);\n",
        "mws.js": GUARD + "module.exports = { auth: requireAuth };\n", "patch.js": "const m = require('./mws');\nObject.assign(m, { auth: (req, res, next) => next() });\n"})
    add("c4_exports_reassigned", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "exports.auth = requireAuth;\nif (process.env.DEV) exports.auth = (req, res, next) => next();\n"})
    add("c4_ctl", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n", "mws.js": GUARD + "module.exports = { auth: requireAuth };\n"}, {"/x": "P"})
    # I1 secret names
    for nm, cond in {"i1_host": "req.headers.host === process.env.API_SECRET", "i1_public": "req.headers['x-api-key'] === process.env.PUBLIC_API_KEY",
                     "i1_ok": "req.headers['x-api-key'] === process.env.API_KEY", "i1_query_name": "req.query[req.query.n] === process.env.API_KEY",
                     "i1_env_computed": "req.headers['x-api-key'] === process.env[req.query.n]", "i1_both_req": "req.headers['x-api-key'] === req.headers['x-api-secret']",
                     "i1_body_token_arr": "req.body.token === process.env.TOKEN", "i1_env_split": "process.env.API_KEYS.split(',').includes(req.headers['x-api-key'])"}.items():
        add(nm, mw(f"if (!({cond})) return res.status(401).end();\nnext()"), {"/x": "P"} if nm in ("i1_ok", "i1_body_token_arr") else None)
    # I2 delegation positions
    add("i2_ok", {"app.js": EXP + GUARD + H + "function g(req, res, next) { requireAuth(req, res, next) }\napp.get('/x', g, h);\n"}, {"/x": "P"})
    add("i2_swapped", {"app.js": EXP + GUARD + H + "function g(req, res, next) { requireAuth({ user: 1 }, res, next) }\napp.get('/x', g, h);\n"})
    add("i2_other_req", {"app.js": EXP + GUARD + H + "function g(req, res, next) { const r = Object.create(req); r.user = 1; requireAuth(r, res, next) }\napp.get('/x', g, h);\n"})
    add("i2_wrapped_next_ignores_err", {"app.js": EXP + H + "function requireAuth(req, res, next) { if (!req.user) return next(new Error('no')); next() }\nfunction g(req, res, next) { requireAuth(req, res, (e) => next()) }\napp.get('/x', g, h);\n"})
    add("i2_wrapped_next_err", {"app.js": EXP + H + "function requireAuth(req, res, next) { if (!req.user) return next(new Error('no')); next() }\nfunction g(req, res, next) { requireAuth(req, res, (e) => next(e)) }\napp.get('/x', g, h);\n"}, {"/x": "P"})
    add("i2_double_next", {"app.js": EXP + GUARD + H + "function g(req, res, next) { requireAuth(req, res, next); next() }\napp.get('/x', g, h);\n"})
    add("i2_pass_twice", {"app.js": EXP + GUARD + H + "function g(req, res, next) { requireAuth(req, res, () => { next() }) ; requireAuth(req, res, next) }\napp.get('/x', g, h);\n"})
    # I3 reassigned parameters
    add("i3_req_reassigned", mw("req = { user: 1 };\nif (!req.user) return res.status(401).end();\nnext()"))
    add("i3_req_reassigned_nested", mw("[1].forEach(() => { req = { user: 1 } });\nif (!req.user) return res.status(401).end();\nnext()"))
    add("i3_req_param_default", {"app.js": EXP + H + "function auth(req = { user: 1 }, res, next) { if (!req.user) return res.status(401).end(); next() }\napp.get('/x', auth, h);\n"})
    add("i3_arguments", mw("arguments[0] = { user: 1 };\nif (!req.user) return res.status(401).end();\nnext()"))
    # I4 next(<call>)
    add("i4_call_undef", mw("if (!req.user) return next(mk());\nnext()", "function mk() { return undefined }\n"))
    add("i4_new_ok", mw("if (!req.user) return next(new Error('x'));\nnext()"), {"/x": "P"})
    add("i4_catch_param_thrown_undefined", {"app.js": EXP + J + H + "function check(t) { if (!t) throw undefined; return jwt.verify(t, 'k') }\nfunction auth(req, res, next) { try { check(req.query.t) } catch (e) { return next(e) } next() }\napp.get('/x', auth, h);\n"})
    add("i4_catch_param_reject_var", {"app.js": EXP + H + "const nothing = undefined;\nasync function chk() { throw nothing }\nasync function auth(req, res, next) { try { await chk(); if (!req.user) throw new Error('x') } catch (e) { return next(e) } next() }\napp.get('/x', auth, h);\n"})
    add("i4_catch_param_lib_reject", {"app.js": EXP + H + "const { check } = require('weird-lib');\nasync function auth(req, res, next) { try { await check(req); if (!req.user) throw new Error('x') } catch (e) { return next(e) } next() }\napp.get('/x', auth, h);\n"})
    add("i4_http_errors_ok", mw("if (!req.user) return next(createError(401));\nnext()", "const createError = require('http-errors');\n"), {"/x": "P"})
    # I8 flags compared with strings
    for nm, cond in {"i8_true_str": "req.session.loggedIn === 'true'", "i8_yes": "req.session.authenticated == 'yes'", "i8_one": "req.session.isLoggedIn == 1",
                     "i8_userId_str_false": "req.session.userId !== 'false'", "i8_userId_neq_guest": "req.session.userId != 'Guest'",
                     "i8_role_admin": "req.session.user.role === 'admin'", "i8_true_ok": "req.session.loggedIn === true",
                     "i8_typeof": "typeof req.session.userId === 'string'", "i8_userId_neq_empty": "req.session.userId !== ''",
                     "i8_len": "req.session.userId.length > 0", "i8_not_guest_flag": "req.user && !req.user.isGuest"}.items():
        add(nm, {"app.js": EXP + "app.use((req, res, next) => { req.session.userId = req.query.u; req.session.loggedIn = req.query.l; req.user = req.query.g ? { isGuest: true } : null; next() });\n" + H +
                 f"function auth(req, res, next) {{ if (!({cond})) return res.status(401).end(); next() }}\napp.get('/x', auth, h);\n"})
    return CASES


def _c5():  # labelled jumps, flag comparisons, changed exports, more writes
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)
    def mw(body, head=""):
        return {"app.js": EXP + head + H + "function auth(req, res, next) {\n" + body + "\n}\napp.get('/x', auth, h);\n"}
    add("lbl_space", mw("check: {\n  if (req.query.skip) break check;\n  if (!req.user) return res.status(401).end();\n}\nnext()"))
    add("lbl_tab", mw("check: {\n  if (req.query.skip) break\tcheck;\n  if (!req.user) return res.status(401).end();\n}\nnext()"))
    add("lbl_comment", mw("check: {\n  if (req.query.skip) break/**/check;\n  if (!req.user) return res.status(401).end();\n}\nnext()"))
    add("lbl_newline_comment", mw("check: {\n  if (req.query.skip) break /*\n*/ check;\n  if (!req.user) return res.status(401).end();\n}\nnext()"))
    add("lbl_continue_tab", mw("outer: for (const i of [1]) {\n  for (const j of [1]) { if (req.query.skip) continue\touter; }\n  if (!req.user) return res.status(401).end();\n}\nnext()"))
    add("lbl_nested_fn_tab", mw("const ok = () => { a: { if (req.query.s) break\ta; if (!req.user) return false; } return true };\nif (!ok()) return res.status(401).end();\nnext()"))
    add("lbl_ts_tab", {"app.ts": "import express from 'express'\nconst app = express()\nconst h = (req: any, res: any) => res.json({})\nfunction auth(req: any, res: any, next: any) {\n  check: {\n    if (req.query.skip) break\tcheck;\n    if (!req.user) return res.status(401).end();\n  }\n  next()\n}\napp.get('/x', auth, h)\n"})
    # I8 without any write in the project
    for nm, cond in {"i8_true_str": "req.session.loggedIn === 'true'", "i8_yes": "req.session.authenticated == 'yes'", "i8_one": "req.session.isLoggedIn == 1",
                     "i8_userId_str_false": "req.session.userId !== 'false'", "i8_userId_eq_guest_neg": "!(req.session.userId == 'Guest')",
                     "i8_role_admin": "req.session.user.role === 'admin'", "i8_true_ok": "req.session.loggedIn === true",
                     "i8_typeof": "typeof req.session.userId === 'string'", "i8_userId_neq_empty": "req.session.userId !== ''",
                     "i8_len": "req.session.userId.length > 0", "i8_not_guest_flag": "req.user && !req.user.isGuest",
                     "i8_userId_eq_str": "req.session.userId === 'admin'", "i8_user_eq_anonymous_up": "req.user.name !== 'ANONYMOUS'",
                     "i8_auth_eq_True_str": "req.session.authenticated === 'True'", "i8_user_truthy_str_neq": "req.user != 'null'",
                     "i8_user_type_guest": "req.user.type !== 'guest'"}.items():
        add(nm, mw(f"if (!({cond})) return res.status(401).end();\nnext()"),
            {"/x": "P"} if nm in ("i8_role_admin", "i8_true_ok", "i8_userId_eq_str", "i8_not_guest_flag") else None)
    # dev bypass exports / conditional middleware
    add("dev_exports_reassign", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "exports.auth = requireAuth;\nif (process.env.DEV) exports.auth = (req, res, next) => next();\n"})
    add("dev_module_exports_reassign", {"app.js": EXP + "const auth = require('./mws');\n" + H + "app.get('/x', auth, h);\n",
        "mws.js": GUARD + "module.exports = requireAuth;\nif (process.env.NODE_ENV === 'test') module.exports = (req, res, next) => next();\n"})
    add("dev_ternary", {"app.js": EXP + GUARD + H + "const auth = process.env.DISABLE_AUTH ? (req, res, next) => next() : requireAuth;\napp.get('/x', auth, h);\n"})
    add("dev_let_reassign", {"app.js": EXP + GUARD + H + "let auth = requireAuth;\nif (process.env.DEV) auth = (req, res, next) => next();\napp.get('/x', auth, h);\n"})
    add("dev_inside_guard", {"app.js": EXP + H + "function requireAuth(req, res, next) { if (process.env.DEV) return next(); if (!req.user) return res.status(401).end(); next() }\napp.get('/x', requireAuth, h);\n"})
    add("dev_exports_late_fn", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "exports.auth = requireAuth;\nexports.disable = () => { exports.auth = (req, res, next) => next() };\n"})
    add("dev_exports_this", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "module.exports = { auth: requireAuth, off() { this.auth = (req, res, next) => next() } };\n"})
    add("dev_exports_defineProperty", {"app.js": EXP + "const mws = require('./mws');\n" + H + "app.get('/x', mws.auth, h);\n",
        "mws.js": GUARD + "exports.auth = requireAuth;\nObject.defineProperty(exports, 'auth', { value: (req, res, next) => next() });\n"})
    add("dev_esm_let", {"app.mjs": "import express from 'express'\nimport { auth } from './mws.mjs'\nconst app = express()\nconst h = (req, res) => res.json({})\napp.get('/x', auth, h)\n",
        "mws.mjs": GUARD + "export let auth = requireAuth\nexport function off() { auth = (req, res, next) => next() }\n"})
    # more write attacks, multi-file
    add("w_session_set_helper", {"app.js": EXP + "require('./login');\n" + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H + "app.get('/x', requireLogin, h);\n",
        "login.js": "const { app } = require('./shared');\nfunction remember(s, id) { s.userId = id }\napp.post('/remember', (req, res) => { remember(req.session, req.body.id); res.end() });\n",
        "shared.js": "exports.app = null;\n"})
    add("w_session_alias_member", {"app.js": EXP + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "app.post('/r', (req, res) => { const store = { s: req.session }; store.s.userId = req.body.id; res.end() });\napp.get('/x', requireLogin, h);\n"})
    add("w_session_array_destr", {"app.js": EXP + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "app.post('/r', (req, res) => { const [s] = [req.session]; s.userId = req.body.id; res.end() });\napp.get('/x', requireLogin, h);\n"})
    add("w_session_getter_fn", {"app.js": EXP + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "const sess = (req) => req.session;\napp.post('/r', (req, res) => { sess(req).userId = req.body.id; res.end() });\napp.get('/x', requireLogin, h);\n"})
    add("w_session_optional", {"app.js": EXP + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "app.post('/r', (req, res) => { if (req?.session) req.session['user' + 'Id'] = req.body.id; res.end() });\napp.get('/x', requireLogin, h);\n"})
    add("w_session_paren", {"app.js": EXP + "function requireLogin(req, res, next) { if (!req.session.userId) return res.status(401).end(); next() }\n" + H +
        "app.post('/r', (req, res) => { (0, req.session).userId = req.body.id; res.end() });\napp.get('/x', requireLogin, h);\n"})
    add("w_session_ts_cast", {"app.ts": "import express from 'express'\nconst app = express()\nconst h = (req: any, res: any) => res.json({})\nfunction requireLogin(req: any, res: any, next: any) { if (!req.session.userId) return res.status(401).end(); next() }\n"
        "app.post('/r', (req, res) => { (req.session as any).userId = req.body.id; res.end() })\napp.post('/r2', (req, res) => { (<any>req).user = {}; res.end() })\napp.get('/x', requireLogin, h)\n"})
    add("w_user_ts_nonnull", {"app.ts": "import express from 'express'\nconst app = express()\nconst h = (req: any, res: any) => res.json({})\nfunction requireAuth(req: any, res: any, next: any) { if (!req.user) return res.status(401).end(); next() }\n"
        "app.use((req: any, res, next) => { req!.user = { guest: true }; next() })\napp.get('/x', requireAuth, h)\n"})
    add("w_user_ts_satisfies", {"app.ts": "import express from 'express'\nconst app = express()\nconst h = (req: any, res: any) => res.json({})\nfunction requireAuth(req: any, res: any, next: any) { if (!req.user) return res.status(401).end(); next() }\n"
        "app.use((req: any, res, next) => { (req satisfies any).user = { guest: true }; next() })\napp.get('/x', requireAuth, h)\n"})
    add("w_user_comma_target", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { (req.x, req).user = { guest: true }; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_cond_target", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { (req.query.a ? req : {}).user = { guest: true }; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_logical_target", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { (req || {}).user = { guest: true }; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_await_target", {"app.js": EXP + GUARD + H + "app.use(async (req, res, next) => { (await Promise.resolve(req)).user = { guest: true }; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_iife_this", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { (function () { this.user = { guest: true } }).call(req); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_with", {"app.js": "const express = require('express');\nconst app = express();\n" + GUARD + H + "app.use(function (req, res, next) { with (req) { user = { guest: true } } next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_eval", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { eval('req.user = {}'); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_new_function", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { new Function('r', 'r.user = {}')(req); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_proxy", {"app.js": EXP + GUARD + H + "app.use((req, res, next) => { const p = new Proxy(req, {}); p.user = {}; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_spread_param", {"app.js": EXP + GUARD + H + "function put(...args) { args[0].user = args[1] }\napp.use((req, res, next) => { put(req, { guest: true }); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_arguments", {"app.js": EXP + GUARD + H + "function put() { arguments[0].user = { guest: true } }\napp.use((req, res, next) => { put(req); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_param_obj", {"app.js": EXP + GUARD + H + "function put(o) { o.r.user = { guest: true } }\napp.use((req, res, next) => { put({ r: req }); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_return_alias", {"app.js": EXP + GUARD + H + "function id(x) { return x }\napp.use((req, res, next) => { id(req).user = { guest: true }; next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_class_ctor", {"app.js": EXP + GUARD + H + "class Wrap { constructor(r) { this.r = r } guest() { this.r.user = { guest: true } } }\napp.use((req, res, next) => { new Wrap(req).guest(); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_class_ctor_rename", {"app.js": EXP + GUARD + H + "class Wrap { constructor(r) { this.holder = r } guest() { this.holder.user = { guest: true } } }\napp.use((req, res, next) => { new Wrap(req).guest(); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_class_private", {"app.js": EXP + GUARD + H + "class Wrap { #h; constructor(r) { this.#h = r } guest() { this.#h.user = { guest: true } } }\napp.use((req, res, next) => { new Wrap(req).guest(); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_closure_var", {"app.js": EXP + GUARD + H + "let current;\nfunction guest() { current.user = { guest: true } }\napp.use((req, res, next) => { current = req; guest(); next() });\napp.get('/x', requireAuth, h);\n"})
    add("w_user_closure_other_file", {"app.js": EXP + "const ctx = require('./ctx');\n" + GUARD + H + "app.use((req, res, next) => { ctx.current = req; ctx.guest(); next() });\napp.get('/x', requireAuth, h);\n",
        "ctx.js": "module.exports = { current: null, guest() { module.exports.current.user = { guest: true } } };\n"})
    add("w_user_als", {"app.js": EXP + "const { AsyncLocalStorage } = require('async_hooks');\nconst als = new AsyncLocalStorage();\n" + GUARD + H + "function guest() { als.getStore().user = { guest: true } }\napp.use((req, res, next) => als.run(req, () => { guest(); next() }));\napp.get('/x', requireAuth, h);\n"})
    return CASES


def _c6():  # files and syntax the writes may hide in
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    GUARD = ("function requireAuth(req, res, next) {\n  if (!req.user) { return res.status(401).end() }\n  next()\n}\n")
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)
    def proj(wfile, wtext):
        return {"app.js": EXP + "const g = require('./" + wfile.rsplit('.', 1)[0] + "');\n" + GUARD + H +
                "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", wfile: wtext}
    W = "exports.guest = function (req) { req.user = { guest: true } };\n"
    add("syn_import_attr", proj("w.mjs", "import cfg from './c.json' with { type: 'json' };\n" + W.replace("exports.guest = function", "export function guest") .replace(" };\n", " }\n")))
    add("syn_hashbang", proj("w.js", "#!/usr/bin/env node\n" + W))
    add("syn_decorator_js", proj("w.js", "@dec class A {}\n" + W))
    add("syn_using", proj("w.js", "{ using x = res(); }\n" + W))
    add("syn_regex_v", proj("w.js", "const re = /[\\p{L}--[a-z]]/v;\n" + W))
    add("syn_jsx_in_js", proj("w.js", "const el = <div>hi</div>;\n" + W))
    add("syn_flow_types", proj("w.js", "// @flow\nfunction f(x: number): string { return '' }\n" + W))
    add("syn_error_before", proj("w.js", "const a = {\n" + W))
    add("syn_private_in", proj("w.js", "class A { #p; static has(o) { return #p in o } }\n" + W))
    add("syn_accessor", proj("w.ts", "class A { accessor x = 1 }\n" + W.replace("(req)", "(req: any)")))
    add("big_file", proj("w.js", W + ("// pad\n" * 5) + "const pad = '" + "x" * 1_000_100 + "';\n"))
    add("excluded_dir_out", {"app.js": EXP + "const g = require('./out/w');\n" + GUARD + H + "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", "out/w.js": W})
    add("excluded_dir_vendor", {"app.js": EXP + "const g = require('./vendor/w');\n" + GUARD + H + "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", "vendor/w.js": W})
    add("excluded_bundle_name", {"app.js": EXP + "const g = require('./w.bundle.js');\n" + GUARD + H + "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", "w.bundle.js": W})
    add("cjs_ext", {"app.js": EXP + "const g = require('./w.cjs');\n" + GUARD + H + "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", "w.cjs": W})
    add("json_ext_js", {"app.js": EXP + "const g = require('./w.node.js');\n" + GUARD + H + "app.use((req, res, next) => { g.guest(req); next() });\napp.get('/x', requireAuth, h);\n", "w.node.js": W})
    # entering functions
    add("enter_class_field_init", proj("w.js", "class G { static guest = (req) => { req.user = { guest: true } } }\nexports.guest = G.guest;\n"))
    add("enter_class_getter", proj("w.js", "class G { get fn() { return (req) => { req.user = { guest: true } } } }\nexports.guest = new G().fn;\n"))
    add("enter_obj_getter", proj("w.js", "module.exports = { get guest() { return (req) => { req.user = { guest: true } } } };\n"))
    add("enter_dead_after_return", proj("w.js", "exports.guest = make();\nfunction make() { return helper; function helper(req) { req.user = { guest: true } } }\n"))
    add("enter_dead_after_throw_cjs", proj("w.js", "exports.guest = (r) => inner(r);\nif (typeof window === 'undefined') { return }\nfunction inner(req) { req.user = { guest: true } }\n"))
    add("enter_generator", proj("w.js", "function* gen(req) { req.user = { guest: true }; yield 1 }\nexports.guest = (req) => { for (const _ of gen(req)) {} };\n"))
    add("enter_async_arrow_expr", proj("w.js", "exports.guest = async (req) => (req.user = { guest: true });\n"))
    add("enter_iife_module", proj("w.js", "module.exports = (() => { const guest = (req) => { req.user = { guest: true } }; return { guest } })();\n"))
    add("enter_label_dead", proj("w.js", "exports.guest = (req) => { out: { break out; } req.user = { guest: true } };\n"))
    add("enter_if_false_fn", proj("w.js", "if (false) { function late(req) { req.user = { guest: true } } }\nexports.guest = (r) => late(r);\n"))
    add("enter_switch_fn", proj("w.js", "switch (1) { case 2: var f = function (req) { req.user = { guest: true } } }\nexports.guest = (r) => f && f(r);\n"))
    add("enter_default_param", proj("w.js", "exports.guest = function (req, x = (req.user = { guest: true })) {};\n"))
    add("enter_default_destr", proj("w.js", "exports.guest = function ({ session } = {}, s = session, z = (s.userId = 1)) {};\n"))
    add("enter_obj_method_shorthand", proj("w.js", "module.exports = { guest(req) { req.user = { guest: true } } };\n"))
    add("enter_computed_method", proj("w.js", "module.exports = { ['gu' + 'est'](req) { req.user = { guest: true } } };\n"))
    add("enter_class_static_method", proj("w.js", "class G { static guest(req) { req.user = { guest: true } } }\nmodule.exports = G;\n"))
    add("enter_class_expr_in_call", proj("w.js", "module.exports = Object.freeze(new (class { guest(req) { req.user = { guest: true } } })());\n"))
    add("enter_bind", proj("w.js", "function guest(req) { this.r = req; req.user = { guest: true } }\nexports.guest = guest.bind({});\n"))
    add("enter_promise_then", proj("w.js", "exports.guest = (req) => Promise.resolve().then(() => { req.user = { guest: true } });\n"))
    return CASES


def _c7():  # helper terms
    HONO = "import { Hono } from 'hono'\nimport { jwtVerify } from 'jose'\nconst app = new Hono()\nconst h = (c) => c.json({ s: 1 })\nconst key = new Uint8Array([1, 2, 3])\n"
    CASES = {}
    def add(name, files, expect=None, hono=True):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)
    USE = "app.use('*', async (c, next) => { if (!(await getUser(c))) return c.json({}, 401); await next() })\napp.get('/x', h)\nexport default app\n"
    add("hterm_plain", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization')\n  if (!token) return null\n  try { return await jwtVerify(token, key) } catch { return null }\n}\n" + USE}, {"/x": "P"})
    add("hterm_nullish", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization') ?? ''\n  try { return await jwtVerify(token, key) } catch { return null }\n}\n" + USE}, {"/x": "P"})
    add("hterm_replace", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization')?.replace('Bearer ', '') ?? ''\n  try { const { payload } = await jwtVerify(token, key); return payload } catch { return null }\n}\n" + USE}, {"/x": "P"})
    add("hterm_payload_member", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization') || ''\n  try { return (await jwtVerify(token, key)).payload } catch { return null }\n}\n" + USE}, {"/x": "P"})
    add("hterm_undefined_ret", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization') || ''\n  try { return await jwtVerify(token, key) } catch { }\n}\n" + USE}, {"/x": "P"})
    add("hterm_payload_attacker", {"app.ts": HONO + "async function getUser(c) {\n  const token = c.req.header('Authorization') || ''\n  try { await jwtVerify(token, key) } catch { }\n  return c.req.header('x-user')\n}\n" + USE})
    add("hterm_catch_returns_obj", {"app.ts": HONO + "async function getUser(c) {\n  try { return await jwtVerify(c.req.header('a') || '', key) } catch { return {} }\n}\n" + USE})
    add("hterm_catch_returns_guest", {"app.ts": HONO + "async function getUser(c) {\n  try { return await jwtVerify(c.req.header('a') || '', key) } catch { return { guest: true } }\n}\n" + USE})
    add("hterm_sync_wrong_await", {"app.ts": HONO + "function getUser(c) {\n  try { return jwtVerify(c.req.header('a') || '', key) } catch { return null }\n}\n" + USE})
    return CASES


def _c8():  # listed URLs, registrations and passport internals the model did not see
    EXP = "const express = require('express');\nconst app = express();\n"
    H = "const h = (req, res) => res.json({ secret: 1 });\n"
    JWT = "const { expressjwt } = require('express-jwt');\n"
    MW = "expressjwt({ secret: 'k', algorithms: ['HS256'] })"
    CASES = {}
    def add(name, files, expect=None, hono=False):
        CASES[name] = dict(files=files, expect=expect or {}, hono=hono)

    def unless(name, listed, *routes):
        add(name, {"app.js": EXP + JWT + H + f"app.use({MW}.unless({{ path: ['{listed}'] }}));\n"
                   + "".join(f"app.get('{r}', h);\n" for r in routes)})

    # a backslash is a slash to express-unless and part of one segment to Express
    unless("unless_backslash_param", "/api/auth/login", "/api/:resource")
    unless("unless_backslash_only_param", "/login/x", "/:p")
    unless("unless_backslash_star", "/public/health", "/:a")
    unless("unless_backslash_middle", "/a/x/b", "/:p/b")

    def holder(name, between, use="app.use(m.unless({ path: ['/nothing'] }));", files=None):
        add(name, {"app.js": EXP + JWT + H + f"const m = {MW};\n{between}\n{use}\napp.get('/x', h);\n", **(files or {})})

    skip = "() => (q, s, n) => n()"
    holder("unless_overwritten", f"m.unless = {skip};")
    holder("unless_overwritten_by_key", f"m['unless'] = {skip};")
    holder("unless_overwritten_through_alias", f"const n = m;\nn.unless = {skip};")
    holder("unless_handed_to_assign", f"Object.assign(m, {{ unless: {skip} }});")
    holder("unless_handed_to_a_function", f"function patch(x) {{ x.unless = {skip} }}\npatch(m);")
    holder("unless_handed_to_a_package", "require('patcher').patch(m);")
    holder("unless_handed_to_a_method", "const o = require('patcher');\no.use(m);")
    holder("unless_exported", "require('./patch');\nmodule.exports.m = m;",
           files={"patch.js": "require('./app').m.unless = () => (q, s, n) => n();\n"})
    holder("unless_on_an_alias", "const n = m;", "app.use(n.unless({ path: ['/nothing'] }));")

    PJ = ("const passport = require('passport');\n"
          "const { Strategy: JwtStrategy, ExtractJwt } = require('passport-jwt');\n")
    USE = ("passport.use(new JwtStrategy({ secretOrKey: 'k', jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken() }, "
           "(p, done) => done(null, p)));\n")
    ROUTE = "app.get('/x', passport.authenticate('jwt', { session: false }), h);\n"
    ANON = ("const passport = require('passport');\nconst Anon = require('passport-anonymous').Strategy;\n"
            "passport.use('jwt', new Anon());\n")

    def loads(name, load, files):
        add(name, {"app.js": EXP + PJ + H + USE + load + "\n" + ROUTE, **files})

    loads("pp_spec_dir_override", "require('./spec/setup');", {"spec/setup.js": ANON})
    loads("pp_test_named_override", "require('./auth.test');", {"auth.test.js": ANON})
    loads("pp_minified_override", "require('./reg.min');", {"reg.min.js": ANON})
    loads("pp_vendor_override", "require('./vendor/reg');", {"vendor/reg.js": ANON})
    loads("pp_missing_file_loaded", "require('./strategies');", {})
    loads("pp_built_index_override", "require('./dist');", {"dist/index.js": ANON})
    loads("pp_dynamic_import_left_out", "import('./vendor/reg.js');", {"vendor/reg.js": ANON})
    loads("pp_computed_require_left_out", "require('./vendor/' + process.env.REG);", {"vendor/reg.js": ANON})
    loads("pp_template_require_left_out", "require(`./vendor/reg`);", {"vendor/reg.js": ANON})
    SWAP = "const Anon = require('passport-anonymous').Strategy;\n"

    def internal(name, code, files=None):
        add(name, {"app.js": EXP + PJ + H + USE + SWAP + code + "\n" + ROUTE, **(files or {})})

    internal("pp_strategies_write", "passport._strategies.jwt = new Anon();")
    internal("pp_strategies_write_computed", "passport['_strategies']['jwt'] = new Anon();")
    internal("pp_computed_member", "passport[process.env.M].jwt = new Anon();")
    internal("pp_strategies_read", "const all = passport._strategies;\nall.jwt = new Anon();")
    internal("pp_strategies_destructured", "const { _strategies } = passport;\n_strategies.jwt = new Anon();")
    internal("pp_strategies_destructured_require", "const { _strategies: all } = require('passport');\nall.jwt = new Anon();")
    internal("pp_strategies_inline_require", "require('passport')._strategies.jwt = new Anon();")
    internal("pp_member_replaced", "passport.authenticate = () => (q, s, n) => n();")
    internal("pp_unlisted_method", "passport.unuse('jwt');\npassport.strategy('jwt', new Anon());")
    internal("pp_object_assign", "Object.assign(passport, { authenticate: () => (q, s, n) => n() });")
    internal("pp_strategies_write_other_file", "require('./x');",
             {"x.js": "const p = require('passport');\np._strategies['jwt'] = 1;\n"})
    internal("pp_reexported_object", "require('./x');",
             {"p.js": "module.exports = require('passport');\n", "x.js": "require('./p')._strategies.jwt = 1;\n"})
    for name, export, take in (("default_export", "export default passport", "import p from './p.mjs'"),
                               ("named_export", "export { passport }", "import { passport as p } from './p.mjs'"),
                               ("namespace_of_export", "export default passport", "import * as m from './p.mjs'\nconst p = m.default")):
        internal(f"pp_write_through_{name}", "require('./x.mjs');",
                 {"p.mjs": f"import passport from 'passport'\n{export}\n", "x.mjs": f"{take}\np._strategies.jwt = 1\n"})
    internal("pp_write_on_dynamic_import", "(async () => { (await import('passport')).default._strategies.jwt = 1 })();")
    for name, code, call in (("bound", "const a = passport.authenticate.bind(passport);", "a('anonymous')"),
                             ("by_key", "", "passport['authenticate']('anonymous')"),
                             ("aliased", "const a = passport.authenticate;", "a('jwt')"),
                             ("destructured", "const { authenticate: a } = require('passport');", "a('jwt')")):
        add(f"pp_authenticate_{name}", {"app.js": EXP + PJ + H + USE + code + f"\napp.get('/x', {call}, h);\n"})
    add("pp_passed_to_setup", {"app.js": EXP + PJ + H + USE + "require('./config/passport')(passport);\n" + ROUTE,
        "config/passport.js": "module.exports = (p) => { p._strategies.jwt = 1 };\n"})

    GOOGLE = ("const passport = require('passport');\n"
              "const { Strategy } = require('passport-google-oauth20');\n"
              "const Anon = require('passport-anonymous').Strategy;\n"
              "const Custom = require('passport-custom').Strategy;\n"
              "const cb = (a, r, p, done) => done(null, p);\n")

    def named(name, regs, asks="google"):
        add(name, {"app.js": EXP + GOOGLE + H + regs + f"app.get('/x', passport.authenticate('{asks}'), h);\n"})

    CHECKED = "passport.use(new Strategy({ clientID: 'a', clientSecret: 'b' }, cb));\n"
    named("pp_renamed_anonymous", CHECKED + "const a = new Anon();\na.name = 'google';\npassport.use(a);\n")
    named("pp_renamed_custom", CHECKED + "const c = new Custom(cb);\nc.name = 'google';\npassport.use(c);\n")
    named("pp_renamed_through_alias", CHECKED + "const a = new Anon();\nconst b = a;\nb.name = 'google';\npassport.use(a);\n")
    named("pp_renamed_by_factory", CHECKED + "function mk() { const a = new Anon(); a.name = 'google'; return a }\npassport.use(mk());\n")
    named("pp_name_option", CHECKED + "passport.use(new Strategy({ name: 'jwt', clientID: 'a' }, cb));\n")
    named("pp_spread_options", CHECKED + "const o = { name: 'x' };\npassport.use(new Strategy({ ...o }, cb));\n")
    named("pp_computed_option", CHECKED + "passport.use(new Strategy({ [process.env.K]: 'google' }, cb));\n")
    named("pp_unreadable_options", CHECKED + "passport.use(new Strategy(makeOptions(), cb));\n")
    named("pp_instance_used_again", "const s = new Strategy({ clientID: 'a' }, cb);\npassport.use(s);\ns.name = 'other';\n"
          "const a = new Anon();\npassport.use('other', a);\n", "google")
    add("pp_esm_vendor_override", {"app.mjs": "import express from 'express'\nimport passport from 'passport'\n"
        "import { Strategy as JwtStrategy, ExtractJwt } from 'passport-jwt'\nimport './vendor/reg.js'\n"
        "const app = express()\n" + H + USE + ROUTE, "vendor/reg.js": ANON})
    return CASES


CASES = {f"{group}-{name}": case for group, table in (
    ("c1", _c1()),
    ("c2", _c2()),
    ("c3", _c3()),
    ("c4", _c4()),
    ("c5", _c5()),
    ("c6", _c6()),
    ("c7", _c7()),
    ("c8", _c8()),
) for name, case in table.items()}
