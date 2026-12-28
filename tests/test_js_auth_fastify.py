"""Fastify auth with plugin encapsulation; every test runs on both frontends (js_mode).

A case is (source, {route path: expected state}). `app.js` is the source behind the prelude."""
from pathlib import Path

import pytest

from checks.jsengine import assumptions, project
from checks.jsengine.auth_fastify import never, resolve
from checks.jsengine.routes_fastify import discover

PRE = """const Fastify = require('fastify');
const fp = require('fastify-plugin');
const app = Fastify();
const h = async (request, reply) => ({});
app.register(require('@fastify/jwt'), { secret: 'k3y' });
const auth = async (request, reply) => { await request.jwtVerify() };
const anonymous = async (request, reply) => {};
"""
ADD = "app.addHook('onRequest', auth);\n"
GET = "app.get('/a', h);\n"
P, U, K = "protected", "unprotected", "unknown"


def _states(tmp_path: Path, src: str, files: dict | None = None):
    for rel, text in {"app.js": PRE + src, **(files or {})}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    return {r.path: resolve(model, r, ctx).state for r in routes}


def _switches(monkeypatch, src):
    """A session check or a comparison with `process.env` proves only with its assumption switched on."""
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", "session" in src)
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", "API_KEY" in src)


def _hook(body, sig="async (request, reply)", kind="onRequest"):
    return f"app.addHook('{kind}', {sig} => {{ {body} }});\n" + GET


def _get(opts):
    return f"app.get('/a', {{ {opts} }}, h);\n"


ONE = {"/a": P}, {"/a": U}, {"/a": K}
YES, NO, DUNNO = ONE

# -- encapsulation ---------------------------------------------------------------
CONTEXT = {
    "plain plugin covers neither parent nor sibling": (
        "app.register(async (a) => { a.addHook('onRequest', auth); a.get('/in', h); });\n"
        "app.register(async (b) => { b.get('/sib', h); });\napp.get('/up', h);\n",
        {"/in": P, "/sib": U, "/up": U}),
    "fp plugin first covers the sibling": (
        "app.register(fp(async (a) => { a.addHook('onRequest', auth); }));\n"
        "app.register(async (b) => { b.get('/sib', h); });\napp.get('/up', h);\n", {"/sib": P, "/up": P}),
    "skip-override is the same context": (
        "const p = async (a) => { a.addHook('onRequest', auth); };\np[Symbol.for('skip-override')] = true;\n"
        "app.register(p);\n" + GET, YES),
    "fp with encapsulate": (
        "app.register(fp(async (a) => { a.addHook('onRequest', auth); }, { encapsulate: true }));\n" + GET, NO),
    "fp with unreadable options": (
        "app.register(fp(async (a) => { a.addHook('onRequest', auth); }, opts));\n" + GET, DUNNO),
    "hook after the route of its context": (GET + ADD, YES),
    "parent hook before register": (ADD + "app.register(async (a) => { a.get('/a', h); });\n", YES),
    "parent hook after register": ("app.register(async (a) => { a.get('/a', h); });\n" + ADD, DUNNO),
    "grandparent hook after register": (
        "app.register(async (a) => { a.register(async (b) => { b.get('/a', h); }); });\n" + ADD, DUNNO),
    "conditional hook": ("if (x) { app.addHook('onRequest', auth); }\n" + GET, DUNNO),
    "hook after an early return": (
        "app.register(async (a) => { if (x) return; a.addHook('onRequest', auth); });\n"
        "function f() { if (x) return; app.addHook('onRequest', auth); }\nf();\n" + GET, DUNNO),
    "conditional registration of an fp plugin": (
        "if (x) app.register(fp(async (a) => { a.addHook('onRequest', auth); }));\n" + GET, DUNNO),
    "conditional registration keeps inherited hooks": (
        ADD + "if (x) app.register(async (a) => { a.get('/a', h); });\n", YES),
    "conditionally registered plugin covers only itself": (
        "if (x) app.register(async (a) => { a.addHook('onRequest', auth); a.get('/in', h); });\n" + GET,
        {"/in": P, "/a": U}),
    "hook in a loop": ("for (const x of xs) { app.addHook('onRequest', auth); }\n" + GET, DUNNO),
    "onSend never protects": ("app.addHook('onSend', auth);\n" + GET, NO),
    "helper adds to the same context": (
        "function secure(f) { f.addHook('onRequest', auth); }\nsecure(app);\n" + GET, YES),
    "unknown helper": ("require('some-lib').setup(app);\n" + GET, DUNNO),
    "unknown plugin": ("app.register(require('some-auth'));\n" + GET, DUNNO),
    "unknown plugin in a child": (
        "app.register(async (a) => { a.register(require('some-auth')); a.get('/in', h); });\n" + GET,
        {"/in": K, "/a": U}),
    "unknown plugin and a real hook": ("app.register(require('some-auth'));\n" + ADD + GET, YES),
    "plain plugins that add no hooks": (
        "app.register(require('@fastify/cors'), { origin: true });\napp.register(require('@fastify/helmet'));\n"
        + GET, NO),
    "onRoute that touches hooks": (
        "app.addHook('onRoute', (o) => { o.preHandler = []; });\n" + _get("preHandler: auth"), DUNNO),
    "dynamic hook name": ("app.addHook(name, auth);\n" + GET, DUNNO),
}

# -- route options ---------------------------------------------------------------
DOC = ("app.decorate('authenticate', async function (request, reply) {\n"
       "  try { await request.jwtVerify() } catch (err) { reply.send(err) }\n});\n")
OPTIONS = {
    "documented decorator": (DOC + _get("onRequest: [app.authenticate]"), YES),
    "decorator in an fp plugin, used in another": (
        "app.register(fp(async (a) => { a.decorate('authenticate', auth); }));\n"
        "app.register(async (b) => { b.get('/a', { preHandler: b.authenticate }, h); });\n", YES),
    "decorator of a sibling": (
        "app.register(async (a) => { a.decorate('authenticate', auth); });\n" + _get("onRequest: app.authenticate"),
        DUNNO),
    "decorator defined twice": (
        "app.decorate('authenticate', auth);\napp.register(async (a) => { a.decorate('authenticate', anonymous);\n"
        "  a.get('/a', { onRequest: a.authenticate }, h); });\n", DUNNO),
    "decorator replaced": (
        "app.decorate('authenticate', auth);\napp.authenticate = anonymous;\n" + _get("onRequest: app.authenticate"),
        DUNNO),
    "decorator defined conditionally": (
        "if (x) app.decorate('authenticate', auth);\n" + _get("onRequest: app.authenticate"), DUNNO),
    "route preValidation": (_get("preValidation: auth"), YES),
    "route preParsing": (_get("preParsing: [auth]"), YES),
    "route onSend": (_get("onSend: auth"), NO),
    "route options held in a variable": ("const o = { preHandler: [auth] };\napp.get('/a', o, h);\n", YES),
    "route object": ("app.route({ method: 'GET', url: '/a', preHandler: auth, handler: h });\n", YES),
    "spread after the hook": ("app.get('/a', { preHandler: auth, ...extra }, h);\n", DUNNO),
    "hook after the spread": ("app.get('/a', { ...extra, preHandler: auth }, h);\n", YES),
    "spread in options": ("app.get('/a', { ...extra }, h);\n", DUNNO),
    "options unreadable": ("app.get('/a', opts, h);\n", DUNNO),
    "options unreadable with a context hook": (ADD + "app.get('/a', opts, h);\n", YES),
}

# -- what denies -----------------------------------------------------------------
HOOKS = {
    "await jwtVerify": (_hook("await request.jwtVerify()"), YES),
    "return jwtVerify": (_hook("return request.jwtVerify()"), YES),
    "arrow jwtVerify": ("app.addHook('onRequest', async (request) => request.jwtVerify());\n" + GET, YES),
    "jwtVerify not awaited": (_hook("request.jwtVerify()"), DUNNO),
    "jwtVerify swallowed": (_hook("try { await request.jwtVerify() } catch (e) {}"), DUNNO),
    "jwtVerify logged": (_hook("try { await request.jwtVerify() } catch (e) { request.log.info(e) }"), DUNNO),
    "jwtVerify .catch": (_hook("await request.jwtVerify().catch(() => {})"), DUNNO),
    "catch throws": (_hook("try { await request.jwtVerify() } catch (e) { throw e }"), YES),
    "catch returns send": (_hook("try { await request.jwtVerify() } catch (e) { return reply.send(e) }"), YES),
    "catch awaits send": (
        _hook("try { await request.jwtVerify() } catch (e) { await reply.code(401).send() }"), YES),
    "conditional verify": (_hook("if (request.query.x) return; await request.jwtVerify()"), DUNNO),
    "verify only some urls": (_hook("if (request.url.startsWith('/a')) await request.jwtVerify()"), DUNNO),
    "public flag": (_hook("if (request.routeOptions.config.open) return; await request.jwtVerify()"), DUNNO),
    "jwtDecode verifies nothing": (_hook("await request.jwtDecode()"), NO),
    "callback jwtVerify": (
        _hook("request.jwtVerify((err) => done(err))", "(request, reply, done)"), YES),
    "callback jwtVerify swallowing": (
        _hook("request.jwtVerify((err) => done())", "(request, reply, done)"), DUNNO),
    "callback jwtVerify checked": (
        _hook("request.jwtVerify((err) => { if (err) { reply.send(err); return } done() })",
              "(request, reply, done)"), YES),
    "code without send": (_hook("if (!request.session.userId) reply.code(401)"), DUNNO),
    "return send": (_hook("if (!request.session.userId) return reply.code(401).send()"), YES),
    "bare send at the end": (_hook("if (!request.session.userId) reply.code(401).send()"), YES),
    "bare send then return reply": (
        _hook("if (!request.session.userId) { reply.status(401).send(); return reply }"), YES),
    "bare send then more": (
        _hook("if (!request.session.userId) { reply.code(401).send() } await log(request)"), DUNNO),
    "bare send with onSend": (
        "app.addHook('onSend', async () => {});\n" + _hook("if (!request.session.userId) reply.code(401).send()"),
        DUNNO),
    "bare send with compress": (
        "app.register(require('@fastify/compress'));\n"
        + _hook("if (!request.session.userId) reply.code(401).send()"), DUNNO),
    "documented catch send with session": (
        "app.register(require('@fastify/session'), { secret: s });\n"
        + _hook("try { await request.jwtVerify() } catch (e) { reply.send(e) }"), DUNNO),
    "return send with compress": (
        "app.register(require('@fastify/compress'));\n"
        + _hook("if (!request.session.userId) return reply.code(401).send()"), YES),
    "async with done": (_hook("await request.jwtVerify(); done()", "async (request, reply, done)"), DUNNO),
    "promise and done": (
        _hook("return request.jwtVerify().then(() => done())", "(request, reply, done)"), DUNNO),
    "callback done error": (
        _hook("if (!request.session.userId) return done(new Error('no')); done()", "(request, reply, done)"), YES),
    "callback done error without proof": (
        _hook("if (!request.headers.x) return done(new Error('no')); done()", "(request, reply, done)"), DUNNO),
    "sensible reply": (
        "app.register(require('@fastify/sensible'));\n"
        + _hook("if (!request.session.userId) return reply.unauthorized()"), YES),
    "callback send and no done": (
        _hook("if (!request.session.userId) { reply.code(401).send(); return } done()",
              "(request, reply, done)"), YES),
    "callback done after send": (
        _hook("if (!request.session.userId) { reply.code(401).send() } done()", "(request, reply, done)"), DUNNO),
    "callback done always": (_hook("done()", "(request, reply, done)"), NO),
    "preParsing callback": (
        _hook("if (!request.session.userId) return done(new Error('no')); done(null, payload)",
              "(request, reply, payload, done)", "preParsing"), YES),
    "preParsing async": (_hook("await request.jwtVerify()", "async (request, reply, payload)", "preParsing"), YES),
    "env api key": (
        _hook("if (request.headers['x-api-key'] !== process.env.API_KEY) throw new Error('no')"), YES),
    "presence only": (_hook("if (!request.headers['x-api-key']) throw new Error('Unauthorized')"), DUNNO),
    "logging hook": (_hook("request.log.info('x')"), NO),
    "unknown checker": (_hook("await request.server.verifier.check(request)"), DUNNO),
    "first-party helper": (
        "async function check(req) { await req.jwtVerify() }\n" + _hook("await check(request)"), YES),
    "first-party helper not awaited": (
        "async function check(req) { await req.jwtVerify() }\n" + _hook("check(request)"), NO),
    "hook factory": (
        "const need = () => async (req) => { await req.jwtVerify() };\n" + _get("preHandler: need()"), YES),
}

# -- @fastify/auth, bearer-auth, basic-auth, jwt ---------------------------------
FA = "app.register(require('@fastify/auth'));\n"
FAUTH = "const deny = async (request) => { await request.jwtVerify() };\n"
PLUGINS = {
    "auth or with anonymous": (FA + _get("preHandler: app.auth([auth, anonymous])"), DUNNO),
    "auth or all protective": (FA + _get("preHandler: app.auth([auth, auth])"), YES),
    "auth and": (FA + _get("preHandler: app.auth([anonymous, auth], { relation: 'and' })"), YES),
    "auth unreadable relation": (FA + _get("preHandler: app.auth([auth], { relation: r })"), DUNNO),
    "auth unreadable list": (FA + _get("preHandler: app.auth(list)"), DUNNO),
    "auth default relation and": (
        "app.register(require('@fastify/auth'), { defaultRelation: 'and' });\n"
        + _get("preHandler: app.auth([anonymous, auth])"), YES),
    "auth nested opposite": (FA + _get("preHandler: app.auth([[anonymous, auth], auth])"), YES),
    "auth nested too deep": (FA + _get("preHandler: app.auth([[[auth]]])"), DUNNO),
    "auth run all": (FA + _get("preHandler: app.auth([auth, anonymous], { run: 'all' })"), DUNNO),
    "auth function that resolves false": (
        FA + _get("preHandler: app.auth([async (req) => { if (!req.session.userId) return false }])"), NO),
    "auth function that only sends": (
        FA + _get("preHandler: app.auth([async (req, reply) => "
                  "{ if (!req.session.userId) return reply.code(401).send() }])"), DUNNO),
    "auth callback function": (
        FA + _get("preHandler: app.auth([(req, reply, done) => "
                  "{ if (!req.session.userId) return done(new Error('x')); done() }])"), YES),
    "bearer global": ("app.register(require('@fastify/bearer-auth'), { keys: new Set(['sk_9f8a7b6c']) });\n" + GET, YES),
    "bearer before the registration in source": (
        GET + "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'] });\n", YES),
    "bearer scoped": (
        "app.register(async (a) => { a.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'] });\n"
        "  a.get('/in', h); });\n" + GET, {"/in": P, "/a": U}),
    "bearer addHook false": (
        "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], addHook: false });\n" + GET, NO),
    "bearer verify by hand": (
        "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], addHook: false });\n"
        + _get("preHandler: app.verifyBearerAuth"), DUNNO),
    "bearer verify by hand once loaded": (
        "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], addHook: false });\n"
        "app.after(() => { app.get('/a', { preHandler: app.verifyBearerAuth }, h); });\n", YES),
    "bearer preParsing": (
        "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], addHook: 'preParsing' });\n" + GET,
        YES),
    "bearer custom auth": (
        "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], auth: () => true });\n" + GET, DUNNO),
    "bearer empty key": ("app.register(require('@fastify/bearer-auth'), { keys: [''] });\n" + GET, DUNNO),
    "bearer env key": ("app.register(require('@fastify/bearer-auth'), { keys: [process.env.K] });\n" + GET, DUNNO),
    "bearer unreadable options": ("app.register(require('@fastify/bearer-auth'), opts);\n" + GET, DUNNO),
    "basic auth proven": (
        "app.register(require('@fastify/basic-auth'), { validate: async (u, p) => "
        "{ if (u !== 'admin' || p !== process.env.API_KEY) return new Error('no') } });\n"
        + "app.after(() => { app.addHook('onRequest', app.basicAuth); });\n" + GET, YES),
    "basic auth accepts all": (
        "app.register(require('@fastify/basic-auth'), { validate: async (u, p) => {} });\n"
        + _get("onRequest: app.basicAuth"), DUNNO),
    "basic auth not added": (
        "app.register(require('@fastify/basic-auth'), { validate: async (u, p) => {} });\n" + GET, NO),
}
JWT = {
    "namespace": (
        "app.register(require('@fastify/jwt'), { secret: 'k', namespace: 'admin' });\n"
        + _hook("await request.adminJwtVerify()"), YES),
}
# a fallback credential written into the request
FILLS = ["request.headers.authorization = 'Bearer abc'", "request.raw.headers.authorization = 'Bearer abc'",
         "request.headers['authorization'] ||= 'Bearer abc'",
         "const { headers } = request; headers.authorization = 'Bearer abc'",
         "const raw = request.raw; raw.headers.authorization = 'Bearer abc'",
         "const { raw } = request; raw.headers.authorization = 'Bearer abc'",
         "Reflect.set(request.headers, 'authorization', 'Bearer abc')",
         "const fill = (x) => { x.authorization = 'Bearer abc' }; fill(request.raw.headers)"]

CASES = {**CONTEXT, **OPTIONS, **HOOKS, **PLUGINS, **JWT}


@pytest.mark.parametrize("name", list(CASES))
def test_case(tmp_path, js_mode, monkeypatch, name):
    src, expected = CASES[name]
    _switches(monkeypatch, src)
    assert _states(tmp_path, src) == expected


@pytest.mark.parametrize("fill", FILLS)
@pytest.mark.parametrize("check", [
    ADD, "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'] });\n",
    "app.addHook('onRequest', async (request) => { if (request.headers.authorization !== process.env.API_KEY) "
    "throw new Error('no') });\n"])
def test_fallback_credential(tmp_path, js_mode, monkeypatch, fill, check):
    _switches(monkeypatch, check)
    src = f"app.addHook('onRequest', async (request, reply) => {{ {fill} }});\n" + check + GET
    assert _states(tmp_path, src) == {"/a": K}


def test_outgoing_header_has_no_effect(tmp_path, js_mode):
    src = ("app.addHook('onRequest', async (request) => { const o = { headers: {} };\n"
           "  o.headers.authorization = 'Bearer abc'; await fetch(url, o) });\n" + ADD + GET)
    assert _states(tmp_path, src) == {"/a": P}


@pytest.mark.parametrize("jwt,state", [
    ("", K), ("app.register(require('@fastify/jwt'), { secret: (r, t) => k });\n", K),
    ("app.register(require('@fastify/jwt'), opts);\n", K),
    ("app.register(require('@fastify/jwt'), { secret: 'k', verify: { ignoreExpiration: true } });\n", K),
    ("app.register(require('@fastify/jwt'), { secret: 'k', verify: { algorithms: ['RS256'] } });\n", P),
    ("app.register(async (s) => { s.register(require('@fastify/jwt'), { secret: 'k' }); });\n", K),
])
def test_jwt_secret(tmp_path, js_mode, jwt, state):
    src = "const Fastify = require('fastify');\nconst app = Fastify();\n" + jwt + (
        "app.addHook('onRequest', async (req) => { await req.jwtVerify() });\napp.get('/a', async () => 1);\n")
    for p in (tmp_path / "app.js",):
        p.write_text(src, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    assert [resolve(model, r, ctx).state for r in routes] == [state]


def test_autoload_hooks(tmp_path, js_mode):
    hook = "module.exports = async (f) => { f.addHook('onRequest', async (r) => { await r.jwtVerify() }) };\n"
    route = "module.exports = async (f) => {{ f.get('{}', async () => 1) }};\n"
    files = {"r/a/_autohooks.js": hook, "r/a/x.js": route.format("/x"), "r/a/deep/y.js": route.format("/y"),
             "r/b/z.js": route.format("/z")}
    reg = ("const path = require('path');\napp.register(require('@fastify/autoload'), "
           "{{ dir: path.join(__dirname, 'r'){} }});\n")
    assert _states(tmp_path / "1", reg.format(", autoHooks: true"), files) == {"/a/x": P, "/a/deep/y": U, "/b/z": U}
    assert _states(tmp_path / "2", reg.format(", autoHooks: true, cascadeHooks: true"), files) == {
        "/a/x": P, "/a/deep/y": P, "/b/z": U}
    assert _states(tmp_path / "3", reg.format(""), files) == {"/a/x": U, "/a/deep/y": U, "/b/z": U}


def test_factory_shared_instance_and_cross_file(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    build = ("const Fastify = require('fastify');\nfunction build() {\n  const f = Fastify();\n"
             "  f.get('/in', async () => 1);\n  return f;\n}\nmodule.exports = build;\n")
    add = "const build = require('./build');\nconst a = build();\n"
    hook = "a.addHook('onRequest', async (r) => { if (!r.session.userId) throw new Error('no') });\n"
    assert _states(tmp_path / "1", "", {"m.js": add + hook, "build.js": build}) == {"/in": K}
    made = "const Fastify = require('fastify');\nmodule.exports = Fastify();\n"
    other = "const a = require('./made');\n" + hook + "a.get('/x', async () => 1);\n"
    assert _states(tmp_path / "2", "", {"m.js": other, "made.js": made}) == {"/x": K}


def test_dead_function_adds_no_proof(tmp_path, js_mode):
    assert _states(tmp_path, "function never_called() { app.addHook('onRequest', auth); }\n" + GET) == {"/a": K}


def test_unreached_plugin_counts_only_its_own_route_hooks(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "TRUST_SERVER_STATE", True)
    plugin = ("module.exports = async function (fastify) {\n"
              "  fastify.addHook('onRequest', async (r) => { if (!r.session.userId) throw new Error('no') });\n"
              "  fastify.get('/ctx', async () => 1);\n"
              "  fastify.get('/own', { preHandler: async (r) => { if (!r.session.userId) throw new Error('no') } },"
              " async () => 1);\n};\n")
    got = _states(tmp_path, "", {"package.json": '{"dependencies": {"fastify": "^5"}}', "routes/p.js": plugin})
    assert got == {"/ctx": K, "/own": P}


def test_never_denies(tmp_path, js_mode):
    (tmp_path / "app.js").write_text(
        PRE + "const requireLogin = async (request) => { request.log.info('x') };\n"
        "app.addHook('onRequest', requireLogin);\n" + GET, encoding="utf-8")
    model = project.get_model(tmp_path)
    _, ctx = discover(model)
    assert [n[2] for n in never(model, ctx)] == ["requireLogin"]


# -- shapes that look protected and are not -----------------------------------------------------
_G = "if (!request.session.userId) "
_DENY = f"async (request, reply) => {{ {_G}throw new Error('x') }}"
_BEARER = "require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'] }"
_V = "await request.jwtVerify()"
NOT_PROTECTED = {
    "reply.unauthorized replaced": "app.decorateReply('unauthorized', anonymous);\n"
                                   + _hook("if (!request.session.userId) return reply.unauthorized()"),
    "hook on a sibling": f"app.register(async (a) => {{ a.addHook('onRequest', auth) }});\n" + GET,
    "hook in a child, route in the parent": "app.register(async function (app) { app.addHook('onRequest', auth) });\n" + GET,
    "hook on another instance": "const other = Fastify();\nother.addHook('onRequest', auth);\n" + GET,
    "param shadows the app": "function f(app) { app.addHook('onRequest', auth) }\nf(somethingElse);\n" + GET,
    "local shadows the app": "function f() { const app = make(); app.addHook('onRequest', auth) }\nf();\n" + GET,
    "helper never called": "function f() { app.addHook('onRequest', auth) }\n" + GET,
    "helper exported only": "exports.f = (app) => { app.addHook('onRequest', auth) };\n" + GET,
    "helper called conditionally": "function f() { app.addHook('onRequest', auth) }\nif (x) f();\n" + GET,
    "helper behind &&": "function f(a) { a.addHook('onRequest', auth) }\nx && f(app);\n" + GET,
    "helper in ternary": "function f(a) { a.addHook('onRequest', auth) }\nx ? f(app) : null;\n" + GET,
    "hook in forEach": "[].forEach(() => app.addHook('onRequest', auth));\n" + GET,
    "hook in a timer": "setTimeout(() => app.addHook('onRequest', auth), 1);\n" + GET,
    "hook in a then": "load().then(() => app.addHook('onRequest', auth));\n" + GET,
    "hook in ready": "app.ready(() => app.addHook('onRequest', auth));\n" + GET,
    "hook in try": "try { risky(); app.addHook('onRequest', auth) } catch (e) {}\n" + GET,
    "hook in switch": "switch (x) { case 1: app.addHook('onRequest', auth) }\n" + GET,
    "hook behind ||": "x || app.addHook('onRequest', auth);\n" + GET,
    "if creates then adds to outer": "if (x) { const b = Fastify(); app.addHook('onRequest', auth) }\n" + GET,
    "hook inside a route handler": "app.get('/setup', async () => { app.addHook('onRequest', auth) });\n" + GET,
    "hook in a conditional plugin of fp": "app.register(fp(async (a) => { if (x) a.addHook('onRequest', auth) }));\n" + GET,
    "fp registered through a condition": "const p = x ? fp(async (a) => { a.addHook('onRequest', auth) }) : other;\n"
                                         "app.register(p);\n" + GET,
    "unmounted plugin": "const p = fp(async (a) => { a.addHook('onRequest', auth) });\n" + GET,
    "onResponse": "app.addHook('onResponse', auth);\n" + GET,
    "preSerialization": "app.addHook('preSerialization', auth);\n" + GET,
    "onError": "app.addHook('onError', auth);\n" + GET,
    "setNotFoundHandler hook": "app.setNotFoundHandler({ preHandler: auth }, h);\n" + GET,
    "error handler is not auth": "app.setErrorHandler(auth);\n" + GET,
    "decorate only": "app.decorate('authenticate', auth);\n" + GET,
    "decorator name on request": "app.decorateRequest('authenticate', auth);\n" + _get("onRequest: app.authenticate"),
    "undefined decorator": _get("onRequest: app.authenticate"),
    "computed decorate name": "app.decorate('authenticate', auth);\napp.decorate(name, anonymous);\n"
                              + _get("onRequest: app.authenticate"),
    "decorator by index write": "app.decorate('authenticate', auth);\napp['authenticate'] = anonymous;\n"
                                + _get("onRequest: app.authenticate"),
    "decorator that never denies": "app.decorate('authenticate', anonymous);\n" + _get("onRequest: app.authenticate"),
    "code then nothing": _hook(_G + "reply.code(401)"),
    "status then return": _hook(_G + "{ reply.status(401); return }"),
    "returns reply code": _hook(_G + "return reply.code(401)"),
    "bare send in the middle": _hook(_G + "{ reply.code(401).send(); request.log.info('x') }"),
    "bare send in try with more after": _hook("try { " + _V + " } catch (e) { reply.send(e) } await more()"),
    "bare send with unknown plugin": "app.register(require('p'));\n" + _hook(_G + "reply.code(401).send()"),
    "send only on one branch": _hook(_G + "{ if (x) return reply.code(401).send() }"),
    "deny only for some methods": _hook("if (request.method === 'POST') { " + _V + " }"),
    "skips options": _hook("if (request.method === 'OPTIONS') return; " + _V),
    "skips a path list": _hook("if (['/a'].includes(request.url)) return; " + _V),
    "skips by routerPath": _hook("if (request.routeOptions.url === '/a') return; " + _V),
    "skips on a header": _hook("if (request.headers['x-internal']) return; " + _V),
    "verify behind &&": _hook("request.headers.authorization && " + _V),
    "verify in a loop": _hook("for (const x of request.body) { " + _V + " }"),
    "verify then swallowed by finally": _hook("try { " + _V + " } finally { return }"),
    "verify with allSettled": _hook("await Promise.allSettled([request.jwtVerify()])"),
    "verify with race": _hook("await Promise.race([request.jwtVerify(), sleep()])"),
    "verify returned in array": _hook("return [request.jwtVerify()]"),
    "verify in a nested function": _hook("const v = async () => { " + _V + " }; v()"),
    "verify in a timer": _hook("setTimeout(() => request.jwtVerify(), 0)"),
    "verify on the reply": _hook("await reply.jwtVerify()"),
    "verify on another object": _hook("await other.jwtVerify()"),
    "verify ignoring expiry": _hook("await request.jwtVerify({ ignoreExpiration: true })"),
    "verify unreadable options": _hook("await request.jwtVerify(opts)"),
    "verify replaced": "app.addHook('onRequest', async (request) => { request.jwtVerify = async () => {} });\n"
                       + ADD + GET,
    "verify replaced by decorateRequest": "app.decorateRequest('jwtVerify', anonymous);\n" + ADD + GET,
    "callback verify ignoring error": _hook("request.jwtVerify((e, d) => { done() })", "(request, reply, done)"),
    "callback verify and done beside it": _hook("request.jwtVerify((e) => done(e)); done()", "(request, reply, done)"),
    "done handed on": _hook("later(done)", "(request, reply, done)"),
    "done in finally": _hook("try { check(request) } finally { done() }", "(request, reply, done)"),
    "catch calls done empty": _hook("try { jwt.verify(1) } catch (e) { done() }", "(request, reply, done)"),
    "async done": _hook(_G + "return done(new Error('x')); done()", "async (request, reply, done)"),
    "no done, not async": _hook(_G + "reply.code(401).send()", "(request, reply)"),
    "four params": _hook(_V, "async (request, reply, a, b)"),
    "generator": "app.addHook('onRequest', function* (request) { yield request.jwtVerify() });\n" + GET,
    "hook factory flag off": "const need = (on) => async (req) => { if (on) await req.jwtVerify() };\n"
                             + _get("preHandler: need(false)"),
    "one of two hooks": "app.addHook('onRequest', x ? auth : anonymous);\n" + GET,
    "hook from a parameter": "function f(a, hook) { a.addHook('onRequest', hook) }\nf(app, auth);\nf(app, anonymous);\n" + GET,
    "hook list reassigned": "let hooks = [auth];\nhooks = [];\napp.get('/a', { preHandler: hooks }, h);\n",
    "hook list emptied": "const hooks = [auth];\nhooks.pop();\napp.get('/a', { preHandler: hooks }, h);\n",
    "options changed later": "const o = { preHandler: auth };\no.preHandler = anonymous;\napp.get('/a', o, h);\n",
    "options overwritten by spread": "app.get('/a', { preHandler: auth, ...{ preHandler: anonymous } }, h);\n",
    "computed key may replace": "app.get('/a', { preHandler: auth, [k]: v }, h);\n",
    "preHandler given twice": "app.get('/a', { preHandler: auth, preHandler: anonymous }, h);\n",
    "hooks on the handler object": "app.get('/a', Object.assign(h, { preHandler: auth }));\n",
    "auth without the plugin": _get("preHandler: app.auth([auth])"),
    "auth or with empty list": "app.register(require('@fastify/auth'));\n" + _get("preHandler: app.auth([])"),
    "auth and of nothing": "app.register(require('@fastify/auth'));\n"
                           + _get("preHandler: app.auth([anonymous], { relation: 'and' })"),
    "auth nested or inside": "app.register(require('@fastify/auth'));\n"
                             + _get("preHandler: app.auth([[auth, anonymous]], { relation: 'or' })").replace(
                                 "[[auth, anonymous]]", "[[auth], anonymous]"),
    "bearer in a sibling": f"app.register(async (a) => {{ a.register({_BEARER}) }});\n" + GET,
    "bearer conditional": f"if (x) app.register({_BEARER});\n" + GET,
    "bearer after the plugin of the route": f"app.register(async (a) => {{ a.get('/a', h) }});\napp.register({_BEARER});\n",
    "bearer addHook unreadable": "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], addHook: y });\n" + GET,
    "bearer spread options": "app.register(require('@fastify/bearer-auth'), { keys: ['sk_9f8a7b6c'], ...rest });\n" + GET,
    "verifyBearerAuth without plugin": _get("preHandler: app.verifyBearerAuth"),
    "basicAuth without plugin": _get("preHandler: app.basicAuth"),
    "cors is not auth": "app.register(require('@fastify/cors'));\n" + GET,
    "rate limit hook": _get("onRequest: app.rateLimit()"),
    "session alone": "app.register(require('@fastify/session'), { secret: 'x' });\n" + GET,
    "express style middleware through use": "app.register(require('@fastify/express'));\napp.use(passport.authenticate('jwt'));\n" + GET,
    "plugin from a variable": "app.register(plugins[x]);\n" + GET,
    "plugin that takes apart": "app.register(async ({ addHook }) => { addHook('onRequest', auth) });\n" + GET,
}


@pytest.mark.parametrize("name", list(NOT_PROTECTED))
def test_not_protected(tmp_path, js_mode, monkeypatch, name):
    _switches(monkeypatch, NOT_PROTECTED[name])
    states = _states(tmp_path, NOT_PROTECTED[name])
    assert states.get("/a") in (U, K), states


# -- common layouts over several files ------------------------------------------------------------
_DECO = ("export default fp(async function (fastify) {\n"
         "  fastify.register(jwt, { secret: 'k3y' });\n"
         "  fastify.decorate('authenticate', async function (request, reply) {\n"
         "    try { await request.jwtVerify() } catch (err) { reply.send(err) }\n  });\n});\n")
_HEAD = "import fp from 'fastify-plugin';\nimport jwt from '@fastify/jwt';\n"
_ROUTES = ("export default async function (fastify) {\n"
           "  fastify.get('/me', { onRequest: [fastify.authenticate] }, async () => 1);\n"
           "  fastify.get('/open', async () => 1);\n}\n")


@pytest.mark.parametrize("app", [
    "import Fastify from 'fastify';\nimport auth from './auth';\nimport routes from './routes';\n"
    "const app = Fastify();\napp.register(auth);\napp.register(routes);\n",
    "import Fastify from 'fastify';\nimport auth from './auth';\nimport routes from './routes';\n"
    "export async function build() {\n  const app = Fastify();\n  await app.register(auth);\n"
    "  await app.register(routes);\n  return app;\n}\n",
    "import Fastify from 'fastify';\nimport auth from './auth';\nimport routes from './routes';\n"
    "class Server {\n  app = Fastify();\n  start() { this.app.register(auth); this.app.register(routes); }\n}\n"
    "new Server().start();\n",
])
def test_documented_decorator_layout(tmp_path, js_mode, app):
    got = _states(tmp_path, "", {"app.ts": app, "app.js": "", "auth.ts": _HEAD + _DECO, "routes.ts": _ROUTES})
    assert got == {"/me": P, "/open": U}


@pytest.mark.parametrize("dirs", [("path.join(__dirname, 'plugins')", "path.join(__dirname, 'routes')"),
                                  ("join(import.meta.dirname, 'plugins')", "join(import.meta.dirname, 'routes')")])
def test_documented_autoload_layout(tmp_path, js_mode, dirs):
    app = ("import Fastify from 'fastify';\nimport autoload from '@fastify/autoload';\nimport path from 'node:path';\n"
           "import { join } from 'node:path';\nconst app = Fastify();\n"
           f"app.register(autoload, {{ dir: {dirs[0]} }});\napp.register(autoload, {{ dir: {dirs[1]} }});\n")
    got = _states(tmp_path, "", {"app.ts": app, "app.js": "", "plugins/auth.ts": _HEAD + _DECO,
                                 "routes/users.ts": _ROUTES})
    assert got == {"/me": P, "/open": U}


def test_hook_and_instance_from_other_files(tmp_path, js_mode):
    got = _states(tmp_path, "", {
        "app.js": "const app = require('./server');\nrequire('./routes');\n",
        "server.js": "const Fastify = require('fastify');\nconst app = Fastify();\n"
                     "app.register(require('@fastify/jwt'), { secret: 'k3y' });\n"
                     "app.addHook('onRequest', require('./auth'));\nmodule.exports = app;\n",
        "auth.js": "module.exports = async (request) => { await request.jwtVerify() };\n",
        "routes.js": "const app = require('./server');\napp.get('/x', async () => 1);\n"})
    assert got == {"/x": P}


def test_one_of_two_instances_proves_nothing(tmp_path, js_mode):
    got = _states(tmp_path, "const b = Fastify();\nconst either = x ? app : b;\n"
                            "either.addHook('onRequest', auth);\neither.get('/e', h);\n" + GET)
    assert got == {"/a": K, "/e": K} or got == {"/a": U, "/e": K}


@pytest.mark.parametrize("keys,state", [
    ("const keys = new Set(['sk_9f8a7b6c']);\n", P),
    ("const list = ['sk_9f8a7b6c'];\nconst keys = new Set(list);\n", P),
    ("const keys = new Set(['sk_9f8a7b6c']);\nkeys.add('');\n", K),
    ("const keys = ['sk_9f8a7b6c'];\nkeys.push(undefined);\n", K),
    ("const list = ['sk_9f8a7b6c'];\nlist.push('');\nconst keys = new Set(list);\n", K),
])
def test_bearer_keys_in_a_variable(tmp_path, js_mode, keys, state):
    src = keys + "app.register(require('@fastify/bearer-auth'), { keys });\n" + GET
    assert _states(tmp_path, src) == {"/a": state}


@pytest.mark.parametrize("body,state", [
    ("class S {\n  app = Fastify();\n  start() { this.app.addHook('onRequest', auth); this.app.get('/c', h) }\n}\n"
     "new S().start();\n", P),
    ("class S {\n  constructor() { this.app = Fastify(); this.hooks(); this.app.get('/c', h) }\n"
     "  hooks() { this.app.addHook('onRequest', auth) }\n}\nnew S();\n", K),
    ("class S {\n  app = Fastify();\n  secure() { this.app.addHook('onRequest', auth) }\n"
     "  start() { this.app.get('/c', h) }\n}\nnew S().start();\n", K),
    ("class S {\n  app = Fastify();\n  start(on) { if (on) this.app.addHook('onRequest', auth); this.app.get('/c', h) }\n}\n"
     "new S().start();\n", K),
])
def test_instance_held_by_a_class(tmp_path, js_mode, body, state):
    jwt = "app.register(require('@fastify/jwt'), { secret: 'k3y' });\n"
    src = "const Fastify = require('fastify');\nconst auth = async (request) => { await request.jwtVerify() };\n"
    body = body.replace("this.app.get", jwt.replace("app.", "this.app.").strip() + " this.app.get")
    (tmp_path / "app.js").write_text(src + body, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    assert [resolve(model, r, ctx).state for r in routes] == [state]


# -- a decorator that may not exist yet where the route is added ------------------------------------
_FPD = "app.register(fp(async (a) => { a.decorate('authenticate', auth); }));\n"
_USE = "app.get('/a', { preHandler: app.authenticate }, h);\n"
ORDER = {
    "queued plugin, route in the same body": (_FPD + _USE, DUNNO),
    "decorated after the route": (_USE + "app.decorate('authenticate', auth);\n", DUNNO),
    "decorated before the route": ("app.decorate('authenticate', auth);\n" + _USE, YES),
    "awaited register": ("async function m() { await app.register(fp(async (a) => { a.decorate('authenticate', auth) }));\n"
                         + _USE + "}\nm();\n", YES),
    "awaited after": ("async function m() { app.register(fp(async (a) => { a.decorate('authenticate', auth) }));\n"
                      "await app.after();\n" + _USE + "}\nm();\n", YES),
    "after without await": (_FPD + "app.after();\n" + _USE, DUNNO),
    "inside a later after": (_FPD + "app.after(() => { " + _USE + " });\n", YES),
    "conditional await": ("async function m() { app.register(fp(async (a) => { a.decorate('authenticate', auth) }));\n"
                          "if (x) await app.after();\n" + _USE + "}\nm();\n", DUNNO),
    "await in a helper not awaited": (
        "app.register(fp(async (a) => { a.decorate('authenticate', auth) }));\n"
        "async function w() { await app.after() }\nw();\n" + _USE, DUNNO),
    "route in a later plugin": (_FPD + "app.register(async (a) => { a.get('/a', { onRequest: a.authenticate }, h) });\n", YES),
    "route in an earlier plugin": (
        "app.register(async (a) => { a.get('/a', { onRequest: a.authenticate }, h) });\n" + _FPD, DUNNO),
    "later sibling inside one plugin": (
        "app.register(async (b) => { b.register(fp(async (a) => { a.decorate('authenticate', auth) }));\n"
        "b.get('/a', { preHandler: b.authenticate }, h) });\n", DUNNO),
    "in a route object": (_FPD + "app.route({ method: 'GET', url: '/a', onRequest: app.authenticate, handler: h });\n",
                          DUNNO),
    "in options written before the decorator": (
        "const o = { preHandler: app.authenticate };\napp.decorate('authenticate', auth);\napp.get('/a', o, h);\n",
        DUNNO),
    "in options written after the decorator": (
        "app.decorate('authenticate', auth);\nconst o = { preHandler: app.authenticate };\napp.get('/a', o, h);\n",
        YES),
    "decorator taken from another before it exists": (
        "app.decorate('authenticate', app.later);\napp.decorate('later', auth);\n" + _USE, DUNNO),
    "decorated in one after, used in the next": (
        "app.after(() => { app.register(fp(async (a) => { a.decorate('authenticate', auth) })) });\n"
        "app.after(() => { " + _USE + " });\n", YES),
    "helper called before the decorator": (
        "function add() { " + _USE + "}\nadd();\napp.decorate('authenticate', auth);\n", DUNNO),
    "decorated in ready": ("app.ready(() => app.decorate('authenticate', auth));\n" + _USE, DUNNO),
    "basicAuth before load": (
        "app.register(require('@fastify/basic-auth'), { validate: async (u, p) => "
        "{ if (p !== process.env.API_KEY) throw new Error('x') } });\n"
        "app.get('/a', { onRequest: app.basicAuth }, h);\n", DUNNO),
}

# -- a bare send that something may delay ----------------------------------------------------------
_BARE = "app.get('/a', { onRequest: [app.authenticate] }, h);\n"
_SEND = "if (!request.session.userId) reply.code(401).send({ e: 1 })"
DELAY = {
    "sync error handler": (
        DOC + "app.setErrorHandler((err, req, reply) => { reply.code(401).send({ m: 'x' }) });\n" + _BARE, YES),
    "async error handler": (
        DOC + "app.setErrorHandler(async (err, req, reply) => { await report(err); return reply.send('x') });\n" + _BARE,
        DUNNO),
    "error handler that sends later": (
        DOC + "app.setErrorHandler((err, req, reply) => { report(err).then(() => reply.send('x')) });\n" + _BARE, DUNNO),
    "unread error handler": (DOC + "app.setErrorHandler(handlers.error);\n" + _BARE, DUNNO),
    "async onError": (DOC + "app.addHook('onError', async (req, reply, err) => { await report(err) });\n" + _BARE, DUNNO),
    "async preSerialization": (
        "app.addHook('preSerialization', async (r, p, x) => { await z(); return x });\n" + _hook(_SEND), DUNNO),
    "unread hook name": ("for (const [n, f] of list) app.addHook(n, f);\n" + DOC + _BARE, DUNNO),
    "route errorHandler": (
        DOC + _get("onRequest: [app.authenticate], errorHandler: async (e, r, p) => { await z(); p.send('x') }"), DUNNO),
    "route onError": (DOC + _get("onRequest: [app.authenticate], onError: async (r, p, e) => { await z() }"), DUNNO),
    "route preSerialization": (
        "app.get('/a', { onRequest: async (request, reply) => { " + _SEND + " }, "
        "preSerialization: async (r, p, x) => { await z(); return x } }, h);\n", DUNNO),
    "spread that may hold onSend": (DOC + _get("...extra, onRequest: [app.authenticate]"), DUNNO),
    "onRoute that adds onSend": ("app.addHook('onRoute', (r) => { r.onSend = async () => {} });\n" + DOC + _BARE,
                                 DUNNO),
    "stream payload": (
        "const fs = require('fs');\n" + _hook("if (!request.session.userId) reply.code(401).send(fs.createReadStream('x'))"),
        DUNNO),
    "unread payload": (_hook("if (!request.session.userId) reply.code(401).send(page)"), DUNNO),
    "returned stream": (_hook("if (!request.session.userId) return reply.code(401).send(page)"), YES),
    "literal payload": (_hook(_SEND), YES),
}

# -- callback hooks ---------------------------------------------------------------------------------
_D = "(request, reply, done)"
_NO = "if (!request.session.userId) "
CALLBACKS = {
    "error name reused by a callback": (
        _hook("try { parse(request) } catch (err) { return done(err) }\n if (request.session.userId) return done();\n"
              " legacyCheck(request, (err) => done(err));", _D), DUNNO),
    "error variable that may be empty": (
        _hook("let err; try { check(request) } catch (err) { request.log.error(err) } "
              + _NO + "return done(err); done()", _D), DUNNO),
    "error replaced in the catch": (
        _hook("try { check(request) } catch (e) { e = null; return done(e) } "
              + _NO + "return done(new Error('x')); done()", _D), DUNNO),
    "error guarded by if": (
        _hook("legacyCheck(request, (err) => { if (err) return done(err); if (!request.session.userId) "
              "return done(new Error('x')); done() })", _D), YES),
    "error guard the wrong way round": (
        _hook("legacyCheck(request, (err) => { if (!err) return done(err); done() })", _D), DUNNO),
    "returns a promise variable": (_hook("const p = audit(request); " + _NO + "return p; done()", _D), DUNNO),
    "returns a ternary with a promise": (_hook("return request.session.userId ? done() : audit(request)", _D), DUNNO),
    "returns a logical with a promise": (
        _hook(_NO + "return cond && audit(request); done()", _D), DUNNO),
    "returns a ternary of done": (
        _hook("return request.session.userId ? done() : done(new Error('x'))", _D), YES),
}

# -- state and methods replaced ---------------------------------------------------------------------
_USER = _hook("if (!request.user) throw new Error('x')", kind="preHandler")
_JWT = ADD + GET
REPLACED = {
    "user with a getter": ("app.decorateRequest('user', { getter() { return this.headers['x-user'] } });\n"
                           "// session\n" + _USER, DUNNO),
    "user with a truthy default": ("app.decorateRequest('user', 'guest'); // session\n" + _USER, DUNNO),
    "user with a null default": ("app.decorateRequest('user', null); // session\n" + _USER, YES),
    "user set by setDecorator": (
        "app.addHook('onRequest', async (request) => { request.setDecorator('user', { a: request.query.x }) });\n"
        "// session\n" + _USER, DUNNO),
    "onRoute deletes": ("function strip(o) { delete o.x }\napp.addHook('onRoute', (r) => { strip(r) });\n"
                        + _get("preHandler: auth"), DUNNO),
    "onRoute computed delete": (
        "app.addHook('onRoute', (r) => { for (const k of Object.keys(r)) delete r[k] });\n" + _get("preHandler: auth"),
        DUNNO),
    "onRoute assigns": ("app.addHook('onRoute', (r) => { Object.assign(r, overrides[r.url]) });\n"
                        + _get("preHandler: auth"), DUNNO),
    "onRoute through another name": (
        "app.addHook('onRoute', (r) => { const o = r; delete o.x });\n" + _get("preHandler: auth"), DUNNO),
    "onRoute that reads": ("app.addHook('onRoute', (r) => { console.log(r.url) });\n" + _get("preHandler: auth"), YES),
    "verify assigned over": (
        "app.addHook('onRequest', async (request) => { Object.assign(request, { jwtVerify: async () => {} }) });\n" + _JWT,
        DUNNO),
    "verify redefined": (
        "app.addHook('onRequest', async (request) => { Object.defineProperty(request, 'jwtVerify', "
        "{ value: async () => {} }) });\n" + _JWT, DUNNO),
}
_REG = "const j = Fastify();\nj.register(require('@fastify/jwt'), { secret: 'k', %s });\n"
_JHOOK = "j.addHook('onRequest', async (request) => { await request.jwtVerify() });\nj.get('/a', h);\n"
RENAMED = {
    "decode renamed to verify": (_REG % "jwtDecode: 'jwtVerify'" + _JHOOK, DUNNO),
    "two names alike": (_REG % "jwtVerify: 'v', jwtDecode: 'v'" + _JHOOK.replace("jwtVerify()", "v()"), DUNNO),
}
ORDERED = {**ORDER, **DELAY, **CALLBACKS, **REPLACED, **RENAMED}


@pytest.mark.parametrize("name", list(ORDERED))
def test_order_delay_and_replacement(tmp_path, js_mode, monkeypatch, name):
    src, expected = ORDERED[name]
    _switches(monkeypatch, src)
    assert _states(tmp_path, src) == expected


# -- autoload options that leave a file out ---------------------------------------------------------
_FPHOOK = ("const fp = require('fastify-plugin');\nmodule.exports = fp(async (f) => { "
           "f.addHook('onRequest', async (r) => { await r.jwtVerify() }) });\n")
_HOOKFILE = "module.exports = async (f) => { f.addHook('onRequest', async (r) => { await r.jwtVerify() }) };\n"
_LOGFILE = "module.exports = async (f) => { f.addHook('onRequest', async (r) => { r.log.info(1) }) };\n"
_RT = "module.exports = async (f) => {{ f.get('{}', async () => 1) }};\n"
_AL = ("const path = require('path');\napp.register(require('@fastify/autoload'), "
       "{{ dir: path.join(__dirname, 'r'){} }});\n")


def _autoload(tmp_path, opts, files, tail=GET):
    return _states(tmp_path, _AL.format(opts) + tail, files)


@pytest.mark.parametrize("opts,files", [
    (", ignorePattern: /auth/", {"r/auth.js": _FPHOOK}),
    (", ignorePattern: 'auth'", {"r/auth.js": _FPHOOK}),
    (", ignorePattern: pattern", {"r/auth.js": _FPHOOK}),
    (", ignoreFilter: (p) => p.endsWith('auth.js')", {"r/auth.js": _FPHOOK}),
    (", matchFilter: (p) => p.endsWith('.route.js')", {"r/auth.js": _FPHOOK}),
    (", scriptPattern: /\\.mjs$/", {"r/auth.js": _FPHOOK}),
    (", indexPattern: /^main\\.js$/", {"r/main.js": _RT.format("/m"), "r/auth.js": _FPHOOK}),
    (", maxDepth: 1", {"r/a1/b/auth.js": _FPHOOK}),
    (", maxDepth: depth", {"r/auth.js": _FPHOOK}),
    (", ignorePattern: /p\\/auth/", {"r/p/auth.js": _FPHOOK}),
    (", ignorePattern: /^p\\/q/", {"r/p/q/auth.js": _FPHOOK}),
])
def test_autoload_left_out_hook_file(tmp_path, js_mode, opts, files):
    assert _autoload(tmp_path, opts, files)["/a"] != P


@pytest.mark.parametrize("opts,files,route", [
    (", autoHooks: true, cascadeHooks: true, overwriteHooks: true",
     {"r/_autohooks.js": _HOOKFILE, "r/pub/_autohooks.js": _LOGFILE, "r/pub/x.js": _RT.format("/x")}, "/pub/x"),
    (", autoHooks: true, autoHooksPattern: /^guard\\.js$/",
     {"r/_autohooks.js": _HOOKFILE, "r/x.js": _RT.format("/x")}, "/x"),
    (", autoHooks: true, ignorePattern: /_autohooks/",
     {"r/_autohooks.js": _HOOKFILE, "r/x.js": _RT.format("/x")}, "/x"),
    (", autoHooks: true, maxDepth: 1",
     {"r/a/b/_autohooks.js": _HOOKFILE, "r/a/b/x.js": _RT.format("/x")}, None),
])
def test_autoload_left_out_autohooks(tmp_path, js_mode, opts, files, route):
    got = _autoload(tmp_path, opts, files, "")
    assert P not in got.values() and (route is None or route in got)


def test_autoload_exact_options_keep_the_rest(tmp_path, js_mode):
    files = {"r/auth.js": _FPHOOK, "r/skip.test.js": _RT.format("/t"), "r/x.js": _RT.format("/x")}
    got = _autoload(tmp_path, ", ignorePattern: /.*\\.spec\\.js$/, maxDepth: 3", files)
    assert got["/a"] == P and got["/x"] != U
    own = {"r/x.js": "module.exports = async (f) => { f.addHook('onRequest', async (r) => { await r.jwtVerify() });\n"
                     "  f.get('/x', async () => 1) };\n"}
    assert _autoload(tmp_path / "2", ", matchFilter: m", own, "") == {"/x": P}


# -- an autoloaded file whose export cannot be read --------------------------------------------------
@pytest.mark.parametrize("text", ["module.exports = make(1);\n", "module.exports = require('some-auth');\n"])
def test_autoload_unread_export(tmp_path, js_mode, text):
    (tmp_path / "r").mkdir()
    (tmp_path / "r" / "x.js").write_text(text, encoding="utf-8")
    (tmp_path / "app.js").write_text(PRE + _AL.format("") + GET, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    assert [resolve(model, r, ctx).state for r in routes] == [K]
    assert any("r/x.js" in n for n in model.notes)


_SYNC = "  fastify.setErrorHandler((err, request, reply) => { reply.code(err.statusCode || 500).send(err) });\n"


@pytest.mark.parametrize("hook", ["[fastify.authenticate]", "fastify.authenticate"])
def test_usual_project_stays_protected(tmp_path, js_mode, hook):
    app = ("import Fastify from 'fastify';\nimport autoload from '@fastify/autoload';\nimport { join } from 'node:path';\n"
           "const app = Fastify();\napp.register(autoload, { dir: join(__dirname, 'plugins') });\n"
           "app.register(autoload, { dir: join(__dirname, 'routes') });\n")
    routes = ("export default async function (fastify) {\n" + _SYNC
              + f"  fastify.get('/me', {{ onRequest: {hook} }}, async () => 1);\n}}\n")
    got = _states(tmp_path, "", {"app.ts": app, "app.js": "", "plugins/auth.ts": _HEAD + _DECO,
                                 "routes/users.ts": routes})
    assert got == {"/me": P}


# -- order inside an async function that nothing awaits ----------------------------------------------
_USE = "app.get('/a', { onRequest: app.authenticate }, h);\n"
_AWAY = ("const fp = require('fastify-plugin');\nmodule.exports = fp(async (f) => { "
         "f.decorate('authenticate', async (r) => { await r.jwtVerify() }) });\n")
_DEC = "app.decorate('authenticate', auth);\n"
LATE_ORDER = {
    "start function": "const start = async () => { await db.connect(); " + _DEC + "};\nstart();\n" + _USE,
    "iife register": "(async () => { await app.register(require('./away')) })();\n" + _USE,
    "setup without await": "app.register(async (f) => { const setup = async (i) => { await db(); "
                           "i.decorate('authenticate', auth) };\n  setup(f); f.get('/a', { onRequest: f.authenticate }, h) });\n",
    "then is not await": "async function s() { await db(); " + _DEC + "}\ns().then(go);\n" + _USE,
    "returned by a function nobody waits for":
        "async function s() { await db(); " + _DEC + "}\nfunction t() { return s() }\nt();\n" + _USE,
    "hook": "const start = async () => { await db(); " + ADD + "};\nstart();\n" + GET,
    "hook after the route": GET + "(async () => { await db(); " + ADD + "})();\n",
    "hook for a child": "(async () => { await db(); " + ADD + "})();\napp.register(async (a) => { a.get('/a', h) });\n",
}


@pytest.mark.parametrize("name", list(LATE_ORDER))
def test_nothing_awaits_the_order(tmp_path, js_mode, name):
    assert _states(tmp_path, LATE_ORDER[name], {"away.js": _AWAY}).get("/a") in (U, K)


@pytest.mark.parametrize("src", [
    "async function s() { await db(); " + _DEC + _USE + "}\ns();\n",
    "async function s() { await db(); " + ADD + GET + "}\ns();\n",
    "async function s() { " + _DEC + "await db() }\ns();\n" + _USE,
    "async function s() { await db(); " + _DEC + "}\nasync function m() { await s(); " + _USE + "}\nm();\n",
    "async function s() { await db(); " + _DEC + "}\nasync function t() { app.addSchema({}); return s() }\n"
    "async function m() { await t(); " + _USE + "}\nm();\n",
])
def test_awaited_order_is_kept(tmp_path, js_mode, src):
    assert _states(tmp_path, src) == {"/a": P}


# -- an object that holds an instance and changes ----------------------------------------------------
_PUB = "const pub = Fastify();\napp.addHook('onRequest', auth);\n"
_DEPS = "function routes(d) { d.app.get('/a', h) }\n" + _PUB
_CLASS = "class R { constructor(app) { this.app = app } routes() { this.app.get('/a', h) } %s }\n" + _PUB
CHANGED = {
    "swapped by a function": "function swap(d) { d.app = pub }\n" + _DEPS + "const deps = { app };\nswap(deps);\nroutes(deps);\n",
    "assigned over": _DEPS + "const deps = { app };\ndeps.app = pub;\nroutes(deps);\n",
    "Object.assign": _DEPS + "const deps = { app };\nObject.assign(deps, { app: pub });\nroutes(deps);\n",
    "conditional write": _DEPS + "const deps = { app: pub };\nif (x) deps.app = app;\nroutes(deps);\n",
    "spread after": _DEPS + "const o = { app: pub };\nroutes({ app, ...o });\n",
    "instance written": _CLASS % "" + "const r = new R(app);\nr.app = pub;\nr.routes();\n",
    "method writes": _CLASS % "use(a) { this.app = a }" + "const r = new R(app);\nr.use(pub);\nr.routes();\n",
    "branch writes": "class R { constructor(app, p) { this.app = app; if (x) this.app = p }\n"
                     "  routes() { this.app.get('/a', h) } }\n" + _PUB + "new R(app, pub).routes();\n",
    "either instance": "function routes(t) { t.get('/a', h) }\n" + _PUB + "let t = pub;\nif (x) t = app;\nroutes(t);\n",
    "parameter hides the object": "const deps = { app };\n" + _PUB
                                  + "function routes(deps) { deps.app.get('/a', h) }\nroutes(wrap({ app: pub }));\n",
    "pattern hides the instance": _PUB + "function routes({ app }) { app.get('/a', h) }\nroutes(wrap({ app: pub }));\n",
}


@pytest.mark.parametrize("name", list(CHANGED))
def test_changed_holder_is_not_followed(tmp_path, js_mode, name):
    for rel, text in {"app.js": PRE + CHANGED[name]}.items():
        (tmp_path / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    got = [resolve(model, r, ctx).state for r in routes]
    assert P not in got and (got or any("app.js:" in n for n in model.notes)), (got, model.notes)


@pytest.mark.parametrize("src", [
    "function routes(d) { d.app.get('/a', h) }\n" + ADD + "const deps = { app };\nroutes(deps);\n",
    "function routes(d) { d.app.get('/a', h) }\n" + ADD + "const o = { db };\nroutes({ ...o, app });\n",
    "function routes(d) { d.app.get('/a', h) }\n" + ADD + "const r = {};\nr.app = app;\nconsole.log(r);\nroutes(r);\n",
    "class R { constructor(app) { this.app = app } routes() { this.app.get('/a', h) } }\n" + ADD
    + "const r = new R(app);\nr.routes();\n",
])
def test_unchanged_holder_is_followed(tmp_path, js_mode, src):
    assert _states(tmp_path, src) == {"/a": P}


# -- routes that must be listed or noted -------------------------------------------------------------
_R1 = "module.exports = (f) => { f.get('/z', async () => 1) };\n"
_PR = "module.exports = async (f) => { f.get('/z', async () => 1) };\n"
LISTED = {
    "forEach": {"app.js": ADD + "[require('./r1')].forEach((r) => r(app));\n", "r1.js": _R1},
    "constant list": {"app.js": ADD + "const routes = [require('./r1')];\nroutes.forEach((r) => { r(app) });\n",
                      "r1.js": _R1},
    "imported list": {"app.js": ADD + "const routes = require('./routes');\nroutes.forEach((r) => r(app));\n",
                      "routes.js": "module.exports = [require('./r1')];\n", "r1.js": _R1},
    "for of": {"app.js": ADD + "for (const r of [require('./r1')]) r(app);\n", "r1.js": _R1},
    "map register": {"app.js": ADD + "[require('./r1')].map((r) => app.register(r));\n", "r1.js": _PR},
    "list in a helper": {"app.js": ADD + "function all() { [require('./r1')].forEach((r) => r(app)) }\nall();\n",
                         "r1.js": _R1},
    "arrow field": {"app.js": ADD + "class C { constructor(a) { this.a = a }\n"
                    "  init = () => { this.a.get('/z', async () => 1) } }\nnew C(app).init();\n"},
    "routes of this": {"app.js": "function routes(s) { s.app.get('/z', async () => 1) }\n"
                       "class S { constructor() { this.app = Fastify(); this.app.addHook('onRequest', auth); "
                       "routes(this) } }\nnew S();\n"},
}


@pytest.mark.parametrize("name", list(LISTED))
def test_route_is_listed(tmp_path, js_mode, name):
    files = {**LISTED[name], "app.js": PRE + LISTED[name]["app.js"]}
    got = _states(tmp_path, "", files)
    assert "/z" in got, got


@pytest.mark.parametrize("files,where", [
    ({"app.js": "[require('./r1'), ...more].forEach((r) => r(app));\n" + GET, "r1.js": _R1}, "app.js:8"),
    ({"app.js": "handlers.forEach((r) => r(app));\n" + GET}, "app.js:8"),
    ({"p.js": "class R { constructor(a) { this.a = a } go() { this.a.get('/z', async () => 1) } }\n"
              "module.exports = async (f) => { new R(f).go() };\n",
      "package.json": '{"dependencies":{"fastify":"^5"}}'}, "p.js:2"),
])
def test_route_is_noted(tmp_path, js_mode, files, where):
    _states(tmp_path, "", {**files, "app.js": PRE + files.get("app.js", "")})
    model = project.get_model(tmp_path)
    assert any(where in n for n in model.notes), model.notes


# -- fastify-cli -------------------------------------------------------------------------------------
_CLI = ("'use strict';\nconst path = require('node:path');\nconst AutoLoad = require('@fastify/autoload');\n"
        "module.exports = async function (fastify, opts) {\n"
        "  fastify.register(AutoLoad, { dir: path.join(__dirname, 'plugins'), options: %s });\n"
        "  fastify.register(AutoLoad, { dir: path.join(__dirname, 'routes'), options: %s });\n};\n")
_ROOT = "module.exports = async function (fastify, opts) { fastify.get('/', async () => 1) };\n"


def _cli(tmp_path, script, options="Object.assign({}, opts)", hook=True):
    files = {"app.js": _CLI % (options, options), "routes/root.js": _ROOT, "routes/users/index.js": _ROOT,
             "package.json": '{"scripts":{"start":"%s"},"dependencies":{"fastify":"^5","fastify-cli":"^7",'
                             '"@fastify/autoload":"^6"}}' % script}
    if hook:
        files["plugins/auth.js"] = ("const fp = require('fastify-plugin');\nmodule.exports = fp(async (f) => {\n"
                                    "  f.register(require('@fastify/jwt'), { secret: 'k3y' });\n"
                                    "  f.addHook('onRequest', async (r) => { await r.jwtVerify() });\n});\n")
    else:
        files["plugins/a.js"] = "module.exports = require('fastify-plugin')(async (f) => {});\n"
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    routes, ctx = discover(model)
    return {r.path: (resolve(model, r, ctx).state, bool(r.meta.get("prefix_unverified")),
                     bool(r.meta.get("start_unverified"))) for r in routes}


@pytest.mark.parametrize("options", ["Object.assign({}, opts)", "{ ...opts }", "opts"])
@pytest.mark.parametrize("script", [
    "fastify start -l info app.js", "node_modules/.bin/fastify start -w -l info -P app.js",
    "node ./node_modules/fastify-cli/cli.js start app.js"])
def test_cli_project(tmp_path, js_mode, options, script):
    assert _cli(tmp_path, script, options) == {"/": (P, False, False), "/users": (P, False, False)}


def test_cli_project_without_hook(tmp_path, js_mode):
    assert _cli(tmp_path, "fastify start app.js", hook=False) == {"/": (U, False, False), "/users": (U, False, False)}


@pytest.mark.parametrize("flag", ["--prefix /v1", "-r dotenv/config", "--options"])
def test_cli_prefix_is_not_known(tmp_path, js_mode, flag):
    got = _cli(tmp_path, f"fastify start {flag} app.js")
    assert {p: v[:2] for p, v in got.items()} == {"/": (P, True), "/users": (P, True)}


def test_plugin_root_without_a_script(tmp_path, js_mode):
    assert _cli(tmp_path, "node server.js") == {"/": (P, False, True), "/users": (P, False, True)}


def test_every_start_script_counts(tmp_path, js_mode):
    guard = ("module.exports = async (f) => { f.addHook('onRequest', async (r) => { await r.jwtVerify() });\n"
             "  f.register(require('@fastify/jwt'), { secret: 'k3y' }); f.register(require('./users')) };\n")
    for order in (("app", "users"), ("users", "app")):
        root = tmp_path / order[0]
        _states(root, "", {
            "app.js": guard, "users.js": "module.exports = async (f) => { f.get('/users', async () => 1) };\n",
            "package.json": '{"scripts":{"a":"fastify start %s.js","b":"fastify start %s.js"},'
                            '"dependencies":{"fastify":"^5"}}' % order})
        model = project.get_model(root)
        routes, ctx = discover(model)
        assert {resolve(model, r, ctx).state for r in routes} == {P, U}


# -- a hook that hands on to a decorator -------------------------------------------------------------
@pytest.mark.parametrize("hook", [
    "app.addHook('onRequest', async (request, reply) => { await app.authenticate(request, reply) });\n" + GET,
    "app.addHook('onRequest', (request, reply) => app.authenticate(request, reply));\n" + GET,
    "app.get('/a', { onRequest: async (req, res) => { return app.authenticate(req, res) } }, h);\n",
    "app.addHook('onRequest', (request, reply, done) => { app.cb(request, reply, done) });\n" + GET,
    "class C { constructor(app) { this.app = app } go() { this.app.get('/a', { onRequest: [this.app.authenticate] }, h) } }\n"
    "new C(app).go();\n",
    "function go(deps) { deps.app.get('/a', { onRequest: [deps.app.authenticate] }, h) }\ngo({ app });\n",
])
def test_wrapper_of_a_decorator(tmp_path, js_mode, hook):
    dec = _DEC + ("app.decorate('cb', (request, reply, done) => { request.jwtVerify((err) => "
                  "{ if (err) return done(err); done() }) });\n")
    assert _states(tmp_path, hook + dec if "[" not in hook else dec + hook) == {"/a": P}


@pytest.mark.parametrize("hook", [
    "app.addHook('onRequest', async (request, reply) => { app.authenticate(request, reply) });\n",
    "app.addHook('onRequest', (request, reply) => { app.authenticate(request, reply) });\n",
    "app.addHook('onRequest', async (request, reply) => { await app.authenticate(reply, request) });\n",
    "app.addHook('onRequest', async (request, reply) => { if (x) await app.authenticate(request, reply) });\n",
])
def test_not_a_wrapper(tmp_path, js_mode, hook):
    assert _states(tmp_path, _DEC + hook + GET) != {"/a": P}


# -- bearer keys that may be empty -------------------------------------------------------------------
@pytest.mark.parametrize("key,state", [
    ("process.env.K || ''", K), ("process.env.K ?? ''", K), ("`${process.env.K}`", K), ("k", K),
    ("process.env.K ? process.env.K : ''", K),
    ("process.env.K", P), ("`sk-${process.env.K}`", P), ("process.env.K || 'sk_9f8a7b6c'", P)])
def test_bearer_key_that_may_be_empty(tmp_path, js_mode, monkeypatch, key, state):
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    src = ("const k = process.env.K || '';\n"
           f"app.register(require('@fastify/bearer-auth'), {{ keys: [{key}] }});\n" + GET)
    assert _states(tmp_path, src) == {"/a": state}


# -- a circular require before the decorator ---------------------------------------------------------
@pytest.mark.parametrize("load,state", [("require('./r');\n", K), ("import('./r');\n", K), ("", P)])
def test_required_before_it_is_decorated(tmp_path, js_mode, load, state):
    app = PRE + "module.exports = app;\n" + load + _DEC
    routes = ("const app = require('./app');\nconst h = async () => 1;\n"
              "app.get('/a', { onRequest: app.authenticate }, h);\n")
    assert _states(tmp_path, "", {"app.js": app, "r.js": routes}) == {"/a": state}


# -- preSerialization that delays --------------------------------------------------------------------
_BARE = ("app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } "
         "catch (e) { reply.send(e) } });\n")


@pytest.mark.parametrize("hook,state", [
    ("(request, reply, payload) => audit(payload).then(() => payload)", K),
    ("(request, reply, payload, done) => { audit().then(() => done(null, payload)) }", K),
    ("(request, reply, payload, done) => { setTimeout(done, 5) }", K),
    ("(request, reply, payload, done) => { done(null, payload) }", P),
    ("(request, reply, payload, done) => done(null, payload)", P)])
def test_preserialization_that_delays(tmp_path, js_mode, hook, state):
    assert _states(tmp_path, f"app.addHook('preSerialization', {hook});\n" + _BARE + GET) == {"/a": state}


# -- an awaited function written where it is called --------------------------------------------------
def test_awaited_function_literal(tmp_path, js_mode):
    src = "async function m() {\nawait (async () => { " + ADD + "})();\n" + GET + "}\nm();\n"
    assert _states(tmp_path, src) == {"/a": P}


@pytest.mark.parametrize("files", [
    {"app.js": "class R { constructor(a) { this.app = a } list() {}\n"
               "  routes() { this.app.get('/a', this.list.bind(this)) } }\n" + ADD + "new R(app).routes();\n"},
    {"app.js": ADD + "const routes = require('./routes');\nroutes.forEach((r) => r(app));\n",
     "routes.js": "module.exports = [require('./r1')];\n", "r1.js": _R1.replace("/z", "/a")},
    {"app.js": ADD + "const routes = require('./routes');\nroutes.forEach((route) => route(app));\n",
     "routes.js": "module.exports = [require('./r1')];\n", "r1.js": _R1.replace("/z", "/a")},
])
def test_common_shapes_stay_protected(tmp_path, js_mode, files):
    assert _states(tmp_path, "", {**files, "app.js": PRE + files["app.js"]}) == {"/a": P}


def test_instance_in_plugin_options_is_noted(tmp_path, js_mode):
    _states(tmp_path, "const pub = Fastify();\napp.register(async (f, { app }) => { app.get('/a', h) }, "
                      "{ app: pub });\n")
    assert any("app.js:9" in n for n in project.get_model(tmp_path).notes)


@pytest.mark.parametrize("src", [
    "const deps = { app, swap() { this.app = pub } };\ndeps.swap();\nroutes(deps);\n",
    "let t = app;\nfunction pick() { t = pub }\npick();\nroutes({ app: t });\n",
])
def test_changed_from_inside_is_not_followed(tmp_path, js_mode, src):
    head = "function routes(d) { d.app.get('/a', h) }\n" + _PUB
    assert P not in _states(tmp_path, head + src).values()


# -- `await (f)(..)` is one call, where it is written ------------------------------------------------
@pytest.mark.parametrize("body", [
    "if (request.headers.authorization) { await (auth)(request, reply) }",
    "try { await (auth)(request, reply) } catch (e) {}",
    "x && await (auth)(request, reply)",
    "x ? await (auth)(request, reply) : 0",
    "await (auth)(request, reply).catch(() => {})",
])
def test_awaited_call_in_parentheses_is_not_doubled(tmp_path, js_mode, body):
    assert _states(tmp_path, _hook(body)) != {"/a": P}


def test_awaited_call_in_parentheses(tmp_path, js_mode):
    assert _states(tmp_path, _hook("await (auth)(request, reply)")) == {"/a": P}


def test_conditional_setup_in_parentheses(tmp_path, js_mode):
    src = ("async function setup(a) { a.addHook('onRequest', auth) }\n"
           "async function m() { if (x) { await (setup)(app) }\n" + GET + "}\nm();\n")
    assert _states(tmp_path, src) != {"/a": P}


def test_await_in_the_arguments_suspends(tmp_path, js_mode):
    src = ("async function setup() { app.register(cors, { origin: await load() }); "
           "app.decorate('authenticate', auth) }\nsetup();\napp.get('/a', { onRequest: app.authenticate }, h);\n")
    assert _states(tmp_path, src) == {"/a": K}


def test_instance_in_a_field_that_is_handed_on(tmp_path, js_mode):
    files = {"app.js": "const Fastify = require('fastify');\nconst { U } = require('./u');\n"
                       "class Server { constructor() { this.app = Fastify() }\n"
                       "  async start() { await this.app.register(cors); this.routes() }\n"
                       "  routes() { new U(this.app).add() } }\nnew Server().start();\n",
             "u.js": "class U { constructor(app) { this.app = app } add() { this.app.get('/z', async () => 1) } }\n"
                     "module.exports = { U };\n"}
    got = _states(tmp_path, "", files)
    assert got.get("/z") in (U, K), (got, project.get_model(tmp_path).notes)


# -- a filled-in header in another file than the check -----------------------------------------------
@pytest.mark.parametrize("fill,more", [
    ("request.headers.authorization = request.headers.authorization || `Bearer ${process.env.DEV_TOKEN}`", {}),
    ("request.raw.headers.authorization = 'Bearer abc'", {}),
    ("require('./fill')(request)",
     {"plugins/fill.js": "module.exports = (r) => { r.raw.headers.authorization = 'Bearer abc' };\n"}),
    ("request.log.info(1)", None),
])
def test_filled_header_in_another_file(tmp_path, js_mode, fill, more):
    plugin = "const fp = require('fastify-plugin');\nmodule.exports = fp(async (f) => {{ {} }});\n"
    files = {
        "app.js": "const app = require('fastify')();\napp.register(require('./plugins/dev'));\n"
                  "app.register(require('./plugins/auth'));\napp.register(require('./routes/a'));\n",
        "plugins/dev.js": plugin.format("f.addHook('onRequest', async (request) => { %s })" % fill),
        "plugins/auth.js": plugin.format("f.register(require('@fastify/jwt'), { secret: 'k3y' }); "
                                         "f.decorate('authenticate', async (request) => { await request.jwtVerify() })"),
        "routes/a.js": "module.exports = async (f) => { f.get('/a', { onRequest: [f.authenticate] }, async () => 1) };\n",
        **(more or {})}
    assert _states(tmp_path, "", files) == {"/a": P if more is None else K}
