"""A token that a helper of the project may supply itself is no proof; every test runs on both frontends."""
import pytest

import test_js_auth as express
import test_js_auth_fastify as fastify
import test_js_auth_nestjs as nest
import test_js_auth_nextjs as nextjs
from checks.jsengine import assumptions, classes, project, routes_koa
from checks.jsengine import auth

P, K = "protected", "unknown"
_APP = ("const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\n"
        "const DEV = 'dev-token';\n")
_GUARD = ("function guard(req, res, next) {\n  const t = ext(req);\n  if (!t) return res.sendStatus(401);\n"
          "  jwt.verify(t, 'k3y');\n  next();\n}\napp.get('/a', guard, (req, res) => res.json({}));\n")
_H = "const h = req.headers.authorization;"

_NO_PROOF = {
    "env fallback": "const ext = req => req.headers.authorization?.split(' ')[1] || process.env.DEV_TOKEN;",
    "constant": f"function ext(req) {{ {_H} if (!h) return DEV; return h.split(' ')[1]; }}",
    "literal": "function ext(req) { return req.headers.authorization ?? 'x.y.z'; }",
    "conditional": f"function ext(req) {{ {_H} return h ? h.slice(7) : DEV; }}",
    "setting": "const config = require('./c');\nfunction ext(req) { return req.cookies.t || config.devToken; }",
    "call without the request": "function ext(req) { return req.cookies.t || mint(); }\nfunction mint() { return DEV }",
    "earlier assignment": f"function ext(req) {{ let t = DEV; {_H} if (h) t = h; return t; }}",
    "later assignment": f"function ext(req) {{ let t = req.headers.authorization; if (!t) t = DEV; return t; }}",
    "or-assign": "function ext(req) { let t = req.cookies.t; t ||= DEV; return t; }",
    "parameter default": "function ext(req, d = DEV) { return req.cookies.t || d; }",
    "default of the credential": "const pick = (h = DEV) => h.slice(7);\n"
                                 "function ext(req) { return pick(req.headers.authorization); }",
    "destructuring default": "function ext(req) { const { authorization = DEV } = req.headers; return authorization; }",
    "nested helper": "function raw(req) { return req.headers.authorization || DEV; }\n"
                     "function ext(req) { return raw(req).replace('Bearer ', ''); }",
    "replacement": "function ext(req) { return (req.cookies.t || '').replace(/^$/, DEV); }",
    "catch": "function ext(req) { try { return req.cookies.t.trim(); } catch { return DEV; } }",
    "switch": "function ext(req) { switch (req.query.k) { case 'd': return DEV; default: return req.query.t; } }",
    "object member": "function read(req) { return { token: req.cookies.t || DEV }; }\n"
                     "function ext(req) { return read(req).token; }",
    "a local object that is written": "function ext(req) { const o = { s: '' }; o.t = DEV; return req.cookies.t || o.t; }",
    "a list that is filled": "function ext(req) { const l = []; if (req.cookies.t) l.push(req.cookies.t); "
                             "l.push(DEV); return l[0]; }",
    "the request is written": "function ext(req) { req.headers.authorization ||= DEV; return req.headers.authorization; }",
    "async": "async function ext(req) { return req.cookies.t || DEV; }",
    "class method": "class T { get(req) { return req.cookies.t || DEV; } }\nconst tokens = new T();\n"
                    "const ext = req => tokens.get(req);",
    "object of functions": "const tokens = { get: req => req.cookies.t || DEV };\nconst ext = req => tokens.get(req);",
}

_PROOF = {
    "bearer": f"function ext(req) {{ {_H} if (!h || !h.startsWith('Bearer ')) return null; return h.split(' ')[1]; }}",
    "optional chain": "const ext = req => req.headers.authorization?.split(' ')[1];",
    "cookie then header": "function ext(req) { return req.cookies?.t || req.headers.authorization || undefined; }",
    "empty": "function ext(req) { return req.headers.authorization?.replace('Bearer ', '') ?? ''; }",
    "assigned in branches": f"function ext(req) {{ let t = null; {_H} if (h) {{ t = h.slice(7); }} "
                            "else if (req.query.t) { t = req.query.t; } return t; }",
    "reassigned": "function ext(req) { let t = req.headers.authorization || ''; "
                  "if (t.startsWith('Bearer ')) t = t.slice(7); return t || null; }",
    "regex": "function ext(req) { const m = /^Bearer (.+)$/i.exec(req.headers.authorization || ''); "
             "return m ? m[1] : false; }",
    "parts": "function ext(req) { const [scheme, token] = (req.headers.authorization || '').split(' '); "
             "if (scheme.toLowerCase() !== 'bearer') { throw new Error('no'); } return token; }",
    "array header": "function ext(req) { const h = req.headers['x-token']; return Array.isArray(h) ? h[0] : h; }",
    "nested": "const strip = (h = '') => h.startsWith('Bearer ') ? h.slice(7) : h;\n"
              "function ext(req) { return strip(req.headers.authorization); }",
    "given null": "function ext(req, d) { return req.cookies.t || d; }",
    "string of it": "function ext(req) { return String(req.query.token || ''); }",
    "object": "function read(req) { return { kind: 'bearer', token: req.cookies.t }; }\n"
              "function ext(req) { return read(req).token; }",
}


def _express(tmp_path, helper, guard=_GUARD):
    states = express._run(tmp_path, {"app.js": _APP + helper + "\n" + guard})[0]
    return states["/a"]


@pytest.mark.parametrize("name", _NO_PROOF)
def test_express_helper_that_may_supply_the_token(tmp_path, js_mode, name):
    got = _express(tmp_path, _NO_PROOF[name])
    assert got["state"] == K and "ext(" in " ".join(got["reasons"]), got


@pytest.mark.parametrize("name", _PROOF)
def test_express_helper_that_only_reads_the_request(tmp_path, js_mode, name):
    got = _express(tmp_path, _PROOF[name])
    assert got["state"] == P, got


def test_express_helper_in_the_call_and_given_to_a_check(tmp_path, js_mode):
    bad = _NO_PROOF["constant"] + "\n"
    direct = "function guard(req, res, next) { jwt.verify(ext(req), 'k3y'); next(); }\napp.get('/a', guard, h);\n"
    handed = ("function check(t) { jwt.verify(t, 'k3y'); }\n"
              "function guard(req, res, next) { check(ext(req)); next(); }\napp.get('/a', guard, h);\n")
    h = "const h = (req, res) => res.json({});\n"
    assert _express(tmp_path / "d", bad + h, direct)["state"] == K
    assert _express(tmp_path / "c", bad + h, handed)["state"] == K
    good = _PROOF["bearer"] + "\n" + h
    assert _express(tmp_path / "g", good, handed)["state"] == P


def test_express_helper_of_another_file_and_a_package_call(tmp_path, js_mode):
    for name, body, want in (("bad", "req.cookies.t || process.env.T", K), ("good", "req.cookies.t", P)):
        files = {"app.js": _APP + "const { ext } = require('./t');\n" + _GUARD,
                 "t.js": f"exports.ext = req => {body};\n"}
        assert express._run(tmp_path / name, files)[0]["/a"]["state"] == want
    lib = "const lib = require('some-lib');\nconst ext = req => lib.read(req);\n"
    assert _express(tmp_path / "lib", lib)["state"] == P


@pytest.mark.parametrize("body,want", [("ctx.get('authorization').slice(7)", P),
                                       ("ctx.get('authorization').slice(7) || process.env.T", K)])
def test_koa(tmp_path, js_mode, body, want):
    express._w(tmp_path, {"app.js": "const Koa = require('koa');\nconst Router = require('@koa/router');\n"
               "const jwt = require('jsonwebtoken');\nconst app = new Koa();\nconst router = new Router();\n"
               f"const ext = ctx => {body};\n"
               "const guard = async (ctx, next) => { jwt.verify(ext(ctx), 'k3y'); await next(); };\n"
               "router.get('/a', guard, ctx => { ctx.body = 1 });\napp.use(router.routes());\n"})
    model = project.get_model(tmp_path)
    routes, events = routes_koa.discover(model)
    assert [auth.resolve(model, r, events).state for r in routes] == [want]


@pytest.mark.parametrize("body,want", [("c.req.header('authorization')?.slice(7)", P),
                                       ("c.req.header('authorization')?.slice(7) ?? 'dev'", K)])
def test_hono(tmp_path, js_mode, body, want):
    src = ("import { Hono } from 'hono'\nimport { verify } from 'hono/jwt'\nconst app = new Hono()\n"
           f"const ext = c => {body};\n"
           "const guard = async (c, next) => { await verify(ext(c), 'k3y'); await next(); };\n"
           "app.get('/a', guard, c => c.text('x'))\n")
    assert express._states(tmp_path, {"app.ts": src}, hono=True) == {"/a": want}


@pytest.mark.parametrize("body,want", [("request.headers.authorization?.slice(7)", P),
                                       ("request.headers.authorization?.slice(7) || 'dev'", K)])
def test_fastify(tmp_path, js_mode, body, want):
    src = ("const jwt = require('jsonwebtoken');\n"
           f"const ext = request => {body};\n"
           "const guard = async (request) => { jwt.verify(ext(request), 'k3y'); };\n"
           "app.get('/a', { onRequest: guard }, async () => 1);\n")
    assert fastify._states(tmp_path, src) == {"/a": want}


@pytest.mark.parametrize("body,want", [("req.headers.get('authorization')?.slice(7)", P),
                                       ("req.headers.get('authorization')?.slice(7) || process.env.T", K)])
def test_nextjs(tmp_path, js_mode, body, want):
    src = ("import jwt from 'jsonwebtoken'\n"
           f"function ext(req) {{ return {body} }}\n"
           "export async function GET(req) { jwt.verify(ext(req), 'k3y'); return Response.json({}) }\n")
    states, _, _ = nextjs._run(tmp_path, {"app/api/items/route.ts": src})
    assert [a.state for _, a in states.values()] == [want]


_OWN = "private extract(request) { return request.headers.authorization?.split(' ')[1]; }"
_SERVICE = """
@Injectable()
export class Tokens {
  read(request) { return BODY; }
}
"""


@pytest.mark.parametrize("body,want", [
    ("request.headers.authorization?.split(' ')[1]", P),
    ("request.headers.authorization?.split(' ')[1] || process.env.DEV_TOKEN", K),
    ("request.headers.authorization?.split(' ')[1] || constants.guest", K),
])
def test_nest_own_method(tmp_path, js_mode, body, want):
    src = nest._app(body=f"{nest.USE} @Get('a') a() {{}}").replace(
        _OWN, f"private extract(request) {{ return {body}; }}")
    assert nest._states(tmp_path, src) == {"/a": want}


@pytest.mark.parametrize("body,want", [("request.headers.authorization?.split(' ')[1]", P),
                                       ("request.headers.authorization || this.fallback", K)])
def test_nest_injected_service(tmp_path, js_mode, body, want):
    main = nest._app(body=f"{nest.USE} @Get('a') a() {{}}", providers="Tokens").replace(
        "private readonly jwtService: JwtService", "private readonly jwtService: JwtService, private tokens: Tokens"
    ).replace("this.extract(request)", "this.tokens.read(request)").replace(
        "const constants", "import { Tokens } from './tokens';\nconst constants")
    service = "import { Injectable } from '@nestjs/common';\n" + _SERVICE.replace("BODY", body)
    assert nest._states(tmp_path, {"main.ts": main, "tokens.ts": service}) == {"/a": want}


_METHOD = "if (!this.on) return DEV; return req.headers.authorization || DEV;"
_GUARD_AT = "(req, res, next) => { jwt.verify(this.ext(req), 'k3y'); next(); }"
_USE = "const h = (req, res) => res.json({});\nconst a = new Auth();\napp.get('/a', a.guard, h);\n"
_CLASSES = {
    "arrow field": "class Auth { ext(req) { BODY } guard = " + _GUARD_AT + " }\n",
    "made by a method": "class Auth { ext(req) { BODY } make() { return " + _GUARD_AT + " } "
                        "}\n",
    "local first": "class Auth { ext(req) { BODY } guard = (req, res, next) => { const t = this.ext(req); "
                   "jwt.verify(t, 'k3y'); next(); } }\n",
    "field of a function": "class Auth { ext = req => { BODY }; guard = " + _GUARD_AT + " }\n",
    "base class": "class Base { ext(req) { BODY } }\nclass Auth extends Base { guard = " + _GUARD_AT + " }\n",
    "super": "class Base { ext(req) { BODY } }\nclass Auth extends Base { "
             "guard = (req, res, next) => { jwt.verify(super.ext(req), 'k3y'); next(); } }\n",
    "static": "class T { static read(req) { BODY } }\nclass Auth { guard = (req, res, next) => "
              "{ jwt.verify(T.read(req), 'k3y'); next(); } }\n",
    "typed by new": "class T { read(req) { BODY } }\nclass Auth { t = new T(); guard = (req, res, next) => "
                    "{ jwt.verify(this.t.read(req), 'k3y'); next(); } }\n",
    "method of a method": "class T { read(req) { return this.raw(req) } raw(req) { BODY } }\nclass Auth { "
                          "t = new T(); guard = (req, res, next) => { jwt.verify(this.t.read(req), 'k3y'); next(); } }\n",
}


@pytest.mark.parametrize("name", _CLASSES)
def test_method_of_a_class(tmp_path, js_mode, name):
    for sub, body, want in (("bad", _METHOD, K), ("good", "return req.headers.authorization;", P)):
        src = _APP + _CLASSES[name].replace("BODY", body) + _USE
        if name == "made by a method":
            src = src.replace("a.guard", "a.make()")
        got = express._run(tmp_path / sub, {"app.js": src})[0]["/a"]
        assert got["state"] == want, (sub, got)


@pytest.mark.parametrize("decl", [
    "class Auth extends Missing {",
    "class Auth extends wrap(Base) {",
    "class Auth {",
    "class Auth { constructor() { this.ext = () => DEV; } ext(req) { return req.query.t }",
])
def test_method_that_cannot_be_followed_is_no_proof(tmp_path, js_mode, decl):
    src = _APP + "class Base {}\nconst wrap = c => c;\n" + decl + " guard = " + _GUARD_AT + " }\n" + _USE
    assert express._run(tmp_path, {"app.js": src})[0]["/a"]["state"] == K


def test_method_of_a_base_of_a_package(tmp_path, js_mode):
    src = ("const { Base } = require('some-lib');\nclass Own extends Base { run(req) { return this.ext(req) } }\n"
           "class Lost { run(req) { return this.ext(req) } }\n")
    express._w(tmp_path, {"app.js": src})
    project.reset_cache()
    model = project.get_model(tmp_path)
    call = {"k": "member", "obj": {"k": "name", "id": "this"}, "prop": "ext"}
    assert classes.called_member(model, "app.js", {**call, "line": 2}) is None  # read as any call of a package
    assert classes.called_member(model, "app.js", {**call, "line": 3}) == []  # found nowhere


@pytest.mark.parametrize("decl,body,want", [
    ("@Inject() private tokens: Tokens;", "return this.raw(request) } raw(r) { return r.headers.a || 'dev'", K),
    ("@Inject() private tokens: Tokens;", "return this.raw(request) } raw(r) { return r.headers.a", P),
])
def test_nest_service_in_a_field(tmp_path, js_mode, decl, body, want):
    main = nest._app(body=f"{nest.USE} @Get('a') a() {{}}", providers="Tokens").replace(
        "this.extract(request)", "this.tokens.read(request)").replace(
        "const constants", "import { Tokens } from './tokens';\nconst constants").replace(
        "private extract(request)", decl + "\n  private extract(request)")
    service = "import { Injectable } from '@nestjs/common';\n" + _SERVICE.replace("return BODY;", body + ";")
    assert nest._states(tmp_path, {"main.ts": main, "tokens.ts": service}) == {"/a": want}


@pytest.mark.parametrize("body,want", [("request.headers.authorization?.split(' ')[1]", P),
                                       ("request.headers.authorization || process.env.T", K)])
def test_nest_token_kept_on_the_request(tmp_path, js_mode, body, want):
    src = nest._app(body=f"{nest.USE} @Get('a') a() {{}}").replace(
        _OWN, f"private extract(request) {{ return {body}; }}").replace(
        "const token = this.extract(request)", "request.token = this.extract(request); const token = request.token")
    assert "request.token" in src
    got = nest._states(tmp_path, src)["/a"]
    assert got == want if want == P else got != P


_OBJECTS = {
    "rest": ("const first = (...v) => v.find(Boolean);\n"
             "const ext = req => first(req.headers.authorization, process.env.T);", K),
    "rest of the request": ("const first = (...v) => v.find(Boolean);\n"
                            "const ext = req => first(req.headers.authorization, req.query.t);", P),
    "property of the argument": ("const pick = o => o.req.headers.a || o.fallback;\n"
                                 "const ext = req => pick({ req, fallback: 'a.b.c' });", K),
    "destructured argument": ("const pick = ({ req, fallback }) => req.headers.a || fallback;\n"
                              "const ext = req => pick({ req, fallback: 'a.b.c' });", K),
    "destructured later": ("function pick(o) { const { fallback } = o; return o.req.headers.a || fallback; }\n"
                           "const ext = req => pick({ req, fallback: 'a.b.c' });", K),
    "name used as a key": ("const pick = ({ req, name }) => req.headers[name];\n"
                           "const ext = req => pick({ req, name: 'authorization' });", P),
    "property of the result": ("const read = req => ({ token: req.headers.a, alt: 'a.b.c' });\n"
                               "function ext(req) { const { token, alt } = read(req); return token || alt; }", K),
    "result with a failure": ("function read(req) { const h = req.headers.a; if (!h) return { ok: false, "
                              "error: 'missing' }; return { ok: true, token: h }; }\n"
                              "const ext = req => read(req).token;", P),
    "result destructured": ("function read(req) { const h = req.headers.a; if (!h) return { token: null, "
                            "error: 'missing' }; return { token: h, error: null }; }\n"
                            "function ext(req) { const { token, error } = read(req); if (error) return; "
                            "return token; }", P),
    "empty defaults": ("function ext(req) { const [scheme = '', token = ''] = req.headers.a.split(' '); "
                       "return scheme === 'b' ? token : null; }", P),
    "empty object default": ("const pick = (o = {}) => o.a;\nconst ext = req => pick(req.headers);", P),
    "a default with a value": ("function ext(req) { const [scheme = '', token = DEV] = req.headers.a.split(' '); "
                               "return token; }", K),
    "environment of the context": ("const ext = req => req.headers.a ?? req.env.DEV_TOKEN;", K),
    "server of the context": ("const ext = req => req.headers.a || req.server.devToken;", K),
}


@pytest.mark.parametrize("name", _OBJECTS)
def test_arguments_results_and_the_context(tmp_path, js_mode, name):
    helper, want = _OBJECTS[name]
    got = _express(tmp_path, helper)
    assert got["state"] == want, got


@pytest.mark.parametrize("guard,want", [
    ("const t = req.cookies.t || DEV; jwt.verify(t, 'k3y');", K),
    ("check(req.headers.a || DEV);", K),
    ("check(req.headers.a ?? process.env.T);", K),
    ("check(req.headers.a ? req.headers.a : DEV);", K),
    ("check((req.headers.a || DEV).replace('x', ''));", K),
    ("check({ token: req.headers.a || DEV });", K),
    ("check(req.headers.a || '');", P),
    ("check(req.headers.a ? req.headers.a : null);", P),
    ("checkDefault(req.headers.a);", K),
    ("checkEmpty(req.headers.a);", P),
    ("req.token = req.headers.a || DEV; jwt.verify(req.token, 'k3y');", K),
    ("req.token = req.headers.a; jwt.verify(req.token, 'k3y');", P),
    ("req.token = ext(req); req.token = req.token.slice(7); jwt.verify(req.token, 'k3y');", P),
    ("jwt.verify(req.app.devToken, 'k3y');", K),
])
def test_fallback_written_at_the_check(tmp_path, js_mode, guard, want):
    checks = ("const ext = req => req.headers.a;\n"
              "function check(t) { jwt.verify(t.token || t, 'k3y'); }\n"
              "function checkDefault(t = DEV) { jwt.verify(t, 'k3y'); }\n"
              "function checkEmpty(t = '') { jwt.verify(t, 'k3y'); }\n")
    src = _APP + checks + "function guard(req, res, next) { " + guard + " next(); }\napp.get('/a', guard, h);\n"
    got = express._run(tmp_path, {"app.js": src + "const h = 1;\n"})[0]["/a"]["state"]
    assert got == want if "check" in guard or want == P else got != P


def test_fallback_that_only_a_comparison_sees(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(assumptions, "ASSUME_ENV_SECRETS", True)
    src = _APP + ("const norm = c => c.headers ? c : { headers: {} };\n"
                  "function checkKey(c) { if (c.headers['x-api-key'] !== process.env.API_KEY) throw new Error('no'); }\n"
                  "function guard(req, res, next) { checkKey(norm(req)); next(); }\n"
                  "app.get('/a', guard, (req, res) => res.json({}));\n")
    assert express._run(tmp_path, {"app.js": src})[0]["/a"]["state"] == P


_SUB = ("class Base { ext(req) { BASE } guard = (req, res, next) => { jwt.verify(this.ext(req), 'k3y'); next(); } }\n"
        "class Auth extends Base { ext(req) { return req.headers.authorization || DEV; } }\n")
_SUB_FIELD = ("class T { read(req) { return this.raw(req) } raw(req) { return req.headers.a } }\n"
              "class D extends T { raw(req) { return req.headers.a || DEV } }\n"
              "class Auth { t = new D(); guard = (req, res, next) => { jwt.verify(this.t.read(req), 'k3y'); next(); } }\n")
_SUB_SWAP = ("class T { read(req) { return req.headers.a } }\nclass D { read(req) { return DEV } }\n"
             "class Base { t = new T(); guard = (req, res, next) => { jwt.verify(this.t.read(req), 'k3y'); next(); } }\n"
             "class Auth extends Base { t = new D(); }\n")


@pytest.mark.parametrize("classes_", [_SUB.replace("BASE", "return req.headers.authorization;"), _SUB_FIELD,
                                      _SUB_SWAP])
def test_this_is_the_object_not_the_class_of_the_text(tmp_path, js_mode, classes_):
    got = express._run(tmp_path, {"app.js": _APP + classes_ + _USE})[0]["/a"]
    assert got["state"] == K, got


_BASE_GUARD = """
class Base {
  constructor(protected readonly jwtService: JwtService) {}
  async canActivate(context) {
    const request = context.switchToHttp().getRequest();
    const token = this.extract(request);
    if (!token) { throw new UnauthorizedException(); }
    await this.jwtService.verifyAsync(token, { secret: constants.secret });
    return true;
  }
  BASE
}
@Injectable()
class TokenGuard extends Base { OVER }
"""


def _nest_sub(base, over):
    src = nest._app(body=f"{nest.USE} @Get('a') a() {{}}")
    start, end = src.index("@Injectable()\nclass TokenGuard"), src.index("@Controller")
    return src[:start] + _BASE_GUARD.lstrip().replace("BASE", base).replace("OVER", over) + src[end:]


_HEAD = "return request.headers.authorization;"


@pytest.mark.parametrize("base,over,want", [
    (f"protected extract(request) {{ {_HEAD} }}", "protected extract(r) { return r.headers.authorization || 'x.y'; }", K),
    ("protected extract(request) { throw new Error(); }", "protected extract(r) { return r.headers.a || 'x.y'; }", K),
    (f"protected extract(request) {{ {_HEAD} }}",
     "protected extract(r) { return super.extract(r) || 'x.y'; }", K),
    (f"protected extract(request) {{ return this.raw(request); }} raw(request) {{ {_HEAD} }}",
     "raw(r) { return r.headers.a || 'x.y'; }", K),
    ("protected abstract extract(request): string;", f"protected extract(request) {{ {_HEAD} }}", P),
    (f"protected extract(request) {{ {_HEAD} }}", "", P),
])
def test_nest_subclass_of_a_guard(tmp_path, js_mode, base, over, want):
    got = nest._states(tmp_path, _nest_sub(base, over))["/a"]
    assert got == want if want == P else got != P


_CHANGED = {
    "filled by a callee": "const fill = o => { if (!o.token) o.token = o.dev; };\n"
                          "function ext(req) { const o = { token: req.headers.a, dev: DEV }; fill(o); return o.token; }",
    "another name": "function ext(req) { const o = { token: req.headers.a, dev: DEV }; const p = o; "
                    "p.token = p.token || p.dev; return o.token; }",
    "a closure": "function ext(req) { const o = { token: req.headers.a, dev: DEV }; "
                 "const f = () => { o.token = o.dev }; f(); return o.token; }",
    "a method of it": "function ext(req) { const o = { token: req.headers.a, dev: DEV, fix() { this.token = DEV } }; "
                      "o.fix(); return o.token; }",
    "returned": "function make(req) { const o = { token: req.headers.a, dev: DEV }; keep(o); return o; }\n"
                "const keep = o => { o.token = o.dev };\nconst ext = req => make(req).token;",
    "nested": "const fill = o => { o.token = o.dev };\n"
              "function ext(req) { const o = { in: { token: req.headers.a, dev: DEV } }; fill(o.in); "
              "return o.in.token; }",
    "the parameter": "const fill = o => { o.token = o.dev };\n"
                     "const pick = o => { fill(o); return o.token };\n"
                     "const ext = req => pick({ token: req.headers.a, dev: DEV });",
}


@pytest.mark.parametrize("name", _CHANGED)
def test_property_of_an_object_that_may_be_changed(tmp_path, js_mode, name):
    got = _express(tmp_path, _CHANGED[name])
    assert got["state"] == K, got


def test_property_of_a_result_that_may_be_changed(tmp_path, js_mode):
    helper = "const read = req => ({ token: req.headers.a, dev: DEV });\nconst fill = o => { o.token = o.dev };\n"
    guard = "function guard(req, res, next) { const r = read(req); USE jwt.verify(r.token, 'k3y'); next(); }\n"
    tail = "app.get('/a', guard, (req, res) => res.json({}));\n"
    assert _express(tmp_path / "bad", helper, guard.replace("USE", "fill(r);") + tail)["state"] == K
    assert _express(tmp_path / "good", helper, guard.replace("USE", "") + tail)["state"] == P


_CHECKS = ("function check(t) { jwt.verify(t, 'k3y'); }\n"
           "function rest(...t) { jwt.verify(t.find(Boolean), 'k3y'); }\n"
           "function either(o) { jwt.verify(o.token || o.dev, 'k3y'); }\n"
           "function first(o) { jwt.verify(o.token, 'k3y'); }\n"
           "function later(o) { fill(o); jwt.verify(o.token, 'k3y'); }\n"
           "const fill = o => { o.token = o.dev };\n")
_H_A = "req.headers.a"


def _checked(tmp_path, call):
    src = _APP + _CHECKS + "function guard(req, res, next) { " + call + " next(); }\napp.get('/a', guard, h);\n"
    return express._run(tmp_path, {"app.js": src + "const h = 1;\n"})[0]["/a"]["state"]


@pytest.mark.parametrize("call", [
    f"check(`${{{_H_A} || DEV}}`);", f"check(String({_H_A} || DEV));", f"check(''.concat({_H_A} || DEV));",
    f"check({_H_A}.concat(DEV));", f"let t; check(t = {_H_A} || DEV);", f"check([{_H_A}, DEV].find(Boolean));",
    f"check([{_H_A}, DEV].filter(Boolean)[0]);", f"rest({_H_A}, DEV);", f"either({{ token: {_H_A}, dev: DEV }});",
    f"later({{ token: {_H_A}, dev: DEV }});",
])
def test_every_form_given_to_a_check_is_judged(tmp_path, js_mode, call):
    assert _checked(tmp_path, call) != P


@pytest.mark.parametrize("call", [
    f"check(`${{{_H_A}}}`);", f"check(String({_H_A} || ''));", f"check([{_H_A}, req.query.t].find(Boolean));",
    f"first({{ token: {_H_A}, dev: DEV }});", f"first({{ token: {_H_A}, res }});", f"rest({_H_A}, req.query.t);",
    f"either({{ token: {_H_A}, dev: req.query.t }});", f"check({_H_A}.split(' ')[1]);",
])
def test_forms_given_to_a_check_that_only_read_the_request(tmp_path, js_mode, call):
    assert _checked(tmp_path, call) == P


@pytest.mark.parametrize("helper", [
    "const pick = ({ headers, app }) => headers.a || app.dev;\nconst ext = req => pick(req);",
    "const pick = ({ req, env }) => req.headers.a || env.DEV;\nconst ext = req => pick(req);",
    "const pick = ({ headers, server }) => headers.a || server.dev;\nconst ext = req => pick(req);",
    "const ext = req => req.headers.a || req.request.app.dev;",
    "const ext = req => req.headers.a || req.routeOptions.config.token;",
    "const ext = req => req.headers.a || req.req.raw.cf.token;",
    "const { env } = require('hono/adapter');\nconst ext = req => req.headers.a || env(req).DEV_TOKEN;",
    "const { env } = require('hono/adapter');\nconst ext = req => env(req).DEV_TOKEN;",
])
def test_the_application_side_of_a_context(tmp_path, js_mode, helper):
    got = _express(tmp_path, helper)
    assert got["state"] == K, got


def test_type_parameter_is_not_a_package(tmp_path, js_mode):
    src = ("class Base<S extends object> { constructor(private tokens: S) {}\n"
           "  run(req) { return this.tokens.read(req) } }\n")
    express._w(tmp_path, {"app.ts": src})
    project.reset_cache()
    model = project.get_model(tmp_path)
    field = {"k": "member", "obj": {"k": "name", "id": "this"}, "prop": "tokens"}
    assert classes.called_member(model, "app.ts", {"k": "member", "obj": field, "prop": "read", "line": 2}) == []
