"""A token that a helper of the project may supply itself is no proof; every test runs on both frontends."""
import pytest

import test_js_auth as express
import test_js_auth_fastify as fastify
import test_js_auth_nestjs as nest
import test_js_auth_nextjs as nextjs
from checks.jsengine import project, routes_koa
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
