"""Credentials filled in before a check, and uses of `ctx.state`, in Express and Koa auth; every test
runs on both frontends (js_mode)."""
import time

from checks.jsengine import auth, project, routes_express, routes_koa, rules_auth

_KOA = ("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst jwt = require('koa-jwt');\n"
        "const app = new Koa();\nconst router = new Router();\nconst h = (ctx) => { ctx.body = {} };\n")
_KUSE = "app.use(jwt({ secret: 'k3y' }));\nrouter.get('/x', h);\napp.use(router.routes());\n"
_EXP = ("const express = require('express');\nconst { expressjwt } = require('express-jwt');\n"
        "const app = express();\nconst h = (req, res) => { res.json({}) };\n")
_EUSE = "app.use(expressjwt({ secret: 'k3y', algorithms: ['HS256'] }));\napp.get('/x', h);\n"


def _scan(root, files, disc):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(root)
    routes, events = disc.discover(model)
    rules_auth.check(model, routes, events)
    return {r.path: r.meta["auth"]["state"] for r in routes}


def _check(tmp_path, cases, disc=routes_koa):
    """{name: (source or files, expected state of /x)}"""
    got = {}
    for name, (src, _) in cases.items():
        files = src if isinstance(src, dict) else {"app.js": src}
        got[name] = _scan(tmp_path / name, files, disc).get("/x")
    assert got == {name: want for name, (_, want) in cases.items()}


def test_merge_into_an_unrecognised_state_object(tmp_path, js_mode):
    def case(code, want="unknown"):
        return _KOA + code + "\n" + _KUSE, want

    def method(body):
        return ("class S { constructor(c) { this.c = c } go(o) { " + body + " } }\n"
                "app.use(async (ctx, next) => { new S(ctx).go(ctx.query); await next() });")

    _check(tmp_path, {
        "member": case(method("Object.assign(this.c.state, o)")),
        "destructured": case(method("const { state } = this.c; Object.assign(state, o)")),
        "path": case(method("require('lodash').set(this.c.state, o.k, o.v)")),
        "store": case("function put(store, o) { Object.assign(store.koa.state, o) }"),
        "exported": case("exports.put = (o, k) => { Object.assign(k.state, o) };"),
        "literal_secret": case(method("Object.assign(this.c.state, { secret: o.k })")),
        "literal": case(method("Object.assign(this.c.state, { user: o.u })"), "protected"),
    })


def test_destructured_state_is_not_a_use_of_itself(tmp_path, js_mode):
    def case(body, want="protected"):
        return (_KOA + "app.use(async (ctx, next) => { " + body + "; await next() });\n" + _KUSE, want)

    _check(tmp_path, {
        "read": case("const { state } = ctx; log(state.user)"),
        "write": case("const { state } = ctx; state.user = 1"),
        "unused": case("const { state } = ctx"),
        "rename": case("const { state: s } = ctx; s.user = 1"),
        "default": case("const { state = {} } = ctx; state.user = 1"),
        "rename_default": case("const { state: s = {} } = ctx; s.user = 1"),
        "secret": case("const { state } = ctx; state.secret = ctx.query.k", "unknown"),
        "computed": case("const { state } = ctx; state[ctx.query.k] = 1", "unknown"),
        "handed_on": case("const { state } = ctx; fill(state)", "unknown"),
        "handed_on_default": case("const { state = {} } = ctx; fill(state)", "unknown"),
    })


def test_state_logged_or_serialised_is_read(tmp_path, js_mode):
    def case(body, want="protected", pre=""):
        return (_KOA + pre + "app.use(async (ctx, next) => { " + body + "; await next() });\n" + _KUSE, want)

    _check(tmp_path, {
        "stringify": case("JSON.stringify(ctx.state)"),
        "stringify_indent": case("JSON.stringify(ctx.state, null, 2)"),
        "console": case("console.log('state', ctx.state)"),
        "destructured": case("const { state } = ctx; console.debug(state)"),
        "replacer": case("JSON.stringify(ctx.state, (k, v) => { v.secret = 1 })", "unknown"),
        "render": case("ctx.render('v', ctx.state)", "unknown"),
        "body": case("ctx.body = ctx.state", "unknown"),
        "own_console": case("console.log(ctx.state)", "unknown", "const console = require('./log');\n"),
        "own_json": case("JSON.stringify(ctx.state)", "unknown", "JSON.stringify = fill;\n"),
        "console_replaced": case("console.log(ctx.state)", "unknown", "console.log = fill;\n"),
        "global_replaced": case("console.log(ctx.state)", "unknown", "globalThis.console = mine;\n"),
    })


def test_state_bindings_of_many_handlers_are_fast(tmp_path, js_mode):
    src = _KOA + "".join(f"router.get('/x{i}', (ctx) => {{ const {{ state }} = ctx; log(state.u) }});\n"
                         for i in range(600))
    (tmp_path / "app.js").write_text(src, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(tmp_path)
    start = time.perf_counter()
    assert "secret" not in auth._context_writes(model)
    assert time.perf_counter() - start < 3


def _koa_write(body, want="unknown", pre=""):
    return (_KOA + pre + "app.use(async (ctx, next) => { " + body + "; await next() });\n" + _KUSE, want)


def test_koa_fallback_credential(tmp_path, js_mode):
    case = _koa_write
    _check(tmp_path, {
        "literal": case("ctx.headers.authorization = 'Bearer abc'"),
        "if_missing": case("if (!ctx.headers.authorization) ctx.headers.authorization = 'Bearer abc'"),
        "capital": case("ctx.request.headers['Authorization'] = 'Bearer abc'"),
        "header": case("ctx.request.header.authorization = 'Bearer abc'"),
        "raw": case("ctx.req.headers.authorization = 'Bearer abc'"),
        "env": case("ctx.headers.authorization = 'Bearer ' + process.env.T"),
        "constant": case("ctx.headers.authorization = T", pre="const T = 'Bearer abc';\n"),
        "unresolved": case("ctx.headers.authorization = makeToken()"),
        "or": case("ctx.headers.authorization = ctx.headers.authorization || 'Bearer abc'"),
        "nullish": case("ctx.headers.authorization ??= 'Bearer abc'"),
        "conditional": case("ctx.headers.authorization = dev ? 'Bearer abc' : ctx.query.t"),
        "scheme_and_literal": case("ctx.headers.authorization = `Bearer ${ctx.query.t || 'abc'}`"),
        "reassigned": case("let t = ctx.query.t; if (!t) t = 'abc'; ctx.headers.authorization = t"),
        "computed_key": case("ctx.headers[name] = 'Bearer abc'"),
        "whole": case("ctx.request.headers = { authorization: 'Bearer abc' }"),
        "whole_spread": case("ctx.req.headers = { ...ctx.req.headers, authorization: 'Bearer abc' }"),
        "whole_unknown": case("ctx.req.headers = defaults"),
        "assign": case("Object.assign(ctx.headers, { authorization: 'Bearer abc' })"),
        "assign_unknown": case("Object.assign(ctx.request.header, defaults)"),
        "helper": case("fill(ctx)", pre="function fill(c) { c.headers.authorization = 'Bearer abc' }\n"),
        "cookie": case("ctx.headers.authorization = 'Bearer ' + ctx.cookies.get('t')", "protected"),
        "query": case("if (ctx.query.t) ctx.headers.authorization = `Bearer ${ctx.query.t}`", "protected"),
        "header_copy": case("ctx.headers.authorization = ctx.headers['x-token'] || ''", "protected"),
        "variable": case("const t = ctx.cookies.get('t'); ctx.headers.authorization = 'Bearer ' + t", "protected"),
        "pattern": case("const { t } = ctx.query; ctx.headers.authorization = `Bearer ${t}`", "protected"),
        "other_header": case("ctx.headers['x-id'] = 'abc'", "protected"),
        "whole_copy": case("ctx.req.headers = { ...ctx.req.headers, 'x-id': '1' }", "protected"),
        "state": case("ctx.state.authorization = 'abc'", "protected"),
        "response": case("ctx.response.headers.authorization = 'abc'", "protected"),
    })


def test_outgoing_headers_change_nothing(tmp_path, js_mode):
    def case(code):
        return (_KOA + "const axios = require('axios');\n" + code + "\n" + _KUSE, "protected")

    _check(tmp_path, {
        "interceptor": case("axios.interceptors.request.use((config) => { config.headers.Authorization = token; "
                            "return config });"),
        "options": case("async function call(url, options) { options.headers.authorization = 'Bearer abc'; "
                        "return fetch(url, options) }"),
        "defaults": case("axios.defaults.headers.common.authorization = token;"),
        "literal": case("fetch(url, { headers: { authorization: token } });"),
    })


def test_koa_first_party_check_after_a_fallback(tmp_path, js_mode):
    guard = ("const jsonwebtoken = require('jsonwebtoken');\nconst need = async (ctx, next) => {\n"
             "  try { jsonwebtoken.verify(ctx.headers.authorization, 'k') } catch (e) { ctx.throw(401) }\n"
             "  await next() };\n")
    fill = "app.use(async (ctx, next) => { ctx.headers.authorization = 'abc'; await next() });\n"
    tail = "app.use(need);\nrouter.get('/x', h);\napp.use(router.routes());\n"
    split = {"app.js": _KOA + "const need = require('./need');\n" + fill + tail,
             "need.js": guard + "module.exports = need;\n"}
    _check(tmp_path, {
        "plain": (_KOA + guard + tail, "protected"),
        "filled": (_KOA + guard + fill + tail, "unknown"),
        "other_file": (split, "unknown"),
    })


def test_express_fallback_credential(tmp_path, js_mode):
    def case(body, want="unknown"):
        return (_EXP + "app.use((req, res, next) => { " + body + "; next() });\n" + _EUSE, want)

    passport = ("const passport = require('passport');\nconst { Strategy } = require('passport-jwt');\n"
                "passport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: x }, verify));\n")
    _check(tmp_path, {
        "plain": case("log(1)", "protected"),
        "literal": case("req.headers.authorization = 'Bearer abc'"),
        "if_missing": case("if (!req.headers.authorization) req.headers.authorization = 'Bearer abc'"),
        "cookie": case("req.headers.authorization = `Bearer ${req.cookies.t}`", "protected"),
        "query": case("req.headers.authorization = req.headers.authorization || 'Bearer ' + req.query.t",
                      "protected"),
        "get": case("req.headers.authorization = req.get('x-token')", "protected"),
        "route_level": (_EXP + passport + "const fill = (req, res, next) => { req.headers.authorization = 'abc'; "
                        "next() };\napp.get('/x', fill, passport.authenticate('jwt'), h);\n", "unknown"),
    }, routes_express)


def test_fallback_credential_reached_another_way(tmp_path, js_mode):
    """A write through a helper or `this.ctx`, and a check that reads the header through a helper."""
    token = "const token = (ctx) => { const { authorization } = ctx.headers; return authorization };\n"
    guard = ("const jsonwebtoken = require('jsonwebtoken');\nconst { token } = require('./token');\n"
             "const need = async (ctx, next) => {\n"
             "  try { jsonwebtoken.verify(token(ctx), 'k') } catch (e) { ctx.throw(401) }\n  await next() };\n")
    tail = "app.use(need);\nrouter.get('/x', h);\napp.use(router.routes());\n"
    fill = "app.use(async (ctx, next) => { ctx.headers.authorization = 'abc'; await next() });\n"
    files = {"token.js": token + "exports.token = token;\n"}
    _check(tmp_path, {
        "reads_plain": ({"app.js": _KOA + guard + tail, **files}, "protected"),
        "reads_filled": ({"app.js": _KOA + guard + fill + tail, **files}, "unknown"),
        "this_ctx": _koa_write("this.ctx = ctx; this.ctx.headers.authorization = 'abc'"),
        "renamed_next": (_KOA + "app.use(async (c, go) => { c.request.headers.authorization = 'abc'; await go() });\n"
                         + _KUSE, "unknown"),
        "passed_on": _koa_write("fill(ctx.request)", pre="function fill(r) {}\n", want="protected"),
        "or_inside_scheme": _koa_write("ctx.headers.authorization = 'Bearer ' + (ctx.query.t || 'abc')"),
    })


def test_outgoing_calls_are_not_the_incoming_request(tmp_path, js_mode):
    def case(code, want="protected"):
        return _EXP + code + "\n" + _EUSE, want

    _check(tmp_path, {
        "token": case("function api(options, body, token) { options.headers.authorization = 'Bearer ' + token; "
                      "return fetch(options.url, options) }"),
        "callback": case("function api(options, data, cb) { options.headers.authorization = 'abc'; send(options, cb) }"),
        "built": case("const api = (init, path, key) => { init.headers = mk(key); return fetch(path, init) };"),
        "renamed_next": case("app.use((q, s, go) => { q.headers.authorization = 'abc'; go() });", "unknown"),
        "renamed_next_later": case("app.use((q, s, go) => { q.headers.authorization = 'abc'; "
                                   "setTimeout(() => { go() }, 1) });", "unknown"),
    }, routes_express)


def test_a_header_named_by_a_constant(tmp_path, js_mode):
    def case(pre, key, want="protected"):
        return (_EXP + pre + "app.use((req, res, next) => { req.headers[" + key + "] = 'abc'; next() });\n" + _EUSE,
                want)

    other, files = case("const { H } = require('./names');\n", "H"), {"names.js": "exports.H = 'x-request-id';\n"}
    _check(tmp_path, {
        "constant": case("const H = 'x-request-id';\n", "H"),
        "imported": ({"app.js": other[0], **files}, "protected"),
        "authorization": case("const H = 'Authorization';\n", "H", "unknown"),
        "reassigned": case("let H = 'x-request-id';\nif (process.env.A) H = 'authorization';\n", "H", "unknown"),
        "parameter": case("", "req.query.h", "unknown"),
    }, routes_express)


def test_a_token_variable_set_more_than_once(tmp_path, js_mode):
    def case(body, want="unknown", pre=""):
        return (_EXP + pre + "app.use((req, res, next) => { " + body
                + "; req.headers.authorization = 'Bearer ' + t; next() });\n" + _EUSE, want)

    _check(tmp_path, {
        "client": case("let t = req.cookies.t; if (!t) t = req.query.t", "protected"),
        "declared_first": case("let t; if (req.cookies.t) { t = req.cookies.t } else { t = req.query.t }", "protected"),
        "literal_last": case("let t = req.cookies.t; if (!t) t = 'abc'"),
        "literal_first": case("let t = 'abc'; if (req.query.t) t = req.query.t"),
        "unpacked_first": case("let { t } = config; if (req.query.t) t = req.query.t"),
        "unpacked_later": case("let t = req.cookies.t; if (!t) ({ t } = config); t = t"),
        "array_later": case("let t = req.cookies.t; if (!t) [t] = config.tokens; if (!t) t = req.query.t"),
        "loop": case("let t = req.cookies.t; for (t of tokens) { if (t) break }"),
        "appended": case("let t = req.cookies.t; t += 'abc'"),
        "outer": case("if (req.query.t) t = req.query.t", pre="let t = process.env.T;\n"),
    }, routes_express)


def test_many_header_copies_are_read_quickly(tmp_path, js_mode):
    src = "".join(f"app.use((req, res, next) => {{ const t{i} = req.cookies.t; req.headers.authorization = "
                  f"`Bearer ${{t{i}}}`; next() }});\n" for i in range(600))
    files = {"app.js": _EXP + src + _EUSE}
    assert _scan(tmp_path / "warm", {"app.js": _EXP + _EUSE}, routes_express) == {"/x": "protected"}
    start = time.perf_counter()
    assert _scan(tmp_path / "many", files, routes_express) == {"/x": "protected"}
    assert time.perf_counter() - start < 6
