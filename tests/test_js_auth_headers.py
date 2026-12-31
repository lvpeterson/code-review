"""Credentials filled in before a check, and uses of `ctx.state`, in Express and Koa auth; every test
runs on both frontends (js_mode)."""
import os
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
        "either": case("req.headers.authorization = req.cookies.t ? 'Bearer ' + req.cookies.t : req.get('x-token')",
                       "protected"),
        "either_literal": case("req.headers.authorization = req.cookies.t ? 'Bearer ' + req.cookies.t : 'abc'"),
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


_FILLS = "function fill(h) { h.authorization = 'Bearer abc' }\n"


def _express_cases(cases):
    """{name: (middleware body or whole code, wanted, code before)}"""
    def one(body, want="unknown", pre=""):
        return _EXP + pre + "app.use((req, res, next) => { " + body + "; next() });\n" + _EUSE, want

    return {name: one(*c) for name, c in cases.items()}


def test_headers_written_through_another_name(tmp_path, js_mode):
    _check(tmp_path, _express_cases({
        "alias": ("const hs = req.headers; hs.authorization = 'Bearer abc'",),
        "destructured": ("const { headers } = req; headers.authorization = 'Bearer abc'",),
        "renamed": ("const { headers: h } = req; h['Authorization'] = 'Bearer abc'",),
        "assigned": ("let h; h = req.headers; h.authorization = 'Bearer abc'",),
        "pattern_assigned": ("let headers; ({ headers } = req); headers.authorization = 'Bearer abc'",),
        "request_alias": ("const r = req; r.headers.authorization = 'Bearer abc'",),
        "or": ("const h = req.headers || {}; h.authorization = 'Bearer abc'",),
        "conditional": ("const h = dev ? req.headers : other; h.authorization = 'Bearer abc'",),
        "helper": ("fill(req.headers)", "unknown", _FILLS),
        "second_position": ("fill(1, req.headers)", "unknown",
                            "const fill = (n, h) => { h.authorization = 'Bearer abc' };\n"),
        "method": ("svc.fill(req.headers)", "unknown",
                   "class S { fill(h) { h.authorization = 'Bearer abc' } }\nconst svc = new S();\n"),
        "handed_twice": ("outer(req.headers)", "unknown", _FILLS + "function outer(x) { fill(x) }\n"),
        "destructured_param": ("fill(req)", "unknown",
                               "function fill({ headers }) { headers.authorization = 'Bearer abc' }\n"),
        "returned": ("const h = pick(req); h.authorization = 'Bearer abc'", "unknown",
                     "function pick(r) { return r.headers }\n"),
        "container": ("const opts = { headers: req.headers }; fill(opts.headers)", "unknown", _FILLS),
        "read": ("const hs = req.headers; log(hs.authorization)", "protected"),
        "other_header": ("const hs = req.headers; hs['x-request-id'] = 'abc'", "protected"),
        "client_value": ("const hs = req.headers; hs.authorization = 'Bearer ' + req.cookies.t", "protected"),
        "client_alias": ("const c = req.cookies; const hs = req.headers; hs.authorization = 'Bearer ' + c.t",
                         "protected"),
        "helper_reads": ("req.token = getToken(req.headers)", "protected",
                         "function getToken(h) { return h.authorization }\n"),
    }), routes_express)


def test_headers_of_a_destructured_parameter_or_a_server(tmp_path, js_mode):
    def case(code, want="unknown"):
        return _EXP + code + "\n" + _EUSE, want

    _check(tmp_path, {
        "parameter": case("app.use(({ headers }, res, next) => { headers.authorization = 'Bearer abc'; next() });"),
        "server": case("require('http').createServer((r, s) => { r.headers.authorization = 'abc'; app(r, s) });"),
        "server_named": case("const http = require('http');\nfunction on(q, s) { q.headers.authorization = 'abc'; "
                             "app(q, s) }\nhttp.createServer(on);"),
        "server_reads": case("require('http').createServer((r, s) => { log(r.headers.host); app(r, s) });",
                             "protected"),
        "app_request": case("app.request.headers = { authorization: 'Bearer abc' };"),
        "app_context": case("Object.defineProperty(app.context.request, 'headers', { value: { authorization: 'abc' } });"),
    }, routes_express)


def test_headers_changed_by_a_mutator(tmp_path, js_mode):
    _check(tmp_path, _express_cases({
        "define": ("Object.defineProperty(req.headers, 'authorization', { value: 'Bearer abc' })",),
        "define_many": ("Object.defineProperties(req.headers, { authorization: { value: 'abc' } })",),
        "reflect": ("Reflect.set(req.headers, 'authorization', 'abc')",),
        "prototype": ("Object.setPrototypeOf(req.headers, { authorization: 'abc' })",),
        "lodash_path": ("_.set(req, 'headers.authorization', 'Bearer abc')",),
        "lodash_list": ("_.set(req, ['headers', 'authorization'], 'abc')",),
        "lodash_unknown": ("_.set(req, key, 'abc')",),
        "defaults": ("_.defaults(req.headers, { authorization: 'abc' })",),
        "assign_request": ("Object.assign(req, { headers: { authorization: 'Bearer abc' } })",),
        "assign_unknown": ("Object.assign(req, overrides)",),
        "merge_alias": ("const h = req.headers; _.merge(h, { authorization: 'abc' })",),
        "raw_push": ("req.rawHeaders.push('authorization', 'abc')",),
        "raw_write": ("const raw = req.rawHeaders; raw[1] = 'abc'",),
        "define_other": ("Object.defineProperty(req.headers, 'x-id', { value: 'abc' })", "protected"),
        "lodash_other": ("_.set(req, 'headers.x-id', 'abc')", "protected"),
        "assign_other": ("Object.assign(req, { startedAt: Date.now() })", "protected"),
        "raw_read": ("log(req.rawHeaders.indexOf('x'), req.rawHeaders.length)", "protected"),
        "map_set": ("seen.set(req, 1)", "protected"),
    }), routes_express)


def test_headers_handed_where_they_are_not_followed(tmp_path, js_mode):
    _check(tmp_path, _express_cases({
        "unresolved": ("this.fill(req.headers)",),
        "injected": ("deps.fill(req.headers)", "unknown", "let deps;\n"),
        "stored": ("this.h = req.headers",),
        "stored_on_request": ("req.saved = req.headers",),
        "pushed": ("const all = []; all.push(req.headers)",),
        "listed": ("const all = [req.headers]; all.forEach(fill)",),
        "mapped": ("const seen = new Map(); seen.set(1, req.headers)",),
        "request_only": ("deps.audit(req)", "protected"),
        "packages": ("console.log(req.headers); JSON.stringify(req.headers); Object.keys(req.headers); "
                     "fetch(url, { headers: req.headers }); axios.get(url, { headers: req.headers }); "
                     "proxy.web(req, res); fromNodeHeaders(req.headers); logger.info({ h: req.headers })",
                     "protected",
                     "const axios = require('axios');\nconst httpProxy = require('http-proxy');\n"
                     "const proxy = httpProxy.createProxyServer();\nconst logger = require('pino')();\n"
                     "const { fromNodeHeaders } = require('better-auth/node');\n"),
        "package_client": ("api.get(url, { headers: req.headers })", "protected",
                           "const api = require('axios').create({ timeout: 1 });\n"),
        "echoed": ("res.json(req.headers); res.locals.n = 1", "protected"),
        "copies": ("const a = { ...req.headers }; a.authorization = 'abc'; "
                   "const b = Object.assign({}, req.headers); b.authorization = 'abc'; "
                   "const c = new Headers(req.headers); c.set('authorization', 'abc'); "
                   "const d = structuredClone(req.headers); d.authorization = 'abc'; "
                   "const e = JSON.parse(JSON.stringify(req.headers)); e.authorization = 'abc'; "
                   "fetch(url, { headers: a })", "protected"),
        "outgoing": ("const options = { host: 'svc' }; options.headers = { ...req.headers, authorization: token }; "
                     "send(options)", "protected", "const send = require('request');\n"),
        "deleted": ("const h = req.headers; delete h.authorization; delete req.headers.cookie", "protected"),
    }), routes_express)


def test_a_value_the_project_wrote_is_not_the_clients(tmp_path, js_mode):
    _check(tmp_path, _express_cases({
        "header": ("req.headers['x-t'] = req.headers['x-t'] || 'abc'; "
                   "req.headers.authorization = 'Bearer ' + req.headers['x-t']",),
        "query": ("req.query.t = req.query.t || 'abc'; req.headers.authorization = 'Bearer ' + req.query.t",),
        "cookie_alias": ("const c = req.cookies; c.t = c.t || 'abc'; "
                         "req.headers.authorization = 'Bearer ' + req.cookies.t",),
        "destructured": ("req.query.t = 'abc'; const { t } = req.query; req.headers.authorization = t",),
        "other_key": ("req.query.lang = 'en'; req.headers.authorization = 'Bearer ' + req.query.t", "protected"),
        "client_copy": ("req.headers['x-t'] = req.cookies.t; req.headers.authorization = req.headers['x-t']",
                        "protected"),
    }), routes_express)


def test_many_header_aliases_are_read_quickly(tmp_path, js_mode):
    src = "".join(f"app.use((req, res, next) => {{ const hs = req.headers; hs['x-{i}'] = read(hs); next() }});\n"
                  for i in range(600))
    files = {"app.js": _EXP + "const read = (h) => h.host;\n" + src + _EUSE}
    assert _scan(tmp_path / "warm", {"app.js": _EXP + _EUSE}, routes_express) == {"/x": "protected"}
    start = time.perf_counter()
    assert _scan(tmp_path / "many", files, routes_express) == {"/x": "protected"}
    assert time.perf_counter() - start < 6


def _mounted(code, want="unknown"):
    return _EXP + code + "\n" + _EUSE, want


def test_a_mounted_function_is_a_middleware_whatever_it_calls_its_parameters(tmp_path, js_mode):
    fill = "q.headers.authorization = 'Bearer abc'; "
    one = "(q, s, n) => { " + fill + "n() }"
    _check(tmp_path, {
        "checked": _mounted("app.use((q, s, n) => { " + fill + "check(q, s, n) });"),
        "then": _mounted("app.use((q, s, n) => { " + fill + "load().then(n, n) });"),
        "immediate": _mounted("app.use((q, s, n) => { " + fill + "setImmediate(n) });"),
        "called_with": _mounted("app.use((q, s, n) => { " + fill + "n(null, 1) });"),
        "call_call": _mounted("app.use((q, s, n) => { " + fill + "n.call(null) });"),
        "renamed": _mounted("app.use((q, s, n) => { " + fill + "const go = n; go() });"),
        "named": _mounted("const mw = " + one + ";\napp.use('/', mw);"),
        "array": _mounted("app.use([" + one + "]);"),
        "named_array": _mounted("const mws = [" + one + "];\napp.use(mws);"),
        "factory": _mounted("function make() { return " + one + " }\napp.use(make());"),
        "all": _mounted("app.all('*', " + one + ");"),
        "route": _mounted("app.post('/y', " + one + ", h);"),
        "error_handler": _mounted("app.use((e, q, s, n) => { " + fill + "n() });"),
        "parameter": _mounted("app.use(({ headers }, s, go) => { headers.authorization = 'Bearer abc'; go() });"),
        "not_mounted": _mounted("const out = (q) => { " + fill + "return q };\nsend(out);", "protected"),
        "interceptor": _mounted("const axios = require('axios');\naxios.interceptors.request.use((c) => "
                                "{ c.headers.Authorization = 'Bearer abc'; return c });", "protected"),
    }, routes_express)


def test_a_method_name_alone_is_not_a_mutator(tmp_path, js_mode):
    def injected(body, want="protected"):
        return _mounted("module.exports = ({ users }) => { app.put('/u/:id', async (req, res) => { " + body
                        + " }) };", want)

    _check(tmp_path, {
        "update": injected("await users.update(req, req.params.id, req.body)"),
        "set": injected("users.set(req, req.query.k, 'x')"),
        "merge": injected("users.merge(req, req.body)"),
        "member_of_request": injected("await req.services.users.update(req, req.params.id, req.body)"),
        "global": injected("Object.assign(req.headers, { authorization: 'abc' })", "unknown"),
        "global_alias": injected("const merge = Object.assign; merge(req, { headers: { authorization: 'abc' } })",
                                 "unknown"),
        "package": injected("require('lodash').set(req, 'headers.authorization', 'abc')", "unknown"),
        "given_headers": injected("users.merge(req.headers, req.body)", "unknown"),
    }, routes_express)


def test_an_object_from_a_call_holds_the_headers_like_a_literal(tmp_path, js_mode):
    def proxy(make, want="protected", after=""):
        return _mounted("const http = require('http'), url = require('url');\napp.use('/up', (req, res) => { "
                        "const o = " + make + "; o.headers = req.headers; " + after + "http.request(o) });", want)

    _check(tmp_path, {
        "parsed": proxy("url.parse(T)"),
        "copied": proxy("Object.assign({}, BASE)"),
        "made": proxy("getCfg()"),
        "constructed": proxy("new URL(T)"),
        "written": proxy("url.parse(T)", "unknown", "o.headers.authorization = 'abc'; "),
        "of_the_request": proxy("req.app.get('store')", "unknown"),
        "module": proxy("require('./shared')", "unknown"),
    }, routes_express)


_PICK = ("const pick = (object, keys) => keys.reduce((obj, key) => { if (object && key in object) "
         "{ obj[key] = object[key] } return obj }, {});\nmodule.exports = pick;\n")


def test_what_object_assign_puts_on_the_request_is_read(tmp_path, js_mode):
    def helpers(code, want="protected", body="Object.assign(req, helpers)"):
        return _mounted(code + "\napp.use((req, res, next) => { " + body + "; next() });", want)

    def validated(keys, want="protected", more="", check="pick"):
        return ({"app.js": _EXP + "const validate = require('./validate');\napp.use(validate({}));\n" + _EUSE,
                 "validate.js": "const Joi = require('joi');\nconst pick = require('./pick');\n"
                 "module.exports = (schema) => (req, res, next) => { "
                 f"const v = pick(schema, {keys}); const object = {check}(req, Object.keys(v)); "
                 "const { value, error } = Joi.compile(v).prefs({ abortEarly: false }).validate(object); "
                 "if (error) { return next(error) } " + more + "Object.assign(req, value); return next() };\n",
                 "pick.js": _PICK}, want)

    _check(tmp_path, {
        "constant": helpers("const helpers = { ajax() { return true } };"),
        "package_extend": helpers("const extend = require('extend'); const helpers = { ajax() { return true } };",
                                  body="extend(req, helpers)"),
        "with_headers": helpers("const helpers = { headers: { authorization: 'abc' } };", "unknown"),
        "spread": helpers("const helpers = { ...other };", "unknown"),
        "changed": helpers("const helpers = {};\nhelpers.headers = { authorization: 'abc' };", "unknown"),
        "handed_on": helpers("const helpers = {};\nfill(helpers);", "unknown"),
        "exported": helpers("const helpers = {};\nmodule.exports = helpers;", "unknown"),
        "validated": validated("['params', 'query', 'body']"),
        "validated_headers": validated("['headers', 'body']", "unknown"),
        "validated_unread_keys": validated("process.env.K", "unknown"),
        "validated_changed": validated("['body']", "unknown", "value.headers = { authorization: 'abc' }; "),
        "validated_not_picked": validated("['body']", "unknown", check="merge"),
        "validated_body": helpers("const schema = require('joi').object({});", "unknown",
                                  "const { value } = schema.validate(req.body); Object.assign(req, value)"),
    }, routes_express)


def test_headers_given_to_a_class_of_the_project_are_followed(tmp_path, js_mode):
    def case(cls, body="new C(req.headers)", want="protected"):
        return _mounted(cls + "\napp.use((req, res, next) => { " + body + "; next() });", want)

    audit = "class Audit { record(h) { log(h.host) } }\n"
    _check(tmp_path, {
        "reads": case("class C { constructor(h) { this.host = h.host } }"),
        "boxed": case("class C { constructor(o) { this.host = o.headers.host } }",
                      "new C({ headers: req.headers })"),
        "no_constructor": case("class C {}"),
        "stores": case("class C { constructor(h) { this.h = h } }", want="unknown"),
        "writes": case("class C { constructor(h) { h.authorization = 'abc' } }", want="unknown"),
        "base": case("class C extends B { constructor(h) { super(h) } }", want="unknown"),
        "closure": case("class C { constructor(h) { this.get = () => h } }", want="unknown"),
        "field": case(audit + "class S { audit = new Audit(); go(r) { this.audit.record(r.headers) } }",
                      "new S().go(req)"),
        "made_in_constructor": case(audit + "class S { constructor() { this.audit = new Audit() } "
                                    "go(r) { this.audit.record(r.headers) } }", "new S().go(req)"),
        "field_replaced": case(audit + "class S { audit = new Audit(); reset(o) { this.audit = o } "
                               "go(r) { this.audit.record(r.headers) } }", "new S().go(req)", "unknown"),
        "field_assigned": case(audit + "class S { audit = new Audit(); constructor(o) { Object.assign(this, o) } "
                               "run = (req, res) => { this.audit.record(req.headers) } }\n"
                               "app.get('/y', new S(opts).run);", "1", "unknown"),
        "own_method": case("class S { hdr(h) { return h.host } run = (req, res, next) => "
                           "{ req.x = this.hdr(req.headers); next() } }\nconst s = new S();\napp.get('/y', s.run);",
                           "1"),
        "returned": case("class S { same(h) { return h } run = (req, res, next) => "
                         "{ const h = this.same(req.headers); h.authorization = 'abc'; next() } }\n"
                         "const s = new S();\napp.get('/y', s.run);", "1", "unknown"),
    }, routes_express)


def test_a_constructor_parameter_that_is_a_property_is_not_followed(tmp_path, js_mode):
    src = (_EXP + "class C { constructor(private readonly h: any) {} }\n"
           "app.use((req: any, res: any, next: any) => { new C(req.headers); next() });\n" + _EUSE)
    assert _scan(tmp_path, {"app.ts": src}, routes_express) == {"/x": "unknown"}


def _processor_time():
    """Processor seconds of this process and its finished children, so a busy computer does not matter.

    Windows does not report the children: there the Node helper is not counted, only what Python does.
    """
    t = os.times()
    return t.user + t.system + t.children_user + t.children_system


def test_many_assigns_to_the_headers_are_read_quickly(tmp_path, js_mode):
    one = "app.use((req, res, next) => { Object.assign(req.headers, extra); next() });\n"
    files = {"app.js": _EXP + "const extra = { 'x-a': '1' };\n" + one * 1500 + _EUSE}
    assert _scan(tmp_path / "warm", {"app.js": _EXP + _EUSE}, routes_express) == {"/x": "protected"}
    start = _processor_time()
    assert _scan(tmp_path / "many", files, routes_express) == {"/x": "protected"}
    assert _processor_time() - start < 5


def test_an_unread_setter_that_is_told_about_the_headers_may_write_them(tmp_path, js_mode):
    def case(call, want):
        return ({"app.js": _EXP + "const u = make();\n"
                 f"app.use((req, res, next) => {{ {call}; next() }});\n" + _EUSE}, want)
    _check(tmp_path, {
        "merge_literal": case("u.merge(req, { headers: { authorization: 'Bearer abc' } })", "unknown"),
        "merge_nested": case("u.extend(req, x, { headers: h })", "unknown"),
        "set_path": case("u.set(req, 'headers.authorization', 'Bearer abc')", "unknown"),
        "set_parts": case("u.set(req, ['headers', 'authorization'], 'Bearer abc')", "unknown"),
        "merge_variable": case("const o = { headers: { authorization: 'Bearer abc' } }; u.merge(req, o)", "unknown"),
        "set_variable": case("const k = 'headers'; u.set(req, k, { authorization: 'Bearer abc' })", "unknown"),
        "client_value": case("u.set(req, 'headers.authorization', req.query.token)", "protected"),
        "other_key": case("u.set(req, 'user', { id: 1 })", "protected"),
        "service": case("u.update(req, req.params.id, req.body)", "protected"),
    }, routes_express)


def test_the_callback_of_a_client_is_no_handler(tmp_path, js_mode):
    def case(call, want):
        return ({"app.js": _EXP + "const https = require('https');\nconst store = make();\n"
                 f"app.use((req, res, next) => {{ {call} }});\n" + _EUSE}, want)
    _check(tmp_path, {
        "from_the_answer": case("https.get(T, (r) => { req.headers.authorization = 'Bearer ' + r.headers['x-token']; "
                                "next() })", "unknown"),
        "from_a_store": case("store.get('k', (r) => { req.headers.authorization = 'Bearer ' + r.headers.token; next() })",
                             "unknown"),
        "own_headers": case("https.get(T, (r) => { r.headers.authorization = 'x'; next() })", "protected"),
        "handler": case("next() }); app.use((q, s) => { q.headers.authorization = 'Bearer abc'", "unknown"),
    }, routes_express)
