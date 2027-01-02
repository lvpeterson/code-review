"""JS-PATH-001, JS-SSRF-001, JS-REDIR-001 and JS-INJ-006 from the source text. Both frontends; the
degraded one gives REVIEW only."""
import time

import pytest

from checks.jsengine import project, routes_express, routes_koa, routes_nestjs, routes_nextjs, rules_places, taint

_EXPRESS = ("const express = require('express');\nconst fs = require('fs');\nconst path = require('path');\n"
            "const axios = require('axios');\nconst http = require('http');\nconst app = express();\n"
            "const BASE = path.resolve(__dirname, 'files');\n")


def _scan(tmp_path, files, discover=routes_express.discover):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, _ = discover(model)
    return rules_places.check(model, routes)


def _handler(tmp_path, body, head=""):
    code = _EXPRESS + head + "app.get('/a', (req, res) => {\n" + body + "\n});\n"
    return _scan(tmp_path, {"server.js": code})


def _expect(findings, rule, expected, js_mode):
    """expected: None (quiet), "certain" or "review"."""
    found = [f for f in findings if f.check_id == rule]
    if expected is None:
        assert not found, [f.description for f in found]
        return
    assert found, [(f.check_id, f.description) for f in findings]
    review = expected == "review" or js_mode == "degraded"
    assert (found[0].confidence == "REVIEW") == review, found[0].description


@pytest.mark.parametrize("body,expected", [
    ("fs.readFile(req.query.f, () => {});", "certain"),
    ("fs.readFileSync(path.join(BASE, req.query.f));", "certain"),
    ("fs.createReadStream(path.resolve(BASE, path.normalize(req.params.f))).pipe(res);", "certain"),
    ("fs.promises.unlink(req.body.f);", "certain"),
    ("fs.renameSync('a', req.body.to);", "certain"),
    ("fs.readFileSync(path.join(BASE, path.basename(req.query.f)));", None),
    ("const n = path.basename(req.query.f);\nfs.readFileSync(path.join(BASE, n));", None),
    ("res.sendFile(req.query.f);", "certain"),
    ("res.download(path.join(BASE, req.query.f));", "certain"),
    ("res.sendFile(req.query.f, { root: BASE });", None),
    ("res.download(req.query.f, 'a.txt', { root: BASE });", None),
    ("res.sendFile(req.query.f, { root: req.query.d });", "certain"),
    ("fs.unlink(req.file.path, () => {});", None),
    ("const f = req.files[0];\nfs.unlink(f.path, () => {});", None),
    ("fs.unlink(req.body.file.path, () => {});", "certain"),
    ("const { file } = req.body;\nfs.unlink(file.path, () => {});", "certain"),
    ("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE)) return res.end();\nfs.readFileSync(p);",
     "review"),
    ("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE + path.sep)) return res.end();\n"
     "fs.readFileSync(p);", None),
    ("const p = path.join(BASE, req.query.f);\nif (p.startsWith(BASE + '/')) {\n  fs.readFileSync(p);\n}", None),
    ("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE + path.sep)) console.log('x');\n"
     "fs.readFileSync(p);", "certain"),  # a check that stops nothing
    ("fs.readFileSync(path.join(BASE, path.normalize('/' + req.query.f)));", "review"),
    ("fs.readFileSync(path.join(BASE, 'fixed.txt'));", None),
    ("const u = new URL(req.url, 'http://x');\nfs.readFileSync(path.join(BASE, u.pathname));", "review"),
])
def test_paths(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-PATH-001", expected, js_mode)


def test_static_root_from_the_request(tmp_path, js_mode):
    _expect(_handler(tmp_path, "express.static(req.query.dir)(req, res);"), "JS-PATH-001", "certain", js_mode)


@pytest.mark.parametrize("body,expected", [
    ("fetch(req.query.u);", "certain"),
    ("axios(req.query.u);", "certain"),
    ("axios.get(req.query.u);", "certain"),
    ("axios({ url: req.query.u });", "certain"),
    ("const options = { method: 'get', url: req.query.u };\naxios.request(options);", "certain"),
    ("axios({ method: 'post', url: 'https://api.example.com/x', data: req.body });", None),
    ("axios.post('https://api.example.com/x', req.body);", None),
    ("fetch('https://api.example.com/x', { body: req.body.x });", None),
    ("const api = axios.create({ baseURL: 'https://api.example.com' });\napi.get(req.query.u);", "certain"),
    ("const api = axios.create({ baseURL: 'https://api.example.com' });\napi.get('/users/' + req.query.id);",
     "review"),
    ("fetch('https://api.example.com/u/' + req.query.id);", "review"),
    ("fetch(`https://api.example.com/u/${encodeURIComponent(req.query.id)}`);", None),
    ("fetch(`${process.env.API}/u/${req.query.id}`);", "review"),
    ("fetch('https://' + req.query.h + '/x');", "certain"),
    ("fetch(`https://${req.query.h}.example.com/x`);", "certain"),
    ("fetch('https://example.com' + req.query.p);", "certain"),
    ("fetch(`${req.query.u}/x`);", "certain"),
    ("const u = 'https://api.example.com/u?q=' + req.query.q;\nfetch(u);", "review"),
    ("const u = new URL(req.query.p, 'https://api.example.com');\nfetch(u);", "certain"),
    ("const u = new URL('https://api.example.com/s');\nu.searchParams.set('q', req.query.q);\nfetch(u);", None),
    ("http.get(req.query.u);", "certain"),
    ("http.request({ hostname: req.query.h, path: '/' });", "certain"),
    ("http.request({ hostname: 'example.com', path: req.query.p });", "review"),
    ("http.request({ hostname: 'example.com', headers: { a: req.query.a } });", None),
    ("const ALLOWED = ['https://a.example.com/'];\nif (!ALLOWED.includes(req.query.u)) return res.end();\n"
     "fetch(req.query.u);", None),
    ("if (!req.query.u.startsWith('https://a.example.com/')) return res.end();\nfetch(req.query.u);", "review"),
])
def test_outbound_addresses(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-SSRF-001", expected, js_mode)


def test_a_helper_given_a_composed_address_is_not_certain(tmp_path, js_mode):
    head = "function call(u) { return fetch(u); }\n"
    found = _handler(tmp_path, "call('https://api.example.com/u/' + req.query.id);", head)
    _expect(found, "JS-SSRF-001", "review", js_mode)


def test_a_helper_given_the_address_is_certain(tmp_path, js_mode):
    head = "function call(u) { return fetch(u); }\n"
    _expect(_handler(tmp_path, "call(req.query.u);", head), "JS-SSRF-001", "certain", js_mode)


@pytest.mark.parametrize("body", [
    "const c = require('got');\nc(req.query.u);",
    "const c = require('needle');\nc('get', req.query.u);",
    "const c = require('superagent');\nc.get(req.query.u);",
    "const { request } = require('undici');\nrequest(req.query.u);",
    "const c = require('node-fetch');\nc(req.query.u);",
    "const WebSocket = require('ws');\nnew WebSocket(req.query.u);",
    "const net = require('net');\nnet.connect(80, req.query.u);",
    "const p = require('puppeteer');\np.launch().then(b => b.newPage()).then(page => page.goto(req.query.u));",
])
def test_other_clients(tmp_path, js_mode, body):
    assert [f for f in _handler(tmp_path, body) if f.check_id == "JS-SSRF-001"]


def test_a_get_of_an_unknown_object_is_no_client(tmp_path, js_mode):
    assert not _handler(tmp_path, "res.locals.db.get(req.query.id);\nreq.app.locals.store.get(req.query.id);")


@pytest.mark.parametrize("body,expected", [
    ("res.redirect(req.query.next);", "certain"),
    ("res.redirect(302, req.query.next);", "certain"),
    ("res.redirect('/' + req.query.next);", "certain"),
    ("res.redirect(`//${req.query.next}`);", "certain"),
    ("res.redirect('https://' + req.query.h);", "certain"),
    ("res.redirect('/users/' + req.query.id);", None),
    ("res.redirect(`/login?next=${req.originalUrl}`);", None),
    ("res.redirect('https://example.com/u/' + req.query.id);", None),
    ("res.location(req.query.next).end();", "certain"),
    ("res.setHeader('Location', req.query.next);", "certain"),
    ("res.set('Location', '/x/' + req.query.next);", None),
    ("res.writeHead(302, { Location: req.query.next });", "certain"),
    ("res.redirect(req.get('Referrer') || '/');", "review"),
    ("res.redirect(req.originalUrl + '/');", "review"),
    ("const OK = ['/a', '/b'];\nif (!OK.includes(req.query.n)) return res.end();\nres.redirect(req.query.n);", None),
    ("const M = { a: '/a' };\nres.redirect(M[req.query.n] || '/');", None),
])
def test_redirects(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-REDIR-001", expected, js_mode)


@pytest.mark.parametrize("write,target,expected", [
    # the address of the request itself, with a parameter written into it
    ("url.searchParams.set('flow', sign({ host: ctx.hostname, a: ctx.query.a }));", "url.toString()", "review"),
    ("url.searchParams.set('flow', ctx.query.a);", "url.href", "review"),
    ("url.searchParams.delete('flow');\nurl.searchParams.set('flow', token());", "url.toString()", "review"),
    ("", "url.toString()", "review"),
    ("", "url.href", "review"),
    # a parameter of it is the visitor's choice
    ("url.searchParams.set('flow', '1');", "url.searchParams.get('next')", "certain"),
    ("url.searchParams.set('flow', ctx.query.a);\nconst next = url.searchParams.get('next');", "next", "certain"),
    ("", "url.searchParams.get('next')", "certain"),
])
def test_redirects_to_the_own_address(tmp_path, js_mode, write, target, expected):
    code = ("const Koa = require('koa');\nconst app = new Koa();\nconst env = require('./env');\n"
            "const jwt = require('jsonwebtoken');\nfunction sign(x) { return jwt.sign(x, env.KEY); }\n"
            "app.use(async ctx => {\nconst url = new URL(ctx.originalUrl, new URL(env.URL));\n"
            + write + "\nctx.redirect(" + target + ");\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_koa.discover), "JS-REDIR-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("return NextResponse.redirect(new URL('/login', request.url));", None),
    ("const url = request.nextUrl.clone();\nurl.pathname = '/login';\nreturn NextResponse.redirect(url);", None),
    ("return NextResponse.redirect(new URL(request.nextUrl.searchParams.get('n'), request.url));", "certain"),
    ("return NextResponse.redirect(request.nextUrl.searchParams.get('n'));", "certain"),
])
def test_next_redirects(tmp_path, js_mode, body, expected):
    route = "import { NextResponse } from 'next/server';\nexport async function GET(request) {\n" + body + "\n}\n"
    found = _scan(tmp_path, {"app/a/route.ts": route, "package.json": '{"dependencies": {"next": "15.0.0"}}'},
                  routes_nextjs.discover)
    _expect(found, "JS-REDIR-001", expected, js_mode)


@pytest.mark.parametrize("body,severity,expected", [
    ("res.setHeader('Set-Cookie', 'a=' + req.query.a);", "medium", "certain"),
    ("res.setHeader('Set-Cookie', 'a=' + encodeURIComponent(req.query.a));", None, None),
    ("res.set('X-Name', req.query.a);", "low", "review"),
    ("res.setHeader(req.query.n, 'x');", "medium", "certain"),
    ("res.set(req.query);", "medium", "certain"),
    ("res.set({ 'X-Name': req.query.a });", "low", "review"),
    ("res.writeHead(200, { 'Set-Cookie': req.query.a });", "medium", "certain"),
    ("res.setHeader('X-A', 'fixed');", None, None),
])
def test_headers(tmp_path, js_mode, body, severity, expected):
    found = _handler(tmp_path, body)
    _expect(found, "JS-INJ-006", expected, js_mode)
    if severity:
        assert [f.severity for f in found if f.check_id == "JS-INJ-006"] == [severity]


_ZIP = "const fs = require('fs');\nconst path = require('path');\nconst unzipper = require('unzipper');\n"


@pytest.mark.parametrize("body,severity", [
    ("function x(entry, dir) {\n  entry.pipe(fs.createWriteStream(path.join(dir, entry.path)));\n}", "high"),
    ("function x(zip, dir) {\n  for (const e of zip.getEntries()) {\n"
     "    const to = path.join(dir, e.entryName);\n    fs.writeFileSync(to, e.getData());\n  }\n}", "high"),
    ("function x(entry, dir) {\n  const to = path.resolve(dir, entry.path);\n"
     "  if (!to.startsWith(dir + path.sep)) return;\n  fs.createWriteStream(to);\n}", "medium"),
    ("function x(entry, dir) {\n  fs.createWriteStream(path.join(dir, path.basename(entry.path)));\n}", None),
])
def test_archive_entry_names(tmp_path, js_mode, body, severity):
    found = [f for f in _scan(tmp_path, {"a.js": _ZIP + body + "\n"}) if f.title.startswith("Zip slip")]
    assert [f.severity for f in found] == ([severity] if severity else [])
    assert all(f.confidence == "REVIEW" for f in found)


@pytest.mark.parametrize("code", [
    "const fs = require('fs');\nconst path = require('path');\n"
    "const c = fs.readFileSync(path.join(__dirname, 'config.json'));\n",
    "const fs = require('fs');\nfs.readFileSync(process.env.KEY_FILE);\n",
    "const axios = require('axios');\nasync function f() { return axios.get(process.env.URL + '/x'); }\n",
    "function h(req, res) {\n  res.redirect('/users/' + req.user.id);\n}\n",
])
def test_own_configuration_is_quiet(tmp_path, js_mode, code):
    assert not _scan(tmp_path, {"a.js": code})


def test_untraced_values_in_a_build_script(tmp_path, js_mode):
    code = "const fs = require('fs');\nfunction f(p) { fs.readFileSync(p); }\n"
    assert not _scan(tmp_path, {"scripts/a.js": code})


def test_one_finding_for_each_line_of_untraced_values(tmp_path, js_mode):
    code = "function f(a, b, res) { fs.writeFileSync(a, fs.readFileSync(b)); res.redirect(a); }\n"
    f, = _scan(tmp_path, {"a.js": code})
    assert f.confidence == "REVIEW" and f.severity == "low"


@pytest.mark.parametrize("body", [
    "const o = {};\no.url = req.query.u;\naxios(o);",
    "const o = { url: 'https://a.example.com/' };\nObject.assign(o, req.query);\naxios(o);",
])
def test_options_filled_after_they_are_made(tmp_path, js_mode, body):
    _expect(_handler(tmp_path, body), "JS-SSRF-001", "review", js_mode)


def test_nest_http_service(tmp_path, js_mode):
    code = ("import { Controller, Get, Query } from '@nestjs/common';\nimport { HttpService } from '@nestjs/axios';\n"
            "@Controller('a')\nexport class C {\n  constructor(private readonly http: HttpService) {}\n"
            "  @Get()\n  a(@Query('u') u: string) {\n    return this.http.get(u);\n  }\n}\n")
    _expect(_scan(tmp_path, {"c.ts": code}, routes_nestjs.discover), "JS-SSRF-001", "certain", js_mode)


_KOA = "const Koa = require('koa');\nconst app = new Koa();\napp.use(async ctx => {\n%s\n});\n"
_HONO = "const { Hono } = require('hono');\nconst app = new Hono();\napp.get('/a', async c => {\n%s\n});\n"


@pytest.mark.parametrize("app,body,rule,expected", [
    (_KOA, "ctx.redirect(ctx.query.n);", "JS-REDIR-001", "certain"),
    (_KOA, "ctx.response.redirect(ctx.query.n);", "JS-REDIR-001", "certain"),
    (_KOA, "ctx.redirect('/users/' + ctx.query.n);", "JS-REDIR-001", None),
    (_KOA, "ctx.set('Location', ctx.query.n);", "JS-REDIR-001", "certain"),
    (_KOA, "ctx.set(ctx.query.n, ctx.query.v);", "JS-INJ-006", "certain"),
    (_KOA, "ctx.append('Set-Cookie', ctx.query.v);", "JS-INJ-006", "certain"),
    (_KOA, "ctx.res.setHeader('Set-Cookie', ctx.query.v);", "JS-INJ-006", "certain"),
    (_KOA, "ctx.attachment(ctx.query.n);", "JS-INJ-006", None),  # the name is encoded by Koa
    (_HONO, "return c.redirect(c.req.query('n'));", "JS-REDIR-001", "certain"),
    (_HONO, "c.header('Set-Cookie', c.req.query('v'));", "JS-INJ-006", "certain"),
    (_HONO, "c.header('Location', c.req.query('v'));", "JS-REDIR-001", "certain"),
    (_HONO, "return c.body('x', 302, { Location: c.req.query('n') });", "JS-REDIR-001", "certain"),
    (_HONO, "return c.text('x', { headers: { Location: c.req.query('n') } });", "JS-REDIR-001", "certain"),
    (_HONO, "return c.json({ a: c.req.query('n') });", "JS-REDIR-001", None),
    (_HONO, "return new Response('', { status: 302, headers: { Location: c.req.query('n') } });",
     "JS-REDIR-001", "certain"),
    (_HONO, "return new Response(c.req.query('n'), { headers: { 'X-A': 'b' } });", "JS-INJ-006", None),
    (_HONO, "return Response.json({}, { headers: { 'Set-Cookie': c.req.query('n') } });", "JS-INJ-006", "certain"),
    # the calls of a response the handler made are not followed; the older pattern still lists a Location
    (_HONO, "const r = new Response('x');\nr.headers.set('Location', c.req.query('n'));\nreturn r;",
     "JS-REDIR-001", "review"),
    (_KOA, "const M = { a: '/a' };\nctx.redirect(M[ctx.query.n] || '/');", "JS-REDIR-001", None),
    (_HONO, "const h = new Headers();\nh.append('Set-Cookie', c.req.query('n'));\nreturn new Response('', { headers: h });",
     "JS-INJ-006", "review"),
])
def test_context_sinks(tmp_path, js_mode, app, body, rule, expected):
    _expect(_scan(tmp_path, {"a.js": app % body}), rule, expected, js_mode)


@pytest.mark.parametrize("typed,body,rule,expected", [
    ("", "res.setHeader('Set-Cookie', u);", "JS-INJ-006", "certain"),
    ("", "res.redirect(u);", "JS-REDIR-001", "certain"),
    ("", "res.sendFile(u);", "JS-PATH-001", "certain"),
    (": FastifyReply", "res.header('Set-Cookie', u);", "JS-INJ-006", "certain"),
    (": FastifyReply", "res.redirect(u);", "JS-REDIR-001", "certain"),
])
def test_nest_response_sinks(tmp_path, js_mode, typed, body, rule, expected):
    code = ("import { Controller, Get, Query, Res } from '@nestjs/common';\n@Controller('a')\nexport class C {\n"
            f"  @Get()\n  a(@Query('u') u: string, @Res() res{typed}) {{\n    {body}\n  }}\n}}\n")
    _expect(_scan(tmp_path, {"c.ts": code}, routes_nestjs.discover), rule, expected, js_mode)


@pytest.mark.parametrize("body,rule,expected", [
    ("res.redirect(req.query.n);", "JS-REDIR-001", "certain"),
    ("res.redirect(307, req.query.n);", "JS-REDIR-001", "certain"),
    ("res.setHeader('Set-Cookie', req.query.n);", "JS-INJ-006", "certain"),
    ("res.writeHead(302, { Location: req.query.n });", "JS-REDIR-001", "certain"),
])
def test_next_pages_sinks(tmp_path, js_mode, body, rule, expected):
    code = f"export default function handler(req, res) {{\n  {body}\n}}\n"
    found = _scan(tmp_path, {"pages/api/a.ts": code, "package.json": '{"dependencies": {"next": "15.0.0"}}'},
                  routes_nextjs.discover)
    _expect(found, rule, expected, js_mode)


@pytest.mark.parametrize("body,rule,expected", [
    ("return new NextResponse(null, { status: 302, headers: { Location: n } });", "JS-REDIR-001", "certain"),
    ("return NextResponse.json({}, { headers: { 'Set-Cookie': n } });", "JS-INJ-006", "certain"),
    ("const r = NextResponse.next();\nr.headers.set('Location', n);\nreturn r;", "JS-REDIR-001", "certain"),
    ("return new NextResponse(n);", "JS-INJ-006", None),
])
def test_next_response_headers(tmp_path, js_mode, body, rule, expected):
    route = ("import { NextResponse } from 'next/server';\nexport async function GET(request) {\n"
             "const n = request.nextUrl.searchParams.get('n');\n" + body + "\n}\n")
    found = _scan(tmp_path, {"app/a/route.ts": route, "package.json": '{"dependencies": {"next": "15.0.0"}}'},
                  routes_nextjs.discover)
    _expect(found, rule, expected, js_mode)


_PREFIX = "const p = path.resolve(BASE, req.query.f);\n"
_INSIDE = "!p.startsWith(BASE + path.sep)"


@pytest.mark.parametrize("body,rule,expected", [
    # a lone `/` before request data does not keep the host
    ("res.redirect(new URL('/' + req.query.p, 'https://me.example').href);", "JS-REDIR-001", "certain"),
    ("res.redirect(new URL(`/${req.query.p}`, 'https://me.example').toString());", "JS-REDIR-001", "certain"),
    ("fetch(new URL('/' + req.query.p, 'https://me.example'));", "JS-SSRF-001", "certain"),
    ("res.redirect(new URL('/users/' + req.query.p, 'https://me.example').href);", "JS-REDIR-001", None),
    ("fetch(new URL('/', 'https://me.example'), { body: req.query.p });", "JS-SSRF-001", None),
    # writes to the URL object after it is made
    ("const u = new URL('https://api.example.com/x');\nu.host = req.query.h;\nfetch(u);", "JS-SSRF-001", "certain"),
    ("const u = new URL('https://api.example.com/x');\nu.hostname = req.query.h;\nfetch(u.toString());",
     "JS-SSRF-001", "certain"),
    ("const u = new URL('https://api.example.com/x');\nu.href = req.query.h;\nres.redirect(u.href);",
     "JS-REDIR-001", "certain"),
    ("const u = new URL('https://me.example/x');\nu.hostname = req.query.h;\nres.redirect(`${u}`);",
     "JS-REDIR-001", "certain"),
    ("const u = new URL('https://api.example.com/x');\nu.hostname = 'b.example.com';\nu.search = req.query.h;\n"
     "fetch(u);", "JS-SSRF-001", None),
    # a list that is filled after it is made
    ("const c = [];\nc.push('a=' + req.query.a);\nres.setHeader('Set-Cookie', c);", "JS-INJ-006", "certain"),
    ("const h = [];\nh.push(['X-A', req.query.a]);\nnew Response('x', { headers: h });", "JS-INJ-006", "review"),
    # an allow-list test of the host: not proven complete
    ("const u = new URL(req.query.u);\nif (u.hostname !== 'api.example.com') return res.end();\nfetch(u);",
     "JS-SSRF-001", "review"),
    ("const u = new URL(req.query.u);\nif (!['a.example'].includes(u.host)) return res.end();\nfetch(req.query.u);",
     "JS-SSRF-001", "review"),
    ("const u = new URL(req.query.u);\nif (u.origin !== 'https://me.example') return res.end();\n"
     "res.redirect(u.toString());", "JS-REDIR-001", "review"),
    ("const t = req.query.u;\nconst { hostname } = new URL(t);\nif (hostname !== 'me.example') return res.end();\n"
     "res.redirect(t);", "JS-REDIR-001", "review"),
    ("const u = new URL(req.query.u);\nif (ALLOWED.includes(u.hostname)) { axios.get(u.href); }",
     "JS-SSRF-001", "review"),
    ("const u = req.query.u;\nif (!isOk(new URL(u).host)) return res.end();\nfetch(u);", "JS-SSRF-001", "review"),
    ("const u = new URL(req.query.u);\nif (u.protocol !== 'https:') return res.end();\nfetch(u);",
     "JS-SSRF-001", "certain"),
    # options that move a request or a file away
    ("axios.get('/x', { baseURL: req.query.h });", "JS-SSRF-001", "certain"),
    ("axios.post('/x', {}, { baseURL: req.query.h });", "JS-SSRF-001", "certain"),
    ("axios('/x', { baseURL: req.query.h });", "JS-SSRF-001", "certain"),
    ("axios.get('https://api.example.com/x', { baseURL: req.query.h });", "JS-SSRF-001", None),
    ("axios.get('/x', { baseURL: 'https://api.example.com', params: req.query });", "JS-SSRF-001", None),
    ("res.sendFile('a.txt', { root: path.join(BASE, req.query.d) });", "JS-PATH-001", "certain"),
    ("res.sendFile('a.txt', { root: req.query.d });", "JS-PATH-001", "certain"),
    ("res.download('a.txt', 'b.txt', { root: req.query.d });", "JS-PATH-001", "certain"),
    ("res.sendFile('a.txt', { root: BASE, maxAge: req.query.d });", "JS-PATH-001", None),
    ("res.download(path.join(BASE, 'a.txt'), req.query.n);", "JS-PATH-001", None),
])
def test_addresses_and_options(tmp_path, js_mode, body, rule, expected):
    head = "const ALLOWED = ['api.example.com'];\n"
    _expect(_handler(tmp_path, body, head), rule, expected, js_mode)


def test_next_redirect_to_a_new_url(tmp_path, js_mode):
    route = ("import { NextResponse } from 'next/server';\nexport async function GET(request) {\n"
             "const u = request.nextUrl.searchParams.get('u');\n"
             "return NextResponse.redirect(new URL(`/${u}`, request.url));\n}\n")
    found = _scan(tmp_path, {"app/a/route.ts": route, "package.json": '{"dependencies": {"next": "15.0.0"}}'},
                  routes_nextjs.discover)
    _expect(found, "JS-REDIR-001", "certain", js_mode)


@pytest.mark.parametrize("body,expected", [
    (f"if (req.query.s) {{ if ({_INSIDE}) return res.end(); }}\nfs.readFileSync(p);", "review"),
    (f"for (const q of []) {{ if ({_INSIDE}) return res.end(); }}\nfs.readFileSync(p);", "review"),
    (f"if (req.query.a) {{ fs.statSync(BASE); }} else if ({_INSIDE}) {{ return res.end(); }}\nfs.readFileSync(p);",
     "review"),
    (f"[1].forEach(() => {{ if ({_INSIDE}) return; }});\nfs.readFileSync(p);", "review"),
    (f"try {{ if ({_INSIDE}) throw new Error('x'); }} catch (e) {{ }}\nfs.readFileSync(p);", "review"),
    (f"if (!req.query.f) {{ return res.end(); }} else if ({_INSIDE}) {{ return res.end(); }}\nfs.readFileSync(p);",
     None),
    (f"try {{ if ({_INSIDE}) throw new Error('x'); fs.readFileSync(p); }} catch (e) {{ res.end(); }}", None),
    (f"if ({_INSIDE}) {{ res.end(); }} else {{ fs.readFileSync(p); }}", None),
    (f"for (const q of [1]) {{ if ({_INSIDE}) return res.end();\nfs.readFileSync(p); }}", None),
    (f"if ({_INSIDE}) return res.end();\n[1].forEach(() => {{ fs.readFileSync(p); }});", None),
])
def test_prefix_check_must_cover_the_call(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, _PREFIX + body), "JS-PATH-001", expected, js_mode)


@pytest.mark.parametrize("head,body,rule", [
    ("const jsonfile = require('jsonfile');\n", "jsonfile.readFile(req.query.f, () => {});", "JS-PATH-001"),
    ("const mz = require('mz/fs');\n", "mz.readFile(req.query.f);", "JS-PATH-001"),
    ("const ofs = require('original-fs');\n", "ofs.readFileSync(req.query.f);", "JS-PATH-001"),
    ("const { readFile } = require('some-fs-wrapper');\n", "readFile(req.query.f);", "JS-PATH-001"),
    ("const h = require('@acme/helpers');\n", "h.redirect(req.query.u);", "JS-REDIR-001"),
    ("const { https } = require('@acme/net');\n", "https.get(req.query.u);", "JS-SSRF-001"),
])
def test_unknown_package_with_an_old_name(tmp_path, js_mode, head, body, rule):
    _expect(_handler(tmp_path, body, head), rule, "review", js_mode)


@pytest.mark.parametrize("body,rule,expected", [
    ("reply.raw.setHeader('Set-Cookie', request.query.u);", "JS-INJ-006", "certain"),
    # the analysis takes a handler that writes the head itself for one that may refuse the request
    ("reply.raw.writeHead(200, { 'Set-Cookie': request.query.u });", "JS-INJ-006", "review"),
    ("reply.raw.setHeader('Location', request.query.u);", "JS-REDIR-001", "certain"),
])
def test_fastify_raw_reply(tmp_path, js_mode, body, rule, expected):
    code = ("const fastify = require('fastify')();\nfastify.get('/a', async (request, reply) => {\n"
            + body + "\n});\n")
    _expect(_scan(tmp_path, {"a.js": code}), rule, expected, js_mode)


def test_array_pattern_hides_a_constant(tmp_path, js_mode):
    head = "const url = 'https://api.example.com/';\n"
    _expect(_handler(tmp_path, "const [url] = req.query.u;\nfetch(url);", head), "JS-SSRF-001", "certain", js_mode)


def _many(tmp_path, n):
    body = "\n".join(f"const q{i} = lib{i}; db.readFile(q{i}); db.redirect(q{i});" for i in range(n))
    (tmp_path / "server.js").write_text(_EXPRESS + "app.get('/a', (req, res) => {\n" + body + "\n});\n",
                                        encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, _ = routes_express.discover(model)
    return model, routes, taint.flows(model, routes, rules_places.PLACE_SINKS, rules_places.PLACE_SANITIZERS,
                                      rules_places.PLACE_MODELS)


def test_many_lines_stay_fast(tmp_path, js_mode):
    model, routes, flows = _many(tmp_path, 200)
    start = time.perf_counter()
    found = rules_places.findings_of(model, routes, flows)
    assert time.perf_counter() - start < 2
    assert len(found) == 200 * 1  # one REVIEW for each line
    assert not taint.gaps(model)


def test_work_limit_is_listed_as_a_gap(tmp_path, js_mode, monkeypatch):
    model, routes, flows = _many(tmp_path, 20)
    monkeypatch.setattr(rules_places, "WORK_BUDGET", 50)
    rules_places.findings_of(model, routes, flows)
    assert any("work limit" in why for _, _, why in taint.gaps(model))


def _nest(tmp_path, method, extra=""):
    code = ("import { Body, Controller, Get, Query, Redirect } from '@nestjs/common';\n@Controller('a')\n"
            "export class C {\n" + method + "\n}\n" + extra)
    return _scan(tmp_path, {"c.ts": code}, routes_nestjs.discover)


@pytest.mark.parametrize("method,expected", [
    ("@Get() @Redirect()\n a(@Query('u') u: string) { return { url: u }; }", "certain"),
    ("@Get() @Redirect('https://a.example', 302)\n a(@Query('u') u: string) { const to = { url: u };\n return to; }",
     "certain"),
    ("@Get() @Redirect()\n a(@Body() dto: any) { return dto; }", "review"),
    ("@Get() a(@Query('u') u: string) { return { url: u }; }", None),
    ("@Get() @Redirect()\n a(@Query('u') u: string) { return { url: '/users/' + u }; }", None),
    ("@Get() @Redirect()\n a(@Query('u') u: string) { return { url: '/a', name: u }; }", None),
])
def test_nest_redirect_decorator(tmp_path, js_mode, method, expected):
    _expect(_nest(tmp_path, method), "JS-REDIR-001", expected, js_mode)


@pytest.mark.parametrize("name,body,expected", [
    ("getServerSideProps", "return { redirect: { destination: context.query.next, permanent: false } };", "certain"),
    ("getServerSideProps", "const redirect = { destination: context.query.next };\nreturn { redirect };", "certain"),
    ("getServerSideProps", "return { redirect: { destination: `/a/${context.query.id}` } };", None),
    ("getServerSideProps", "return { props: { next: context.query.next } };", None),
    ("getStaticProps", "return { redirect: { destination: context.params.next } };", "review"),
])
def test_next_props_redirect(tmp_path, js_mode, name, body, expected):
    other = "" if name == "getServerSideProps" else "export async function getStaticPaths() { return { paths: [] }; }\n"
    page = (f"export async function {name}(context) {{\n{body}\n}}\n{other}"
            "export default function P() { return null; }\n")
    found = _scan(tmp_path, {"pages/a.js": page, "package.json": '{"dependencies": {"next": "15.0.0"}}'},
                  routes_nextjs.discover)
    _expect(found, "JS-REDIR-001", expected, js_mode)


# -- writes made elsewhere in the function, and checks kept in a constant -------------------------------------

_HOSTS = "const ALLOWED = ['api.example.com'];\nconst API = 'https://api.example.com';\n"
_FIXED_URL = "const u = new URL('https://api.example.com/x');\n"
_GIVEN = "const u = new URL(req.query.u);\n"


@pytest.mark.parametrize("body,rule,expected", [
    # a list or an object filled in a function written inside this one
    ("const c = [];\nObject.keys(req.query).forEach((k) => { c.push(k + '=' + req.query[k]); });\n"
     "res.setHeader('Set-Cookie', c);", "JS-INJ-006", "certain"),
    ("const c = [];\n['x'].forEach(() => c.push('a=' + req.query.a));\nres.setHeader('Set-Cookie', c);",
     "JS-INJ-006", "certain"),
    ("const c = [];\n['x'].forEach(() => { ['y'].forEach(function () { c.push('a=' + req.query.a); }); });\n"
     "res.setHeader('Set-Cookie', c);", "JS-INJ-006", "certain"),
    ("const h = {};\nObject.keys(req.query).forEach((k) => { h[k] = req.query[k]; });\nres.set(h);",
     "JS-INJ-006", "review"),
    ("const c = [];\n['x'].map((k) => c.push(k + '=fixed'));\nres.setHeader('Set-Cookie', c);", "JS-INJ-006", None),
    ("const c = 'a=1';\n['x'].forEach(() => { const c = []; c.push(req.query.a); });\nres.setHeader('Set-Cookie', c);",
     "JS-INJ-006", None),  # another list of the same name
    # a host written in a callback or through a second name
    (_FIXED_URL + "Object.keys(req.query).forEach((k) => { u.host = req.query[k]; });\nfetch(u);",
     "JS-SSRF-001", "certain"),
    # the analysis says that two names may be the same object, which makes these REVIEW
    (_FIXED_URL + "const v = u;\nv.host = req.query.h;\nfetch(u);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "const v = u;\nu.host = req.query.h;\nfetch(v);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "let v;\nv = u;\nv.hostname = req.query.h;\nfetch(u);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "const go = () => fetch(u);\nu.host = req.query.h;\ngo();", "JS-SSRF-001", "certain"),
    # written in a way the analysis does not follow, on an object that other request data already reaches
    (_FIXED_URL + "[1].forEach(() => { const v = u; v.host = req.query.h; });\n"
     "u.searchParams.set('q', req.query.h);\nfetch(u);", "JS-SSRF-001", "certain"),
    (_FIXED_URL + "const v = req.query.a ? u : new URL(API);\nv.host = req.query.h;\n"
     "u.searchParams.set('q', req.query.h);\nfetch(u);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "Object.assign(u, { host: req.query.h });\nfetch(u);", "JS-SSRF-001", "certain"),
    (_FIXED_URL + "const o = { u };\no.u.host = req.query.h;\nu.searchParams.set('q', req.query.q);\nfetch(u);",
     "JS-SSRF-001", "review"),
    (_FIXED_URL + "[u].forEach((x) => { x.host = req.query.h; });\nu.searchParams.set('q', req.query.q);\n"
     "fetch(u);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "const o = { u };\no.u.host = API;\nu.searchParams.set('q', req.query.q);\nfetch(u);",
     "JS-SSRF-001", None),  # a constant written through the object
    (_FIXED_URL + "const o = { a: req.query.q };\no.host = req.query.h;\nu.searchParams.set('q', req.query.q);\n"
     "fetch(u);", "JS-SSRF-001", None),  # the URL object is not handed on
    (_FIXED_URL + "[1].forEach(() => { const u = new URL(API); u.host = req.query.h; });\n"
     "u.searchParams.set('q', req.query.q);\nfetch(u);", "JS-SSRF-001", None),
    (_FIXED_URL + "const v = new URL(API);\nv.host = req.query.h;\nu.searchParams.set('q', req.query.q);\nfetch(u);",
     "JS-SSRF-001", None),
    (_FIXED_URL + "const v = u;\nv.search = req.query.q;\nfetch(u);", "JS-SSRF-001", None),
    (_FIXED_URL + "u.searchParams.set('q', req.query.q);\nconsole.log(u);\nfetch(u);", "JS-SSRF-001", None),
    # a written `href` is judged like the same address given to `fetch`
    (_FIXED_URL + "u.href = `https://api.example.com/u/${req.query.id}`;\nfetch(u);", "JS-SSRF-001", "review"),
    ("const u = new URL(API);\nu.href = 'https://api.example.com/u/' + req.query.id;\nfetch(u);",
     "JS-SSRF-001", "review"),
    (_FIXED_URL + "u.href = `https://api.example.com/u/${encodeURIComponent(req.query.id)}`;\nfetch(u);",
     "JS-SSRF-001", None),
    (_FIXED_URL + "u.href = `https://api.example.com/u/${req.query.id}`;\nres.redirect(u.href);",
     "JS-REDIR-001", None),
    (_FIXED_URL + "u.href = `https://${req.query.h}/x`;\nfetch(u);", "JS-SSRF-001", "certain"),
    (_FIXED_URL + "u.href += req.query.q;\nfetch(u);", "JS-SSRF-001", "review"),
    (_FIXED_URL + "u.href = u.href + req.query.q;\nfetch(u);", "JS-SSRF-001", "review"),
    (_GIVEN + "u.href = `https://api.example.com/u/${req.query.id}`;\nfetch(u);", "JS-SSRF-001", "review"),
    (_GIVEN + "if (req.query.a) u.href = API;\nfetch(u);", "JS-SSRF-001", "certain"),
    # a base address with the host written in the code
    ("axios.get('/users', { baseURL: `https://api.example.com/tenants/${req.params.t}` });", "JS-SSRF-001", "review"),
    ("axios.post('/items', {}, { baseURL: `${API}/t/${req.query.t}` });", "JS-SSRF-001", "review"),
    ("axios.get('/users', { baseURL: `${API}/t/${encodeURIComponent(req.query.t)}` });", "JS-SSRF-001", None),
    ("axios.get('/users', { baseURL: `https://${req.query.t}.example.com` });", "JS-SSRF-001", "certain"),
    ("axios.get('/users', { baseURL: 'https://' + req.query.t });", "JS-SSRF-001", "certain"),
])
def test_writes_and_bases(tmp_path, js_mode, body, rule, expected):
    _expect(_handler(tmp_path, body, _HOSTS), rule, expected, js_mode)


@pytest.mark.parametrize("body,rule,expected", [
    (_GIVEN + "const ok = ALLOWED.includes(u.hostname);\nif (!ok) return res.end();\nfetch(u);",
     "JS-SSRF-001", "review"),
    (_GIVEN + "const h = u.hostname;\nconst ok = ALLOWED.includes(h);\nconst no = !ok;\nif (no) return res.end();\n"
     "fetch(u);", "JS-SSRF-001", "review"),
    (_GIVEN + "let ok;\nok = ALLOWED.includes(u.hostname);\nif (!ok) return res.end();\nfetch(u);",
     "JS-SSRF-001", "review"),
    (_GIVEN + "switch (u.hostname) { case 'api.example.com': break; default: return res.end(); }\nfetch(u);",
     "JS-SSRF-001", "review"),
    (_GIVEN + "const safe = u.hostname === 'me.example';\nif (!safe) return res.end();\nres.redirect(u.href);",
     "JS-REDIR-001", "review"),
    (_GIVEN + "const safe = u.hostname === 'me.example';\nres.redirect(safe ? u.href : '/');",
     "JS-REDIR-001", "review"),
    (_GIVEN + "const safe = u.hostname === 'me.example';\nconst to = safe ? u.href : '/';\nres.redirect(to);",
     "JS-REDIR-001", "review"),
    ("const { hostname } = new URL(req.query.u);\nconst ok = hostname === 'a';\nif (!ok) return res.end();\n"
     "fetch(req.query.u);", "JS-SSRF-001", "review"),
    # looks like a check only
    (_GIVEN + "const ok = ALLOWED.includes(u.hostname);\nfetch(u);", "JS-SSRF-001", "certain"),
    (_GIVEN + "const ok = ALLOWED.includes(new URL(req.query.other).hostname);\nif (!ok) return res.end();\n"
     "fetch(u);", "JS-SSRF-001", "certain"),
    (_GIVEN + "const h = u.hostname;\nif (!h) return res.end();\nfetch(u);", "JS-SSRF-001", "certain"),
    (_GIVEN + "const ok = ALLOWED.includes(u.protocol);\nif (!ok) return res.end();\nfetch(u);",
     "JS-SSRF-001", "certain"),
    (_GIVEN + "switch (u.protocol) { case 'https:': break; default: return res.end(); }\nfetch(u);",
     "JS-SSRF-001", "certain"),
])
def test_host_checks_kept_in_a_constant(tmp_path, js_mode, body, rule, expected):
    _expect(_handler(tmp_path, body, _HOSTS), rule, expected, js_mode)


def test_a_host_written_by_a_helper_of_the_file(tmp_path, js_mode):
    head = "function point(x, h) { x.host = h; }\n"
    body = "const u = new URL('https://api.example.com/x');\npoint(u, req.query.h);\nfetch(u);"
    _expect(_handler(tmp_path, body, head), "JS-SSRF-001", "review", js_mode)


def _awaiting_handler(tmp_path, body, head=""):
    code = _EXPRESS + head + "app.get('/a', async (req, res) => {\n" + body + "\n});\n"
    return _scan(tmp_path, {"server.js": code})


_BASE_CFG = "const cfg = { baseURL: req.query.base, headers: {} };\n"
_FILL = "['a', 'b'].forEach((k) => { cfg.headers[k] = req.headers[k]; });\n"


@pytest.mark.parametrize("body,rule,expected", [
    # an options object that is written to elsewhere still says where the call goes
    (_BASE_CFG + _FILL + "await axios.get('/users', cfg);", "JS-SSRF-001", "certain"),
    (_BASE_CFG + _FILL + "await axios.post('/users', {}, cfg);", "JS-SSRF-001", "certain"),
    (_BASE_CFG + "for (const k of ['a']) { cfg.headers[k] = 'x'; }\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "certain"),
    (_BASE_CFG + "await login().then((t) => { cfg.headers.authorization = t; });\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "certain"),
    ("const cfg = { baseURL: req.query.base, params: {} };\n"
     "Object.entries(req.query).forEach(([k, v]) => { cfg.params[k] = v; });\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "certain"),
    ("const first = { baseURL: req.query.base, headers: {} };\nconst cfg = first;\n" + _FILL
     + "await axios.get('/users', cfg);", "JS-SSRF-001", "certain"),
    ("let cfg = { baseURL: req.query.base };\nconst retry = () => { cfg = { ...cfg, retried: true }; };\n"
     "await axios.get('/users', cfg).catch(retry);", "JS-SSRF-001", "review"),
    ("let cfg = { baseURL: req.query.base };\nif (req.query.x) cfg = { baseURL: API };\n"
     "await axios.get('/users', cfg);", "JS-SSRF-001", "review"),
    ("let cfg = { baseURL: API };\nconst move = () => { cfg = { baseURL: req.query.base }; };\nmove();\n"
     "await axios.get('/users', cfg);", "JS-SSRF-001", "review"),
    ("let first = { baseURL: req.query.base };\nlet cfg = first;\nconst retry = () => { cfg = { ...cfg }; };\n"
     "await axios.get('/users', cfg);", "JS-SSRF-001", "review"),
    (_BASE_CFG + "['a'].forEach(() => { cfg.baseURL = API; });\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "review"),
    (_BASE_CFG + "['a'].forEach((k) => { cfg[k] = 'x'; });\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "review"),
    (_BASE_CFG + "Object.assign(cfg, req.app.locals.extra);\nawait axios.get('/users', cfg);",
     "JS-SSRF-001", "review"),
    ("const cfg = { baseURL: API, headers: {} };\n" + _FILL + "await axios.get('/users', cfg);", "JS-SSRF-001", None),
    ("const cfg = { headers: {} };\n" + _FILL + "await axios.get('/users', cfg);", "JS-SSRF-001", None),
    # the same for the `root` of a file that is sent
    ("const o = { root: req.query.dir, headers: {} };\n['x-a'].forEach((k) => { o.headers[k] = '1'; });\n"
     "res.sendFile('index.html', o);", "JS-PATH-001", "certain"),
    ("let o = { root: req.query.dir };\nconst again = () => { o = { ...o }; };\nres.sendFile('index.html', o);",
     "JS-PATH-001", "review"),
    ("const o = { root: req.query.dir };\n['x'].forEach(() => { o.root = BASE; });\nres.sendFile('index.html', o);",
     "JS-PATH-001", "review"),
    ("const o = { root: BASE, headers: {} };\n['x-a'].forEach((k) => { o.headers[k] = req.query.h; });\n"
     "res.sendFile('index.html', o);", "JS-PATH-001", None),
])
def test_options_written_to_elsewhere(tmp_path, js_mode, body, rule, expected):
    _expect(_awaiting_handler(tmp_path, body, _HOSTS), rule, expected, js_mode)


_QUERY = "fetch(u + '?q=' + req.query.q);"
_ELSEWHERE = "new URL('https://other.example.com/')"


@pytest.mark.parametrize("body,expected", [
    # a second name that may by then hold another object
    ("let cur = u;\ncur = " + _ELSEWHERE + ";\ncur.host = req.query.h;\n" + _QUERY, "review"),
    ("let cur = u;\nif (req.query.m) { cur = new URL(API); cur.host = req.query.h; }\n" + _QUERY, "review"),
    ("let cur = u;\nconst go = () => { cur = " + _ELSEWHERE + "; cur.host = req.query.h; };\ngo();\n" + _QUERY,
     "review"),
    ("let cur = u;\ncur = " + _ELSEWHERE + ";\nconst w = cur;\nw.host = req.query.h;\n" + _QUERY, "review"),
    ("let cur = new URL(API);\nif (req.query.m) cur = u;\ncur.host = req.query.h;\n" + _QUERY, "review"),
    # a name that is only ever that object
    ("[1].forEach(() => { const v = u; v.host = req.query.h; });\nu.searchParams.set('q', req.query.h);\nfetch(u);",
     "certain"),
    ("let v;\nv = u;\nv.host = req.query.h;\nu.searchParams.set('q', req.query.h);\nfetch(u);", "certain"),
])
def test_a_second_name_given_another_object(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, _FIXED_URL + body, _HOSTS), "JS-SSRF-001", expected, js_mode)


_WRITE = "u.host = req.query.h;"


@pytest.mark.parametrize("body,expected", [
    # a callback that is not known to have run when the call is made
    ("await " + _QUERY + "\nres.on('close', () => { " + _WRITE + " });", "review"),
    ("res.on('close', () => { " + _WRITE + " });\nawait " + _QUERY, "review"),
    ("setTimeout(() => { " + _WRITE + " }, 10);\nawait " + _QUERY, "review"),
    ("await " + _QUERY + "\n['x'].forEach(() => { " + _WRITE + " });", "review"),
    ("const later = () => { " + _WRITE + " };\nawait " + _QUERY + "\nlater();", "review"),
    ("const later = () => { " + _WRITE + " };\nres.on('close', later);\nawait " + _QUERY, "review"),
    ("['x'].forEach(async () => { await login(); " + _WRITE + " });\nawait " + _QUERY, "review"),
    ("['x'].forEach(() => { res.on('close', () => { " + _WRITE + " }); });\nawait " + _QUERY, "review"),
    ("res.on('close', () => { fetch(u + '?q=' + req.query.q);\n" + _WRITE + " });", "review"),
    # one that has
    ("['x'].forEach(() => { " + _WRITE + " });\nawait " + _QUERY, "certain"),
    ("const set = () => { " + _WRITE + " };\nset();\nawait " + _QUERY, "certain"),
    ("function set() { " + _WRITE + " }\nset();\nawait " + _QUERY, "certain"),
    ("const set = async () => { await login(); " + _WRITE + " };\nawait set();\nawait " + _QUERY, "certain"),
    ("await login().then(() => { " + _WRITE + " });\nawait " + _QUERY, "certain"),
    ("(() => { " + _WRITE + " })();\nawait " + _QUERY, "certain"),
    ("res.on('close', () => { " + _WRITE + "\nfetch(u + '?q=' + req.query.q); });", "certain"),
    ("['x'].forEach(() => { " + _WRITE + " });\n['y'].forEach(() => fetch(u + '?q=' + req.query.q));", "certain"),
])
def test_a_host_written_in_a_callback_that_may_run_later(tmp_path, js_mode, body, expected):
    _expect(_awaiting_handler(tmp_path, _FIXED_URL + body, _HOSTS), "JS-SSRF-001", expected, js_mode)


# -- an address that is changed or passed on in a way the analysis does not follow ----------------------------

@pytest.mark.parametrize("body,rule,expected", [
    ("const v = u;\nconst w = v;\nw.host = req.query.h;\nfetch(u);", "JS-SSRF-001", "review"),
    ("let v, w;\nw = v = u;\nw.host = req.query.h;\nfetch(u);", "JS-SSRF-001", "review"),
    ("let v;\nconst w = v = u;\nw.host = req.query.h;\nfetch(u.href);", "JS-SSRF-001", "review"),
    ("const v = u;\nconst w = v;\nw.host = req.query.h;\nres.redirect(u.href);", "JS-REDIR-001", "review"),
    ("[u].forEach((t) => { t.host = req.query.h; });\nfetch(u);", "JS-SSRF-001", "review"),
    ("[u].forEach((t) => { t.host = req.query.h; });\naxios.get(u.toString());", "JS-SSRF-001", "review"),
    ("const o = { u };\no.u.host = req.query.h;\nfetch(u);", "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\nconst o = u.origin;\nfetch(o);", "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\nfetch(`${u.origin}/y`);", "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\nfetch(u.origin + '/y');", "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\nfetch(new URL('/y', u.origin));", "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\naxios({ url: u.origin });", "JS-SSRF-001", "review"),
    ("setHost(u, req.query.h);\nfetch(u);", "JS-SSRF-001", "review"),
    ("setHost(u, req.query.h);\nu.searchParams.set('q', req.query.q);\nfetch(u);", "JS-SSRF-001", "review"),
    ("point(u, req.query.h);\nfetch(u);", "JS-SSRF-001", "review"),
    # a second name that holds another object at the call
    ("let v = u;\nv = new URL('https://b.example/');\nu.host = req.query.h;\nfetch(v + '?q=' + req.query.q);",
     "JS-SSRF-001", "review"),
    ("u.host = req.query.h;\nlet t = u;\nt = t.toString();\nfetch(t);", "JS-SSRF-001", "certain"),
    # nothing moves these
    ("fetch(u);", "JS-SSRF-001", None),
    ("const v = u;\nconst w = v;\nw.host = 'b.example';\nfetch(u);", "JS-SSRF-001", None),
    ("const v = u;\nconst w = v;\nw.search = req.query.q;\nfetch(u);", "JS-SSRF-001", None),
    ("[u].forEach((t) => { t.host = 'b.example'; });\nfetch(u);", "JS-SSRF-001", None),
    ("fetch(`${u.origin}/y`);", "JS-SSRF-001", None),
    ("const v = new URL(API);\nv.host = req.query.h;\nfetch(`https://api.example.com/?next=${v}`);\n",
     "JS-REDIR-001", None),
    ("console.log(u);\nfetch(u);", "JS-SSRF-001", None),
])
def test_an_address_changed_where_it_is_not_followed(tmp_path, js_mode, body, rule, expected):
    head = _HOSTS + "const { setHost } = require('./h');\nconst { point } = require('some-url-tools');\n"
    code = _EXPRESS + head + "app.get('/a', (req, res) => {\n" + _FIXED_URL + body + "\n});\n"
    helper = "exports.setHost = (t, h) => { t.host = h; };\n" if "setHost" in body else "exports.setHost = () => {};\n"
    _expect(_scan(tmp_path, {"server.js": code, "h.js": helper}), rule, expected, js_mode)


def test_an_address_put_together_in_many_steps_takes_no_work_from_other_calls(tmp_path, js_mode):
    steps = "".join(f"url = `${{url}}&a{i}=${{cfg.a{i}}}`;\n" for i in range(20)) + "fetch(url);\n" * 20
    code = _EXPRESS + "const cfg = require('./cfg');\nfunction build() {\nlet url = 'https://api.example.com/s?';\n" \
        + steps + "}\n"
    found = _scan(tmp_path, {"a.js": code, "z.js": "function r(res, u) {\n  res.redirect(u);\n}\n"})
    assert [f for f in found if f.check_id == "JS-REDIR-001" and f.file == "z.js"], [f.file for f in found]
