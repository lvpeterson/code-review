"""JS-PATH-001, JS-SSRF-001, JS-REDIR-001 and JS-INJ-006 from the source text. Both frontends; the
degraded one gives REVIEW only."""
import pytest

from checks.jsengine import project, routes_express, routes_nestjs, routes_nextjs, rules_places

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
