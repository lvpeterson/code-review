"""JS-XSS-001, JS-XSS-002 and JS-LOG-001 from the source text. Both frontends; the degraded one gives
REVIEW only."""
import pytest

from checks.jsengine import (project, routes_express, routes_fastify, routes_hono, routes_koa, routes_nestjs,
                             routes_nextjs, routes_node, rules_output)

_EXPRESS = ("const express = require('express');\nconst escapeHtml = require('escape-html');\n"
            "const he = require('he');\nconst User = require('./models/user');\nconst app = express();\n")


def _scan(tmp_path, files, discover=routes_express.discover):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, _ = discover(model)
    return rules_output.check(model, routes)


def _handler(tmp_path, body, head="", files=None):
    code = _EXPRESS + head + "app.get('/a', async (req, res) => {\n" + body + "\n});\n"
    return _scan(tmp_path, {"server.js": code, "models/user.js": _MODEL, **(files or {})})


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
    ("res.send(req.query.name);", "certain"),
    ("res.send('<h1>' + req.query.name + '</h1>');", "certain"),
    ("res.status(404).send(`<p>${req.params.id}</p>`);", "certain"),
    ("const n = req.body.name;\nres.send(`Hello ${n}`);", "certain"),
    ("res.type('html').send(req.query.name);", "certain"),
    ("res.set('Content-Type', 'text/html');\nres.end('<p>' + req.query.name);", "certain"),
    ("res.writeHead(200, { 'Content-Type': 'text/html' });\nres.end(req.query.name);", "certain"),
    ("res.write(req.query.name);", "review"),
    ("res.type(req.query.t).send(req.query.name);", "review"),
    ("if (req.query.x) { res.type('text'); }\nres.send(req.query.name);", "review"),
    ("if (req.query.x) { res.type('text'); return res.send('a'); }\nres.send(req.query.name);", "certain"),
    ("res.send(escapeHtml(req.query.name));", None),
    ("res.send('<p>' + he.encode(req.query.name) + '</p>');", None),
    ("res.send(`<p>${encodeURIComponent(req.query.name)}</p>`);", None),
    ("res.send(String(parseInt(req.query.n)));", None),
    ("res.json({ name: req.query.name });", None),
    ("res.send({ name: req.query.name });", None),
    ("res.send([req.query.name]);", None),
    ("const out = {};\nout.name = req.query.name;\nres.send(out);", None),
    ("res.send(req.body);", None),
    ("res.send(req.query);", None),
    ("const user = await User.findById(req.params.id);\nres.send(user);", None),
    ("res.type('text/plain').send(req.query.name);", None),
    ("res.type('json');\nres.send(req.query.name);", None),
    ("res.setHeader('Content-Type', 'text/plain');\nres.end(req.query.name);", None),
    ("res.redirect(req.query.to);", None),
    ("res.sendFile(req.query.f);", None),
    ("res.send(await lookup(req.query.name));", "review"),
    ("res.send(JSON.stringify(req.query));", "certain"),
    ("res.send('<p>' + req.session.bio + '</p>');", "review"),
    ("const bio = await load();\nres.send('<p>' + bio + '</p>');", "review"),
    ("const bio = await load();\nres.send(bio);", None),
])
def test_express_responses(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("helper,call,expected", [
    ("function ok(res, data) { res.send(data); }", "ok(res, { n: req.query.n });", None),
    ("function ok(res, data) { res.send(data); }", "ok(res, '<b>' + req.query.n);", "certain"),
    ("function page(n) { return `<b>${n}</b>`; }", "res.send(page(req.query.n));", "review"),
    ("function wrap(n) { return { n }; }", "res.send(wrap(req.query.n));", None),
])
def test_helpers(tmp_path, js_mode, helper, call, expected):
    _expect(_handler(tmp_path, call, head=helper + "\n"), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("ctx.body = ctx.query.name;", "certain"),
    ("ctx.body = '<p>' + ctx.query.name;", "certain"),
    ("ctx.type = 'html';\nctx.body = `x ${ctx.query.name}`;", "certain"),
    ("ctx.response.body = `<p>${ctx.query.name}</p>`;", "certain"),
    ("ctx.body = 'Hello ' + ctx.query.name;", None),
    ("ctx.body = { name: ctx.query.name };", None),
    ("ctx.type = 'text';\nctx.body = ctx.query.name;", None),
])
def test_koa(tmp_path, js_mode, body, expected):
    code = ("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\n"
            "const router = new Router();\nrouter.get('/a', async (ctx) => {\n" + body + "\n});\n"
            "app.use(router.routes());\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_koa.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("return c.html(`<p>${c.req.query('n')}</p>`);", "certain"),
    ("return c.html(html`<p>${c.req.query('n')}</p>`);", None),
    ("return c.html(<p>{c.req.query('n')}</p>);", None),
    ("return c.text(c.req.query('n'));", None),
    ("return c.json({ n: c.req.query('n') });", None),
    ("return c.body(c.req.query('n'));", None),
    ("return c.body(c.req.query('n'), 200, { 'Content-Type': 'text/html' });", "certain"),
    ("return new Response(c.req.query('n'));", None),
    ("return new Response(c.req.query('n'), { headers: { 'content-type': 'text/html' } });", "certain"),
])
def test_hono(tmp_path, js_mode, body, expected):
    code = ("import { Hono } from 'hono';\nimport { html } from 'hono/html';\nconst app = new Hono();\n"
            "app.get('/a', (c) => {\n" + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.tsx": code}, routes_hono.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("reply.type('text/html').send(request.query.n);", "certain"),
    ("reply.header('content-type', 'text/html');\nreply.send('<p>' + request.query.n);", "certain"),
    ("reply.send(request.query.n);", None),
])
def test_fastify(tmp_path, js_mode, body, expected):
    code = ("const fastify = require('fastify')();\nfastify.get('/a', async (request, reply) => {\n"
            + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("res.setHeader('Content-Type', 'text/html');\nres.end('<p>' + req.url);", "certain"),
    ("res.end(req.url);", "review"),
    ("res.setHeader('Content-Type', 'application/json');\nres.end(req.url);", None),
])
def test_node(tmp_path, js_mode, body, expected):
    code = "const http = require('http');\nhttp.createServer((req, res) => {\n" + body + "\n}).listen(1);\n"
    _expect(_scan(tmp_path, {"server.js": code}, routes_node.discover), "JS-XSS-001", expected, js_mode)


def test_dangerously_set_inner_html(tmp_path, js_mode):
    page = ("export default function Page({ searchParams }) {\n"
            "  return <div dangerouslySetInnerHTML={{ __html: searchParams.q }} />;\n}\n")
    safe = ("export default function Page({ searchParams }) {\n"
            "  return <div>{searchParams.q}<p dangerouslySetInnerHTML={{ __html: '<br>' }} /></div>;\n}\n")
    files = {"app/a/page.tsx": page, "app/b/page.tsx": safe,
             "package.json": '{"dependencies": {"next": "15.0.0"}}'}
    found = _scan(tmp_path, files, routes_nextjs.discover)
    assert [(f.check_id, f.file, f.confidence) for f in found] == [("JS-XSS-001", "app/a/page.tsx", "REVIEW")]


def _view(tmp_path, template, call, name="views/a.ejs", head="", files=None):
    return _handler(tmp_path, call, head=head, files={name: template, **(files or {})})


@pytest.mark.parametrize("template,call,expected", [
    ("<p><%- q %></p>", "res.render('a', { q: req.query.q });", "certain"),
    ("<p><%- user.bio %></p>", "res.render('a', { user: req.body });", "certain"),
    ("<p><%- q %></p>", "const data = { q: req.query.q };\nres.render('a', data);", "certain"),
    ("<p><%- q %></p>", "res.render('a', req.query);", "certain"),
    ("<p><%- q %></p>", "res.render('a', { q: await clean(req.query.q) });", "review"),
    ("<p><%= q %></p>", "res.render('a', { q: req.query.q });", None),
    ("<p><%- q %></p>", "res.render('a', { q: escapeHtml(req.query.q) });", "review"),  # listed, not traced
    ("<p><%- escape(q) %></p><%- include('p') %><%- body %>", "res.render('a', { q: req.query.q });", None),
])
def test_ejs(tmp_path, js_mode, template, call, expected):
    _expect(_view(tmp_path, template, call), "JS-XSS-002", expected, js_mode)


def test_untraced_output_is_review_at_the_template(tmp_path, js_mode):
    found = _view(tmp_path, "<p><%- bio %></p>\n<p><%- about %></p>", "res.render('a', { q: req.query.q });")
    assert [(f.check_id, f.file, f.line, f.confidence) for f in found] == [("JS-XSS-002", "views/a.ejs", 1, "REVIEW")]
    assert "about" in found[0].description


def test_html_views_are_listed_and_other_html_is_not(tmp_path, js_mode):
    found = _view(tmp_path, "<p><%- y %></p>", "res.render('a.html', {});", name="views/a.html",
                  files={"public/b.html": "<%- y %>"})
    assert [f.file for f in found] == ["views/a.html"]


def test_included_template_sees_the_data(tmp_path, js_mode):
    found = _view(tmp_path, "<%- include('parts/head') %>", "res.render('a', { q: req.query.q });",
                  files={"views/parts/head.ejs": "<h1><%- q %></h1>"})
    _expect(found, "JS-XSS-002", "certain", js_mode)
    assert found[0].file == "server.js" and "views/parts/head.ejs:1" in found[0].description


def test_vendored_templates_are_skipped(tmp_path, js_mode):
    found = _view(tmp_path, "<p><%= q %></p>", "res.render('a', {});",
                  files={"node_modules/x/views/b.ejs": "<%- y %>", "vendor/c.ejs": "<%- y %>"})
    assert not found


@pytest.mark.parametrize("name,template,expected", [
    ("views/a.hbs", "<p>{{{ q }}}</p>", "certain"),
    ("views/a.mustache", "<p>{{& q }}</p>", "certain"),
    ("views/a.hbs", "<p>{{ q }}</p>{{{body}}}{{> part}}", None),
    ("views/a.pug", "p!= q", "certain"),
    ("views/a.pug", "p Hello !{q}", "certain"),
    ("views/a.pug", "a(href!=q) x", "certain"),
    ("views/a.pug", "p= q\nif q !== 'a'\n  p x", None),
    ("views/a.njk", "<p>{{ q | safe }}</p>", "certain"),
    ("views/a.njk", "<p>{{ q }}</p>", None),
])
def test_template_engines(tmp_path, js_mode, name, template, expected):
    _expect(_view(tmp_path, template, "res.render('a', { q: req.query.q });", name=name), "JS-XSS-002",
            expected, js_mode)


def test_nunjucks_without_autoescape(tmp_path, js_mode):
    found = _view(tmp_path, "<p>{{ q }}</p>", "res.render('a.html', { q: req.query.q });", name="views/a.html",
                  head="const nunjucks = require('nunjucks');\nnunjucks.configure('views', { autoescape: false });\n")
    _expect(found, "JS-XSS-002", "certain", js_mode)


@pytest.mark.parametrize("body,expected", [
    ("console.log(req.query.name);", "certain"),
    ("console.log('login ' + req.body.user);", "certain"),
    ("console.error(`no ${req.params.id}`);", "certain"),
    ("console.log({ user: req.body.user });", None),
    ("console.log(req.body);", None),
    ("console.log('q', req.query);", None),
    ("console.log(JSON.stringify(req.query.a));", None),
    ("console.log('a ' + req.query.a.replace(/[\\r\\n]/g, ''));", None),
    ("console.log(req.headers['user-agent']);", None),
    ("console.log(req.ip, req.originalUrl);", None),
    ("console.log(await User.findById(req.params.id));", None),
    ("console.log('started');", None),
    ("console.log(new URL(req.url, 'http://x').searchParams.get('q'));", "certain"),
    ("console.log(decodeURIComponent(req.url));", "certain"),
])
def test_console_logs(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body + "\nres.json(1);"), "JS-LOG-001", expected, js_mode)


def test_one_log_finding_for_a_file(tmp_path, js_mode):
    found = _handler(tmp_path, "console.log(req.query.a);\nconsole.log(req.query.b, req.query.c);\nres.json(1);")
    assert [(f.check_id, f.severity) for f in found] == [("JS-LOG-001", "low")]
    assert "line " in found[0].description


@pytest.mark.parametrize("head,call,expected", [
    ("const log4js = require('log4js');\nconst log = log4js.getLogger();\n", "log.info(req.query.a);", "certain"),
    ("const pino = require('pino');\nconst log = pino();\n", "log.info(req.query.a);", None),
    ("const bunyan = require('bunyan');\nconst log = bunyan.createLogger({ name: 'a' });\n",
     "log.info(req.query.a);", None),
    ("const winston = require('winston');\nconst log = winston.createLogger({ format: winston.format.json() });\n",
     "log.info(req.query.a);", None),
    ("const winston = require('winston');\nconst log = winston.createLogger({ format: winston.format.simple() });\n",
     "log.info(req.query.a);", "certain"),
    ("", "req.log.info(req.query.a);", None),
])
def test_loggers(tmp_path, js_mode, head, call, expected):
    _expect(_handler(tmp_path, call + "\nres.json(1);", head=head), "JS-LOG-001", expected, js_mode)


def test_nest_logger(tmp_path, js_mode):
    code = ("import { Controller, Get, Query, Logger } from '@nestjs/common';\n"
            "@Controller('a')\nexport class A {\n  private readonly logger = new Logger(A.name);\n"
            "  @Get()\n  get(@Query('q') q: string) {\n    this.logger.log('got ' + q);\n    return 1;\n  }\n}\n")
    found = _scan(tmp_path, {"a.controller.ts": code}, routes_nestjs.discover)
    assert [f.check_id for f in found] == ["JS-LOG-001"]


@pytest.mark.parametrize("main,expected", [
    ("const app = await NestFactory.create(M);", "certain"),
    ("const app = await NestFactory.create(M, { logger: ['error', 'debug'] });", "certain"),
    ("const app = await NestFactory.create(M, { logger: false, cors: false });", "certain"),
    # the app's own logger may write JSON
    ("const app = await NestFactory.create(M);\napp.useLogger(app.get(Logger));", "review"),
    ("const app = await NestFactory.create(M, { logger: new Mine() });", "review"),
    ("const app = await NestFactory.create(M, options);", "review"),
])
def test_nest_logger_of_the_app(tmp_path, js_mode, main, expected):
    code = ("import { Controller, Get, Query, Logger } from '@nestjs/common';\n"
            "@Controller('a')\nexport class A {\n  private readonly logger = new Logger(A.name);\n"
            "  @Get()\n  get(@Query('q') q: string) {\n    this.logger.log('got ' + q);\n    return 1;\n  }\n}\n")
    start = ("import { NestFactory } from '@nestjs/core';\nimport { Logger } from 'nestjs-pino';\n"
             "import { M, Mine, options } from './m';\nasync function bootstrap() {\n" + main + "\n}\nbootstrap();\n")
    found = _scan(tmp_path, {"a.controller.ts": code, "main.ts": start}, routes_nestjs.discover)
    _expect(found, "JS-LOG-001", expected, js_mode)


def test_across_files(tmp_path, js_mode):
    helpers = ("exports.ok = (res, text) => res.send(text);\n"
               "exports.note = (value) => console.log('value ' + value);\n")
    found = _handler(tmp_path, "note(req.query.a);\nok(res, `<b>${req.query.b}</b>`);",
                     head="const { ok, note } = require('./helpers');\n", files={"helpers.js": helpers})
    _expect(found, "JS-XSS-001", "certain", js_mode)
    _expect(found, "JS-LOG-001", "certain", js_mode)


# -- returned values of handlers -----------------------------------------------

def _nest(tmp_path, method, files=None):
    code = ("import { Controller, Get, Query, Body, Header, Res, Render } from '@nestjs/common';\n"
            "@Controller('x')\nexport class X {\n  constructor(private svc: Svc) {}\n" + method + "\n}\n")
    return _scan(tmp_path, {"x.controller.ts": code, "package.json": '{"dependencies":{"@nestjs/common":"10"}}',
                            **(files or {})}, routes_nestjs.discover)


@pytest.mark.parametrize("method,expected", [
    ("@Get() a(@Query('n') n: string) { return `<h1>Hello ${n}</h1>`; }", "certain"),
    ("@Get() a(@Query('n') n: string) { return 'No item ' + n; }", "certain"),
    ("@Get() @Header('Content-Type','text/html') a(@Query('n') n: string) { return `<h1>${n}</h1>`; }", "certain"),
    ("@Get() @Header('Content-Type','text/plain') a(@Query('n') n: string) { return `<h1>${n}</h1>`; }", None),
    ("@Get() a(@Query('n') n: string) { return { name: n }; }", None),
    ("@Get() a(@Body() dto: Dto) { return dto; }", None),
    ("@Get() a(@Query('n') n: string) { return this.svc.find(n); }", None),
    ("@Get() @Render('p') a(@Query('n') n: string) { return `${n}`; }", None),
    ("@Get() a(@Query('n') n: string, @Res() res) { res.json(1); return `<h1>${n}</h1>`; }", None),
])
def test_nest_returns(tmp_path, js_mode, method, expected):
    _expect(_nest(tmp_path, method), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("reply.type('text/html');\nreturn `<h1>${request.query.n}</h1>`;", "certain"),
    ("reply.header('content-type', 'text/html; charset=utf-8');\nreturn '<h1>' + request.query.n + '</h1>';",
     "certain"),
    ("return `<h1>${request.query.n}</h1>`;", None),
    ("reply.type('text/html');\nreturn { n: request.query.n };", None),
])
def test_fastify_returns(tmp_path, js_mode, body, expected):
    code = ("const fastify = require('fastify')();\nfastify.get('/a', async (request, reply) => {\n"
            + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", expected, js_mode)


# -- objects returned on the way -------------------------------------------------

@pytest.mark.parametrize("head,body,expected", [
    ("function getInput(req) { return { name: req.query.n }; }\nfunction page(t) { return `<h1>${t}</h1>`; }\n",
     "const { name } = getInput(req);\nres.send(page(name));", "review"),
    ("function readForm(req) { return { title: req.body.title }; }\nconst render = (t) => `<title>${t}</title>`;\n",
     "const f = readForm(req);\nres.send(render(f.title));", "review"),
    ("function getInput(req) { return { name: req.query.n }; }\nfunction wrap(x) { return '<h1>' + x; }\n",
     "const input = getInput(req);\nres.send(wrap(input.name));", "review"),
    ("function page(n) { if (!n) { return { error: 'none' }; }\n return '<h1>' + n; }\n",
     "res.send(page(req.query.n));", "review"),
    ("function wrap(n) { return { n }; }\nfunction outer(n) { return wrap(n); }\n",
     "res.send(outer(req.query.n));", None),
])
def test_object_returns_of_the_called_function_only(tmp_path, js_mode, head, body, expected):
    _expect(_handler(tmp_path, body, head=head), "JS-XSS-001", expected, js_mode)


# -- template names and escapers -------------------------------------------------

@pytest.mark.parametrize("name,template,data,expected", [
    ("views/a.ejs", "<div><%- body %></div>", "{ body: req.body.body }", "certain"),
    ("views/a.hbs", "<div>{{{body}}}</div>", "{ body: req.body.body }", "certain"),
    ("views/a.ejs", "<div><%- block.html %></div>", "{ block: { html: req.query.n } }", "certain"),
    ("views/a.ejs", "<div><%- layout %></div>", "{ layout: req.query.n }", "certain"),
    ("views/a.ejs", "<div><%- body %></div>", "{ layout: 'x', q: req.query.q }", None),
    ("views/a.ejs", "<div><%- sanitizeInput(name) %></div>", "{ name: req.query.n }", "review"),
    ("views/a.ejs", "<div><%- q %></div>", "{ q: escapeRegex(req.query.n) }", "review"),
    ("views/a.ejs", "<div><%- encodeURIComponent(q) %></div>", "{ q: req.query.n }", None),
])
def test_passed_names_and_named_escapers(tmp_path, js_mode, name, template, data, expected):
    _expect(_view(tmp_path, template, f"res.render('a', {data});", name=name), "JS-XSS-002", expected, js_mode)


def test_template_escaper_from_a_known_package(tmp_path, js_mode):
    found = _view(tmp_path, "<%- sanitizeHtml(q) %>", "res.render('a', { q: req.query.q });",
                  head="app.locals.sanitizeHtml = require('sanitize-html');\n")
    _expect(found, "JS-XSS-002", None, js_mode)


@pytest.mark.parametrize("head,value,expected", [
    ("", "sanitizeTitle(searchParams.q)", "review"),
    ("import DOMPurify from 'isomorphic-dompurify';\n", "DOMPurify.sanitize(searchParams.q)", None),
    ("import { sanitizeTitle } from '../../lib';\n", "sanitizeTitle(searchParams.q)", None),
    ("import { escapeTitle } from '../../lib';\n", "escapeTitle(searchParams.q)", "review"),
])
def test_dsih_escapers(tmp_path, js_mode, head, value, expected):
    page = (head + "export default function P({ searchParams }) {\n"
            "  return <div dangerouslySetInnerHTML={{ __html: " + value + " }} />;\n}\n")
    lib = ("export function sanitizeTitle(s) { return String(s).replace(/[&<>]/g, (c) => M[c]); }\n"
           "export function escapeTitle(s) { return s; }\n")
    lib = "const M = { '&': '&amp;', '<': '&lt;', '>': '&gt;' };\n" + lib
    files = {"app/a/page.tsx": page, "lib.js": lib, "package.json": '{"dependencies": {"next": "15.0.0"}}'}
    _expect(_scan(tmp_path, files, routes_nextjs.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("return c.html(html`<h1>${raw(c.req.query('n'))}</h1>`);", "certain"),
    ("const page = html`<h1>${raw(c.req.query('n'))}</h1>`;\nreturn c.html(page);", "certain"),
    ("return c.html(html`<h1>${raw('<br>')}${c.req.query('n')}</h1>`);", None),
])
def test_hono_raw(tmp_path, js_mode, body, expected):
    code = ("import { Hono } from 'hono';\nimport { html, raw } from 'hono/html';\nconst app = new Hono();\n"
            "app.get('/a', (c) => {\n" + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.ts": code}, routes_hono.discover), "JS-XSS-001", expected, js_mode)


# -- database lookups -------------------------------------------------------------

_MODEL = "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('B', new mongoose.Schema({}));\n"


@pytest.mark.parametrize("head,body,files,expected", [
    ("const Banner = require('./banner');\n", "res.send(Banner.create(req.query.n));", {}, "review"),
    ("const Utils = require('./utils');\n", "res.send(Utils.findAndReplace(req.query.n));", {}, "review"),
    ("const Banner = require('./banner');\n", "res.send(await Banner.findById(req.query.n));",
     {"banner.js": _MODEL}, None),
    ("const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n",
     "res.send(await prisma.user.findMany(req.query.n));", {}, None),
    ("const { Model } = require('sequelize');\nclass Item extends Model {}\n",
     "res.send(await Item.findByPk(req.query.n));", {}, None),
])
def test_lookups_need_a_known_database(tmp_path, js_mode, head, body, files, expected):
    _expect(_handler(tmp_path, body, head=head, files=files), "JS-XSS-001", expected, js_mode)


def test_untraced_lookups_are_one_finding_for_a_file(tmp_path, js_mode):
    code = (_EXPRESS + "app.get('/a', async (req, res) => {\nres.send(await User.findById(req.query.a));\n});\n"
            "app.get('/b', async (req, res) => {\nres.send(await User.findById(req.query.b));\n});\n")
    found = [f for f in _scan(tmp_path, {"server.js": code}) if f.check_id == "JS-XSS-001"]
    assert len(found) == 1 and found[0].confidence == "REVIEW" and "line " in found[0].description


# -- the type set elsewhere -------------------------------------------------------

def test_type_set_by_a_fastify_helper(tmp_path, js_mode):
    code = ("const fastify = require('fastify')();\nfunction asHtml(reply) { reply.type('text/html'); }\n"
            "fastify.get('/a', async (request, reply) => {\nasHtml(reply);\nreply.send(request.query.n);\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", "certain", js_mode)


@pytest.mark.parametrize("head,body,expected", [
    ("function plain(res) { res.setHeader('Content-Type', 'text/plain'); }\n",
     "plain(res);\nres.send(req.query.n);", None),
    ("function plain(res, x) { if (x) { res.type('text'); } }\n",
     "plain(res, req.query.x);\nres.send(req.query.n);", "review"),
    ("const { prepare } = require('some-pkg');\n", "prepare(res);\nres.send(req.query.n);", "review"),
    ("", "res.type('json');\nsetTimeout(() => { res.send(req.query.n); }, 1);", None),
    ("", "res.setHeader('Content-Type', 'text/plain');\nPromise.resolve().then(() => { res.send(req.query.n); });",
     None),
    ("", "if (req.query.x) { res.type('json'); }\nsetTimeout(() => { res.send(req.query.n); }, 1);", "review"),
])
def test_type_set_elsewhere(tmp_path, js_mode, head, body, expected):
    _expect(_handler(tmp_path, body, head=head), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("console.log('q=%j', req.query.n);", None),
    ("console.log('q=%o', req.query.n);", None),
    ("console.log('%s q=%O', 'a', req.query.n);", None),
    ("console.log('q=%s', req.query.n);", "certain"),
    ("console.log('%j', 1, req.query.n);", "certain"),
])
def test_log_format_specifiers(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body + "\nres.json(1);"), "JS-LOG-001", expected, js_mode)


_HONO = "import { Hono } from 'hono';\nimport { html, raw } from 'hono/html';\nconst app = new Hono();\n"
_LAYOUT = ("import { html, raw } from 'hono/html';\n"
           "export const Layout = (content: string) => html`<body>${raw(content)}</body>`;\n")


@pytest.mark.parametrize("head,body,files,expected", [
    ("const Layout = (content) => html`<body>${raw(content)}</body>`;\n",
     "return c.html(Layout(c.req.query('n')));", {}, "review"),
    ("function Layout(t, content) { return html`<body title=\"${t}\">${raw(content)}</body>`; }\n",
     "const n = c.req.query('n');\nreturn c.html(Layout('t', n));", {}, "review"),
    ("import { Layout } from './layout';\n", "return c.html(Layout(c.req.query('n')));", {"layout.ts": _LAYOUT},
     "review"),
    ("", "const q = c.req.queries('n') || [];\n"
         "return c.html(html`<ul>${q.map((i) => html`<li>${raw(i)}</li>`)}</ul>`);", {}, "review"),
    ("", "const rows = [];\n(c.req.queries('n') || []).forEach((i) => rows.push(html`<li>${raw(i)}</li>`));\n"
         "return c.html(html`<ul>${rows}</ul>`);", {}, "review"),
    ("", "return c.html(<div>{raw(c.req.query('n'))}</div>);", {}, "review"),
    ("const Box = ({ v }) => <div>{raw(v)}</div>;\n", "return c.html(<Box v={c.req.query('n')} />);", {},
     "review"),
    ("const Layout = (content) => html`<body>${content}</body>`;\n",
     "return c.html(Layout(c.req.query('n')));", {}, None),
    ("const Layout = (content) => html`<body>${raw('<br>')}${content}</body>`;\n",
     "return c.html(Layout(c.req.query('n')));", {}, None),
    ("", "const q = c.req.queries('n') || [];\n"
         "return c.html(html`<ul>${q.map((i) => html`<li>${i}</li>`)}</ul>`);", {}, None),
    ("", "return c.html(<div>{raw('<br>')}{c.req.query('n')}</div>);", {}, None),
])
def test_hono_raw_anywhere(tmp_path, js_mode, head, body, files, expected):
    code = _HONO + head + "app.get('/a', (c) => {\n" + body + "\n});\n"
    found = _scan(tmp_path, {"server.tsx": code, **files}, routes_hono.discover)
    _expect(found, "JS-XSS-001", expected, js_mode)


_ENTITIES = "const M = { '&': '&amp;', '<': '&lt;', '>': '&gt;' };\n"


@pytest.mark.parametrize("returned,expected", [
    ("String(s).replace(/<script>/gi, '')", "review"),
    ("s.replace('<', '&lt;')", "review"),
    ("s.replace(/</, '&lt;')", "review"),
    ("s.replace(/<br\\s*\\/?>/g, '\\n')", "review"),
    ("s.replace(/<.*?>/g, '')", "review"),
    ("s.replace(/</g, '')", "review"),
    ("s.replace(/[^<]/g, '&lt;')", "review"),
    ("s.replace(/[<>]/g, (c) => c)", "review"),
    ("s.replace(/[<>]/g, (c) => OTHER[c])", "review"),
    ("s.replace(/</g, '&lt;').replace(/&lt;/g, '<')", "review"),
    ("s.replace(/</g, '&lt;').concat(s)", "review"),
    ("s.replace(/</g, '&lt;')", None),
    ("String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/\\n/g, '<br>')", None),
    ("s.replaceAll('<', '&#60;').trim()", None),
    ("s.replace(/[&<>\"']/g, (c) => M[c])", None),
    ("s.replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]))", None),
    ("s.replace(/[&<>]/g, (c) => '&#' + c.charCodeAt(0) + ';')", None),
])
def test_first_party_escapers_by_replace(tmp_path, js_mode, returned, expected):
    head = _ENTITIES + "function clean(s) { return " + returned + "; }\n"
    found = _view(tmp_path, "<%- q %>", "res.render('a', { q: clean(req.query.n) });", head=head)
    # where the value is escaped, the view is still listed as writing something unescaped
    high = [f for f in found if f.check_id == "JS-XSS-002" and f.severity == "high"]
    _expect(high, "JS-XSS-002", expected, js_mode)


@pytest.mark.parametrize("returned,expected", [
    ("s.replace(/<br\\s*\\/?>/g, '\\n')", "review"),
    ("s.replace(/</g, '&lt;')", None),
])
def test_dsih_replace_escapers(tmp_path, js_mode, returned, expected):
    page = ("function format(s) { return " + returned + "; }\n"
            "export default function P({ searchParams }) {\n"
            "  return <p dangerouslySetInnerHTML={{ __html: format(searchParams.q) }} />;\n}\n")
    files = {"app/a/page.tsx": page, "package.json": '{"dependencies": {"next": "15.0.0"}}'}
    _expect(_scan(tmp_path, files, routes_nextjs.discover), "JS-XSS-001", expected, js_mode)


_HOOK = "fastify.addHook('onRequest', async (request, reply) => { reply.type('%s'); });\n"


@pytest.mark.parametrize("head,body,expected", [
    ("", "if (request.query.f) reply.type('text/html');\nreturn `<h1>${request.query.n}</h1>`;", "review"),
    ("", "if (request.query.f) reply.type('text/html');\nreply.send(`<h1>${request.query.n}</h1>`);", "review"),
    ("function asHtml(reply, f) { if (f) reply.type('text/html'); }\n",
     "asHtml(reply, request.query.f);\nreturn `<h1>${request.query.n}</h1>`;", "review"),
    (_HOOK % "text/html", "return `<h1>${request.query.n}</h1>`;", "review"),
    (_HOOK % "text/html", "reply.send(`<h1>${request.query.n}</h1>`);", "review"),
    ("async function asHtml(req, res) { res.header('content-type', 'text/html'); }\n"
     "fastify.addHook('preHandler', asHtml);\n", "return `<h1>${request.query.n}</h1>`;", "review"),
    (_HOOK % "application/json", "return `<h1>${request.query.n}</h1>`;", None),
    (_HOOK % "text/html", "reply.type('text/plain');\nreturn `<h1>${request.query.n}</h1>`;", None),
    ("", "if (request.query.f) { reply.type('text/html'); return '<p></p>'; }\n"
         "return `<h1>${request.query.n}</h1>`;", None),
])
def test_fastify_html_on_some_path(tmp_path, js_mode, head, body, expected):
    code = ("const fastify = require('fastify')();\n" + head
            + "fastify.get('/a', async (request, reply) => {\n" + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", expected, js_mode)


def test_fastify_html_in_a_route_hook(tmp_path, js_mode):
    code = ("const fastify = require('fastify')();\n"
            "const asHtml = async (request, reply) => { reply.type('text/html'); };\n"
            "fastify.get('/a', { preHandler: [asHtml] }, async (request, reply) => {\n"
            "return `<h1>${request.query.n}</h1>`;\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", "review", js_mode)


@pytest.mark.parametrize("body,expected", [
    ("res.locals.type = 'user';\nres.send('<h1>' + req.query.n);", "certain"),
    ("req.session.type = 'admin';\nres.locals.page.type = 'text';\nres.send('<h1>' + req.query.n);", "certain"),
    ("res.type('text');\nres.send('<h1>' + req.query.n);", None),
])
def test_a_deeper_type_property_is_not_the_content_type(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("ctx.state.type = 'user';\nctx.body = '<h1>' + ctx.query.n;", "certain"),
    ("ctx.type = 'text';\nctx.body = '<h1>' + ctx.query.n;", None),
    ("ctx.response.type = 'text';\nctx.body = '<h1>' + ctx.query.n;", None),
])
def test_koa_type_property(tmp_path, js_mode, body, expected):
    code = ("const Koa = require('koa');\nconst app = new Koa();\napp.use(async (ctx) => {\n" + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_koa.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("replaced,expected", [
    (".replace(/\\n/, '')", "review"),
    (".replace(/\\n/g, '')", "review"),
    (".replace(/[\\r\\n]/, '')", "review"),
    (".replace(/^\\s+|\\s+$/g, '')", "review"),
    (".replace(/[^\\s\\w]/g, '')", "review"),
    (".replace(/\\r\\n/g, '')", "review"),
    (".replace(/[\\r\\n]/g, '$&')", "review"),
    (".replace(/[\\r\\n]/g, '\\n> ')", "review"),
    (".replaceAll('\\n', '')", "review"),
    (".replace(/-/g, '')", "review"),
    (".replace(/[\\r\\n]/g, '')", None),
    (".replace(/[\\n\\r]+/g, ' ')", None),
    (".replace(/\\r?\\n|\\r/g, '\\\\n')", None),
    (".replace(/(\\r\\n|\\n|\\r)/gm, '')", None),
    (".replace(/\\s+/g, ' ')", None),
])
def test_log_line_break_removal(tmp_path, js_mode, replaced, expected):
    body = "console.log('q=' + String(req.query.n)" + replaced + ");\nres.json(1);"
    _expect(_handler(tmp_path, body), "JS-LOG-001", expected, js_mode)


# -- text rewritten or passed to a function in a view ------------------------------

@pytest.mark.parametrize("name,template,expected", [
    ("views/a.ejs", "<%- q.replace(/</g, '&lt;') %>", "review"),
    ("views/a.ejs", "<%- q.replace(/</g, '&lt;').replace(/\\n/g, '<br>') %>", "review"),
    ("views/a.ejs", "<%- q.replaceAll('<', '&lt;') %>", "review"),
    ("views/a.ejs", "<%- q.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') %>", "review"),
    ("views/a.ejs", "<%- q['replace'](/</g, '&lt;') %>", "review"),
    ("views/a.ejs", "<%- q.split('<').join('&lt;') %>", "review"),
    ("views/a.ejs", "<%- clean(q) %>", "review"),
    ("views/a.ejs", "<p><%- 'a' + clean(q) %></p>", "review"),
    ("views/a.ejs", "<%- helpers.trim(q) %>", "review"),
    ("views/a.pug", "p!= clean(q)", "review"),
    ("views/a.hbs", "<p>{{{ clean q }}}</p>", "review"),
    ("views/a.njk", "<p>{{ q | clean | safe }}</p>", "review"),
    ("views/a.njk", "<p>{{ q | replace('<', '&lt;') | safe }}</p>", "review"),
    ("views/a.ejs", "<%- q.replace(/\\n/g, '<br>') %>", "certain"),
    ("views/a.ejs", "<%- q.replace(/(\\r\\n|\\n)/g, '<br>').trim() %>", "certain"),
    ("views/a.ejs", "<%- String(q).toUpperCase() %>", "certain"),
    ("views/a.ejs", "<%- JSON.stringify(q) %>", "certain"),
    ("views/a.ejs", "<%- q || 'none (yet)' %>", "certain"),
    ("views/a.njk", "<p>{{ q | trim | safe }}</p>", "certain"),
    # written as it is beside something else
    ("views/a.ejs", "<%- clean('a') + q %>", "certain"),
    ("views/a.ejs", "<%- q.length + clean(q) %>", "review"),
    ("views/a.ejs", "<%- q ? clean(q) : 'a' + q %>", "review"),
    ("views/a.ejs", "<%- clean('a' + q) %>", "review"),
])
def test_rewrites_and_calls_in_a_view(tmp_path, js_mode, name, template, expected):
    head = "app.locals.clean = (s) => s.replace(/</g, '&lt;');\n"
    found = _view(tmp_path, template, "res.render('a', { q: req.query.q });", name=name, head=head)
    _expect([f for f in found if f.severity == "high"], "JS-XSS-002", expected, js_mode)


@pytest.mark.parametrize("template,data,expected", [
    ("<%- helpers.trim(q) %>", "req.query", "review"),
    ("<%- helpers.trim(q) %>", "{ ...req.query }", "review"),
    ("<%- helpers.trim(data.q) %>", "{ data: req.query, helpers }", "review"),
    ("<%- q.trim() %>", "req.query", "certain"),
    ("<%- q.slice(0, 5) %>", "{ q: req.query.q }", "certain"),
    ("<%- escapeHtml(q) + count %>", "{ q: req.query.q, count: parseInt(req.query.c, 10) }", "review"),
    ("<%- escapeHtml(q) + count %>", "{ q: req.query.q, count: Number(req.query.c) }", "review"),
    ("<%- escapeHtml(o) + q %>", "{ q: req.query.q, o: req.query.o }", "certain"),
])
def test_a_helper_named_like_a_string_method_and_a_number(tmp_path, js_mode, template, data, expected):
    head = ("const escape = require('escape-html');\nconst helpers = { trim: (s) => escape(s.trim()) };\n"
            "app.locals.helpers = helpers;\n")
    found = _view(tmp_path, template, f"res.render('a', {data});", head=head)
    _expect([f for f in found if f.severity == "high"], "JS-XSS-002", expected, js_mode)


# -- an HTML type on some path or in middleware, in Koa and Hono -------------------

def _koa(tmp_path, head, body):
    code = ("const Koa = require('koa');\nconst app = new Koa();\n" + head
            + "app.use(async (ctx) => {\n" + body + "\n});\n")
    return _scan(tmp_path, {"server.js": code}, routes_koa.discover)


def _hono(tmp_path, head, body):
    code = ("import { Hono } from 'hono';\nconst app = new Hono();\n" + head + "app.get('/a', (c) => {\n" + body
            + "\n});\nexport default app;\n")
    return _scan(tmp_path, {"server.ts": code}, routes_hono.discover)


_KOA_HI = "ctx.body = 'Hello <b>' + ctx.query.n;"
_HONO_P = "return c.body('<p>' + c.req.query('n'));"


@pytest.mark.parametrize("head,body,expected", [
    ("", "if (ctx.query.f) ctx.type = 'html';\n" + _KOA_HI, "review"),
    ("", "if (ctx.query.f) ctx.response.type = 'text/html';\n" + _KOA_HI, "review"),
    ("", "if (ctx.query.f) ctx.set('Content-Type', 'text/html');\n" + _KOA_HI, "review"),
    ("app.use(async (ctx, next) => { ctx.type = 'html'; await next(); });\n", _KOA_HI, "review"),
    ("app.use(async (ctx, go) => { ctx.type = 'html'; await go(); });\n", _KOA_HI, "review"),
    ("", "if (ctx.query.f) ctx.type = 'html';\nctx.body = '<b>' + ctx.query.n;", "certain"),
    ("", _KOA_HI, None),
    ("app.use(async (ctx, next) => { ctx.type = 'json'; await next(); });\n", _KOA_HI, None),
    ("app.use(async (ctx, next) => { const t = ctx.request.get('x'); await next(); });\n", _KOA_HI, None),
])
def test_koa_html_on_some_path(tmp_path, js_mode, head, body, expected):
    _expect(_koa(tmp_path, head, body), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("head,body,expected", [
    ("", "if (c.req.query('f')) c.header('Content-Type', 'text/html');\n" + _HONO_P, "review"),
    ("app.use(async (c, next) => { c.header('Content-Type', 'text/html'); await next(); });\n", _HONO_P, "review"),
    ("app.use('*', async (c, next) => { await next(); c.res.headers.set('Content-Type', 'text/html'); });\n",
     _HONO_P, "review"),
    ("", "c.header('Content-Type', 'text/html');\n" + _HONO_P, "certain"),
    ("", _HONO_P, None),
    ("app.use(async (c, next) => { c.header('x-a', '1'); await next(); });\n", _HONO_P, None),
    ("app.use(async (c, next) => { const t = c.req.header('x'); await next(); });\n", _HONO_P, None),
])
def test_hono_html_on_some_path(tmp_path, js_mode, head, body, expected):
    _expect(_hono(tmp_path, head, body), "JS-XSS-001", expected, js_mode)


# -- the type set through another name of the response ------------------------------

@pytest.mark.parametrize("body,expected", [
    ("const r = ctx.response;\nr.type = 'json';\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("const k = ctx;\nk.type = 'json';\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("const k = ctx;\nconst r = k.response;\nr.set('Content-Type', 'application/json');\n"
     "ctx.body = '<b>' + ctx.query.n;", "review"),
    ("const { response: r } = ctx;\nr.type = 'json';\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("let r;\nr = ctx.response;\nr.type = 'json';\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("const r = ctx.response;\nr.type = 'html';\nctx.body = 'Hi <b>' + ctx.query.n;", "review"),
    ("const r = ctx.response;\nr.type = 'html';\nctx.body = '<b>' + ctx.query.n;", "certain"),
    ("const r = ctx.response;\nr.set('x-a', '1');\nctx.body = '<b>' + ctx.query.n;", "certain"),
])
def test_koa_type_through_an_alias(tmp_path, js_mode, body, expected):
    _expect(_koa(tmp_path, "", body), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("const r = res;\nr.type('json');\nres.send('<h1>' + req.query.n);", "review"),
    ("const r = res;\nres.type('json');\nr.send('<h1>' + req.query.n);", "review"),
    ("const r = res;\nr.setHeader('Content-Type', 'text/plain');\nres.end('<h1>' + req.query.n);", "review"),
    ("const r = res;\nr.locals.type = 'x';\nr.send('<h1>' + req.query.n);", "certain"),
])
def test_express_type_through_an_alias(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-XSS-001", expected, js_mode)


_SET_JSON = "function setJson(x) { x.type = 'json'; }\nfunction setId(x) { x.set('x-id', '1'); }\n"


@pytest.mark.parametrize("body,expected", [
    ("setJson(ctx.response);\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("const r = ctx.response;\nsetJson(r);\nctx.body = '<b>' + ctx.query.n;", "review"),
    ("setId(ctx.response);\nctx.body = '<b>' + ctx.query.n;", "certain"),
    ("ctx.body = '<b>' + ctx.query.n;\nctx.type = 'json';", "review"),
    ("ctx.body = '<b>' + ctx.query.n;\nctx.set('Content-Type', 'text/plain');", "review"),
    ("ctx.body = '<b>' + ctx.query.n;\nctx.type = 'html';", "certain"),
    ("ctx.body = '<b>' + ctx.query.n;\nctx.set('x-a', '1');", "certain"),
    ("if (ctx.query.n) {\n  ctx.body = '<b>' + ctx.query.n;\n  return;\n}\nctx.type = 'json';\nctx.body = {};", "certain"),
])
def test_koa_type_set_by_a_helper_or_after_the_body(tmp_path, js_mode, body, expected):
    _expect(_koa(tmp_path, _SET_JSON, body), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("const r = res;\nsetPlain(r);\nres.send('<h1>' + req.query.n);", "review"),
    ("const r = res;\nsetId(r);\nres.send('<h1>' + req.query.n);", "certain"),
    ("const r = res;\nr.set('x-a', '1');\nres.send('<h1>' + req.query.n);\nres.type('json');", "certain"),
])
def test_express_type_set_by_a_helper_through_an_alias(tmp_path, js_mode, body, expected):
    head = "function setPlain(x) { x.type('text/plain'); }\nfunction setId(x) { x.set('x-id', '1'); }\n"
    _expect(_handler(tmp_path, body, head=head), "JS-XSS-001", expected, js_mode)


def test_alias_type_in_express_middleware(tmp_path, js_mode):
    head = "app.use((req, res, next) => { const r = res; r.type('json'); next(); });\n"
    _expect(_handler(tmp_path, "res.send('<h1>' + req.query.n);", head=head), "JS-XSS-001", "review", js_mode)


@pytest.mark.parametrize("body,expected", [
    ("const r = reply;\nr.type('application/json');\nreply.type('text/html').send('<p>' + request.query.n);",
     "review"),
    ("const r = reply;\nr.type('text/html');\nreturn '<p>' + request.query.n;", "review"),
    ("const r = reply;\nr.type('application/json');\nreturn '<p>' + request.query.n;", None),
])
def test_fastify_type_through_an_alias(tmp_path, js_mode, body, expected):
    code = ("const fastify = require('fastify')();\nfastify.get('/a', async (request, reply) => {\n"
            + body + "\n});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("const h = c;\nh.header('Content-Type', 'application/json');\n" + _HONO_P, None),  # text either way
    ("const h = c;\nh.header('Content-Type', 'text/html');\n" + _HONO_P, "review"),
])
def test_hono_type_through_an_alias(tmp_path, js_mode, body, expected):
    _expect(_hono(tmp_path, "", body), "JS-XSS-001", expected, js_mode)


# -- what a service gives back is not proven to be text -----------------------------------

_SIGNS = ("class Store {\n  from(b) { return this; }\n"
          "  async sign(paths) { return Promise.all(paths.map(async (path) => ({ path, error: null }))); }\n}\n")


@pytest.mark.parametrize("body,expected", [
    ("const out = await req.storage.from('b').sign(req.body.paths);\nres.send(out);", "review"),
    ("res.send(await req.storage.from('b').sign(req.body.paths));", "review"),
    ("const out = await req.storage.sign(req.body.paths);\nres.status(200).send(out.items);", "review"),
    ("const { items } = await req.storage.sign(req.body.paths);\nres.send(items);", "review"),
    ("const store = new Store();\nconst out = await store.sign(req.body.paths);\nres.send(out[0]);", "review"),
    ("const out = await req.storage.from('b').sign(req.body.paths);\nres.json(out);", None),
    ("res.send(req.body.paths.map((path) => ({ path })));", None),
    # still text that the request brought
    ("res.send(req.get('x-name'));", "certain"),
    ("const name = req.header('x-name');\nres.send(name);", "certain"),
    ("const b = JSON.parse(req.body.data);\nres.send(b.name);", "certain"),
    ("const { name } = req.query;\nres.send(name || 'x');", "certain"),
])
def test_what_a_service_gives_back_is_not_proven_text(tmp_path, js_mode, body, expected):
    found = [f for f in _handler(tmp_path, body, _SIGNS + "app.use((req, res, next) => {\n"
             "  req.storage = new Store();\n  next();\n});\n") if f.check_id == "JS-XSS-001"]
    if expected == "review":  # quiet is right too: it is JSON
        assert all(f.confidence == "REVIEW" for f in found), [f.description for f in found]
    else:
        _expect(found, "JS-XSS-001", expected, js_mode)


@pytest.mark.parametrize("files,discover", [
    ({"x.controller.ts": "import { Controller, Post, Body, Req, Res } from '@nestjs/common';\n"
      "@Controller('x')\nexport class X {\n  constructor(private svc: Svc) {}\n"
      "  @Post('a') a(@Body('paths') paths: string[]) { return this.svc.sign(paths); }\n"
      "  @Post('b') async b(@Req() request, @Res() res) { const o = await request.storage.sign(request.body.paths);"
      " res.send(o); }\n"
      "  @Post('c') async c(@Body('paths') paths: string[]) { const o = await sign(paths); return o.items; }\n}\n"
      "async function sign(paths) { return { items: paths.map((path) => ({ path })) }; }\n",
      "package.json": '{"dependencies":{"@nestjs/common":"10"}}'}, routes_nestjs.discover),
    ({"pages/api/a.js": "export default async function handler(req, res) {\n"
      "  const o = await req.storage.sign(req.body.paths);\n  res.send(o);\n}\n",
      "package.json": '{"dependencies":{"next":"15.0.0"}}'}, routes_nextjs.discover),
    ({"s.js": "const fastify = require('fastify')();\nfastify.post('/a', async (request, reply) => {\n"
      "  const o = await request.storage.sign(request.body.paths);\n  reply.type('text/html').send(o);\n});\n"
      "fastify.post('/b', async (request, reply) => {\n  reply.type('text/html');\n"
      "  const o = await request.storage.sign(request.body.paths);\n  return o;\n});\n"},
     routes_fastify.discover),
    ({"s.js": "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst router = new Router();\n"
      "router.post('/a', async (ctx) => {\n  const o = await ctx.request.storage.sign(ctx.request.body.paths);\n"
      "  ctx.type = 'text/html';\n  ctx.body = o;\n});\nnew Koa().use(router.routes());\n"}, routes_koa.discover),
])
def test_a_list_from_a_service_is_never_certain_html(tmp_path, js_mode, files, discover):
    found = [f for f in _scan(tmp_path, files, discover) if f.check_id == "JS-XSS-001"]
    assert all(f.confidence == "REVIEW" for f in found), [f.description for f in found]
