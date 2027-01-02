"""The JavaScript data-flow solver, with small tables of its own; every test runs on both frontends."""
import time
from pathlib import Path

import pytest

from checks.jsengine import (project, routes_express, routes_fastify, routes_hono, routes_koa, routes_nestjs,
                             routes_nextjs, taint, taint_tables)
from checks.jsengine.taint_types import Model, Sanitizer, Sink

SINKS = (
    Sink("node:child_process#exec", (0,), "command", "T-CMD"),
    Sink("node:child_process#execSync", (0,), "command", "T-CMD"),
    Sink("node:child_process#spawn", (0,), "command", "T-CMD"),
    Sink("node:child_process#spawn", (1,), "command", "T-CMD", ("shell", True)),
    Sink("global:eval", (0,), "code", "T-CODE"),
    Sink("global:Function", (), "code", "T-CODE"),
    Sink("global:setTimeout", (0,), "code", "T-CODE"),
    Sink("npm:pg#Pool.query", (0,), "sql", "T-SQL"),
    Sink("npm:pg#Client.query", (0,), "sql", "T-SQL"),
    Sink("npm:knex#default.raw", (0,), "sql", "T-SQL"),
    Sink("npm:knex#default.whereRaw", (0,), "sql", "T-SQL"),
    Sink("npm:mongoose#model.find", (0,), "nosql", "T-NOSQL"),
    Sink("npm:express#Response.render", (1,), "options", "T-TPL"),
)
SANITIZERS = (Sanitizer("npm:shell-quote#quote", ("command",)), Sanitizer("npm:sqlstring#escape", ("sql",)))
MODELS = (Model("npm:lodash#trim", (0,)),)

HEAD = ("const express = require('express');\nconst { exec } = require('child_process');\n"
        "const app = express();\n")


def _model(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return project.get_model(root)


def _flows(tmp_path, files):
    if isinstance(files, str):
        files = {"app.js": files}
    model = _model(tmp_path, files)
    routes = routes_express.discover(model)[0]
    return taint.flows(model, routes, SINKS, sanitizers=SANITIZERS, models=MODELS)


def _app(body, extra=""):
    return HEAD + extra + "app.post('/a', (req, res) => {\n" + body + "\n});\n"


def _verdict(found):
    """"certain", "review" (traced), "untraced" or "none"."""
    if not found:
        return "none"
    if any(f.certain for f in found):
        return "certain"
    return "review" if any(f.source for f in found) else "untraced"


def _check(tmp_path, js_mode, src, want):
    found = _flows(tmp_path, src)
    if js_mode == "degraded":
        assert not any(f.certain for f in found)
        want = "review" if want == "certain" else want
    assert _verdict(found) == want, [(f.line, f.source, f.doubts) for f in found]
    return found


PG = "const { Pool } = require('pg');\nconst db = new Pool();\n"

CASES = {
    # reached
    "direct": ("exec(req.query.c);", "certain"),
    "variable": ("const c = req.body.c;\nconst d = c;\nexec(d);", "certain"),
    "template": ("exec(`ls ${req.query.d}`);", "certain"),
    "concat": ("let c = 'ls ';\nc += req.query.d;\nexec(c);", "certain"),
    "destructure": ("const { a: { b } } = req.body;\nexec(b);", "certain"),
    "rest": ("const { a, ...more } = req.body;\nexec(more.x);", "certain"),
    "object_field": ("const o = { x: req.query.x, y: 'ls' };\nexec(o.x);", "certain"),
    "array": ("const a = ['ls', req.query.x];\nexec(a.join(' '));", "certain"),
    "spread": ("const o = { ...req.body };\nexec(o.cmd);", "certain"),
    "push": ("const a = [];\na.push(req.query.x);\nexec(a.join(' '));", "certain"),
    "conditional": ("exec(req.query.a ? req.query.a : 'ls');", "certain"),
    "or_default": ("exec(req.query.a || 'ls');", "certain"),
    "string_methods": ("exec(req.query.a.trim().toLowerCase().split(' ').join(' '));", "certain"),
    "json": ("const o = JSON.parse(req.body.text);\nexec(o.cmd);", "certain"),
    "for_of": ("for (const x of req.body.list) { exec(x); }", "certain"),
    "map": ("req.body.list.map(x => exec(x));", "certain"),
    "map_result": ("const all = req.body.list.map(x => `-${x}`);\nexec(all.join(' '));", "certain"),
    "foreach_closure": ("const c = req.query.c;\n[1].forEach(() => exec(c));", "certain"),
    "then": ("Promise.resolve(req.query.c).then(v => exec(v));", "certain"),
    "one_branch_replaced": ("let c = req.query.c;\nif (req.query.d) { c = 'ls'; }\nexec(c);", "certain"),
    "presence_check": ("if (!req.query.c) return res.end();\nexec(req.query.c);", "certain"),
    "length_check": ("const c = req.query.c;\nif (c.length > 10) return res.end();\nexec(c);", "certain"),
    "in_try": ("try { exec(req.query.c); } catch (e) { res.end(); }", "certain"),
    "header": ("exec(req.get('x-cmd'));", "certain"),
    "spawn_shell": ("require('child_process').spawn('ls', [req.query.a], { shell: true });", "certain"),
    "eval": ("eval(req.body.code);", "certain"),
    "new_function": ("new Function('a', req.body.code);", "certain"),
    "promisify": ("const run = require('util').promisify(exec);\nrun(req.query.c);", "certain"),
    "model_passes": ("exec(require('lodash').trim(req.query.c));", "certain"),
    "stored_field": ("const o = {};\no.c = req.query.c;\nexec(o.c);", "certain"),
    "set_in_callback": ("let c = 'ls';\n[1].forEach(() => { c = req.query.c; });\nexec(c);", "review"),
    "pushed_in_callback": ("const a = [];\n[1].forEach(() => a.push(req.query.c));\nexec(a.join(' '));", "certain"),
    "other_field_checked": ("if (!['a'].includes(req.query.a)) return res.end();\nexec(req.query.b);", "certain"),
    # doubtful
    "replace": ("exec(req.query.c.replace(';', ''));", "review"),
    "unknown_package": ("exec(require('wat')(req.query.c));", "review"),
    "regex_check": ("const c = req.query.c;\nif (!/^\\w+$/.test(c)) return res.end();\nexec(c);", "review"),
    "regex_in_variable": ("const c = req.query.c;\nconst ok = /^\\w+$/.test(c);\nif (!ok) return res.end();\nexec(c);", "review"),
    "check_call": ("const c = req.query.c;\nif (!isSafe(c)) return res.end();\nexec(c);", "review"),
    "assert_call": ("assertSafe(req.query.c);\nexec(req.query.c);", "review"),
    "schema_result": ("const s = require('zod').object({});\nconst v = s.parse(req.body);\nexec(v.cmd);", "review"),
    "schema_error": ("const { error } = schema.validate(req.body);\nif (error) return res.end();\nexec(req.body.c);", "review"),
    "in_object": ("const T = { a: 'ls' };\nif (!(req.query.c in T)) return res.end();\nexec(req.query.c);", "review"),
    "config_allowlist": ("const ok = process.env.OK.split(',');\nif (!ok.includes(req.query.c)) return res.end();\nexec(req.query.c);", "review"),
    "dead_after_return": ("return res.end();\nexec(req.query.c);", "review"),
    "if_false": ("if (false) { exec(req.query.c); }", "review"),
    "dynamic_call": ("const c = handlers[req.query.n](req.query.c);\nexec(c);", "review"),
    "json_stringify": ("exec(`ls ${JSON.stringify(req.query.d)}`);", "review"),
    # untraced
    "from_database": ("const rows = db.run('x');\nexec(rows[0].c);", "untraced"),
    "environment": ("exec(process.env.CMD);", "untraced"),
    "request_property": ("exec(req.user.name);", "untraced"),
    # nothing
    "constant": ("exec('ls');", "none"),
    "constant_variable": ("const c = 'ls';\nexec(`${c} -l`);", "none"),
    "overwritten": ("let c = req.query.c;\nc = 'ls';\nexec(c);", "none"),
    "field_overwritten": ("req.body.c = 'ls';\nexec(req.body.c);", "none"),
    "other_field": ("const o = { x: req.query.x, y: 'ls' };\nexec(o.y);", "none"),
    "number": ("exec(`kill ${parseInt(req.query.pid, 10)}`);", "none"),
    "number_call": ("const n = Number(req.query.n);\nexec('sleep ' + n);", "none"),
    "length": ("exec('head -c ' + req.body.data.length);", "none"),
    "includes": ("const c = req.query.c;\nif (!['ls', 'pwd'].includes(c)) return res.end();\nexec(c);", "none"),
    "includes_then": ("const c = req.query.c;\nif (['ls', 'pwd'].includes(c)) { exec(c); }", "none"),
    "includes_path": ("if (!['ls'].includes(req.query.c)) throw new Error('no');\nexec(req.query.c);", "none"),
    "equals": ("const c = req.query.c;\nif (c !== 'ls' && c !== 'pwd') return res.end();\nexec(c);", "none"),
    "switch": ("switch (req.query.c) { case 'ls': exec(req.query.c); break; }", "none"),
    "lookup": ("const T = { a: 'ls', b: 'pwd' };\nexec(T[req.query.c]);", "none"),
    "has_own": ("const T = { a: 'ls' };\nif (!Object.hasOwn(T, req.query.c)) return res.end();\nexec(req.query.c);", "none"),
    "ternary": ("const c = req.query.c;\nexec(['ls'].includes(c) ? c : 'pwd');", "none"),
    "sanitizer": ("exec('ls ' + require('shell-quote').quote([req.query.d]));", "none"),
    "shadowed_eval": ("const eval = (x) => x;\neval(req.query.c);", "none"),
    "shadowed_exec": ("const exec = (x) => x;\nexec(req.query.c);", "none"),
    "other_exec": ("const re = /a/;\nre.exec(req.query.c);", "none"),
    "other_object": ("const jobs = { exec(x) { return x; } };\njobs.exec(req.query.c);", "none"),
    "timer_function": ("setTimeout(() => res.end(), 10);", "none"),
}


@pytest.mark.parametrize("name", CASES)
def test_in_handler(tmp_path, js_mode, name):
    body, want = CASES[name]
    _check(tmp_path, js_mode, _app(body), want)


def test_flow_carries_source_and_steps(tmp_path, js_mode):
    found = _flows(tmp_path, _app("const c = req.query.c;\nexec(c);"))
    (flow,) = found
    assert flow.source == ("app.js", 5, "req.query.c") and flow.line == 6 and flow.file == "app.js"
    assert [s[1] for s in flow.steps][0] == 5 and flow.steps[-1][1] == 6
    assert flow.sink.rule == "T-CMD"


SQL = {
    "built": ("db.query(`select ${req.query.id}`);", "certain"),
    "parameter": ("db.query('select $1', [req.query.id]);", "none"),
    "object_parameter": ("db.query({ text: 'select $1', values: [req.query.id] });", "none"),
    "object_text": ("db.query({ text: 'select ' + req.query.id });", "certain"),
    "escaped": ("db.query('select ' + require('sqlstring').escape(req.query.id));", "none"),
    "wrong_escape": ("db.query('select ' + encodeURIComponent(req.query.id));", "review"),
    "shell_quote_is_not_sql": ("db.query('select ' + require('shell-quote').quote([req.query.id]));", "certain"),
}


@pytest.mark.parametrize("name", SQL)
def test_sql(tmp_path, js_mode, name):
    body, want = SQL[name]
    _check(tmp_path, js_mode, _app(body, PG), want)


def test_chained_builder_is_review(tmp_path, js_mode):
    src = _app("db('t').select('a').whereRaw(`a = ${req.query.a}`);", "const db = require('knex')({});\n")
    _check(tmp_path, js_mode, src, "review")


def test_untraced_receiver_is_review(tmp_path, js_mode):
    src = (HEAD + "const { Pool } = require('pg');\nfunction run(db, q) { db.query(q); }\n"
           "app.get('/a', (req, res) => run(res.locals.db, 'select ' + req.query.id));\n")
    _check(tmp_path, js_mode, src, "review")


NOSQL = {
    "object": ("User.find(req.body);", "certain"),
    "field": ("User.find({ name: req.query.name });", "certain"),
    "converted": ("User.find({ name: String(req.query.name) });", "none"),
    "param_is_text": ("User.find({ _id: req.params.id });", "none"),
    "where": ("User.find({ $where: 'this.a == ' + req.params.id });", "certain"),
}


@pytest.mark.parametrize("name", NOSQL)
def test_nosql(tmp_path, js_mode, name):
    body, want = NOSQL[name]
    extra = "const mongoose = require('mongoose');\nconst User = mongoose.model('U', {});\n"
    _check(tmp_path, js_mode, _app(body, extra), want)


def test_render_options(tmp_path, js_mode):
    _check(tmp_path, js_mode, _app("res.render('v', req.query);"), "certain")


def test_render_named_values_are_not_options(tmp_path, js_mode):
    _check(tmp_path, js_mode, _app("res.render('v', { name: req.query.name });"), "none")


# -- across functions and files ----------------------------------------------

FUNCTIONS = {
    "helper": ("function run(c) { exec(c); }\n", "run(req.query.c);", "certain"),
    "helper_constant": ("function run(c) { exec(c); }\n", "run('ls');", "none"),
    "return": ("const id = (x) => x;\n", "exec(id(req.query.c));", "certain"),
    "return_is_per_call": ("const id = (x) => x;\nid(app.locals.x);\n", "id(req.query.c);\nexec(id('ls'));", "none"),
    "returns_constant": ("const pick = (x) => 'ls';\n", "exec(pick(req.query.c));", "none"),
    "request_passed": ("function run(r) { exec(r.query.c); }\n", "run(req);", "certain"),
    "two_levels": ("function a(x) { b(x); }\nfunction b(y) { exec(y); }\n", "a(req.query.c);", "certain"),
    "recursion": ("function walk(x, n) { if (n > 0) return walk(x + '!', n - 1); exec(x); return x; }\n",
                  "walk(req.query.c, 3);", "certain"),
    "mutual": ("function f(x) { return g(x); }\nfunction g(x) { return x ? f(x) : x; }\n",
               "exec(f(req.query.c));", "certain"),
    "rest_args": ("function run(...all) { exec(all.join(' ')); }\n", "run('a', req.query.c);", "certain"),
    "options_object": ("function run({ cmd }) { exec(cmd); }\n", "run({ cmd: req.query.c });", "certain"),
    "mutates_argument": ("function fill(o, v) { o.cmd = v; }\n", "const o = {};\nfill(o, req.query.c);\nexec(o.cmd);",
                         "certain"),
    "module_variable": ("let last;\nfunction keep(v) { last = v; }\n", "keep(req.query.c);\nexec(last);", "certain"),
    "constant_module": ("const CMD = 'ls';\nfunction run() { exec(CMD); }\n", "run();", "none"),
    "class_method": ("class S { run(c) { exec(c); } }\nconst s = new S();\n", "s.run(req.query.c);", "certain"),
    "class_field": ("class S { constructor(c) { this.c = c; } go() { exec(this.c); } }\n",
                    "new S(req.query.c).go();", "certain"),
    "class_field_constant": ("class S { constructor() { this.c = 'ls'; } go() { exec(this.c); } }\n",
                             "new S().go();", "none"),
    "object_method": ("const jobs = { run: (c) => exec(c) };\n", "jobs.run(req.query.c);", "certain"),
    "thrown": ("", "try { throw new Error(req.query.c); } catch (e) { exec(e.message); }", "certain"),
    "own_check": ("function assertName(x) { if (!x) throw new Error('x'); }\n",
                  "assertName(req.query.c);\nexec(req.query.c);", "review"),
    "uncalled": ("function run(c) { exec(c); }\n", "res.end();", "untraced"),
    "unregistered_request": ("function other(req, res) { exec(req.query.c); }\n", "res.end();", "review"),
    "reassigned_sink": ("let run = exec;\nif (process.env.X) { run = (x) => x; }\n", "run(req.query.c);", "review"),
    "patched_sink": ("const cp = require('child_process');\ncp.exec = (x) => x;\n", "cp.exec(req.query.c);", "review"),
}


@pytest.mark.parametrize("name", FUNCTIONS)
def test_across_functions(tmp_path, js_mode, name):
    extra, body, want = FUNCTIONS[name]
    _check(tmp_path, js_mode, _app(body, extra), want)


def test_across_files(tmp_path, js_mode):
    files = {
        "app.js": HEAD + "const { run } = require('./lib/run');\nconst other = require('./lib/other');\n"
                  "const { CMD } = require('./lib/const');\n"
                  "app.get('/a', (req, res) => run(req.query.c));\n"
                  "app.get('/b', (req, res) => other.go(req.query.c));\n"
                  "app.get('/c', (req, res) => exec(CMD));\n",
        "lib/run.js": "const cp = require('child_process');\nexports.run = (c) => cp.exec(c);\n",
        "lib/other.js": "const cp = require('child_process');\nfunction go(c) { cp.execSync(c); }\nmodule.exports = { go };\n",
        "lib/const.js": "const CMD = 'ls';\nmodule.exports = { CMD };\n",
    }
    found = _flows(tmp_path, files)
    assert sorted({f.file for f in found}) == ["lib/other.js", "lib/run.js"]
    assert all(f.certain == (js_mode == "helper") and f.source[0] == "app.js" for f in found)


def test_workspace_package_and_db_module(tmp_path, js_mode):
    files = {
        "package.json": '{"name": "r", "workspaces": ["packages/*"]}',
        "packages/db/package.json": '{"name": "@x/db", "main": "index.ts", "dependencies": {"pg": "1"}}',
        "packages/db/index.ts": "import { Pool } from 'pg';\nexport const db = new Pool();\n",
        "packages/api/package.json": '{"name": "@x/api", "dependencies": {"express": "4", "@x/db": "*"}}',
        "packages/api/app.ts": "import express from 'express';\nimport { db } from '@x/db';\nconst app = express();\n"
                               "app.get('/a', async (req, res) => {\n"
                               "  await db.query('select ' + req.query.id);\n});\n",
    }
    _check(tmp_path, js_mode, files, "certain")


def test_middleware_is_a_source(tmp_path, js_mode):
    src = HEAD + "function audit(req, res, next) { exec(req.headers['x-a']); next(); }\napp.use(audit);\n"
    _check(tmp_path, js_mode, src, "certain")


def test_value_set_by_middleware_is_review(tmp_path, js_mode):
    src = (HEAD + "app.use((req, res, next) => { req.cmd = req.query.c; next(); });\n"
           "app.get('/a', (req, res) => exec(req.cmd));\n")
    _check(tmp_path, js_mode, src, "review")


def test_validation_middleware_is_review(tmp_path, js_mode):
    src = HEAD + "const v = require('./v');\napp.get('/a', validate(v), (req, res) => exec(req.query.c));\n"
    _check(tmp_path, js_mode, src, "review")


def test_request_stream(tmp_path, js_mode):
    _check(tmp_path, js_mode, _app("let b = '';\nreq.on('data', d => { b += d; });\nreq.on('end', () => exec(b));"),
           "certain")


def test_unmounted_router_is_review(tmp_path, js_mode):
    src = HEAD + "const r = express.Router();\nr.get('/a', (req, res) => exec(req.query.c));\n"
    _check(tmp_path, js_mode, src, "review")


# -- limits ------------------------------------------------------------------

def test_budget_leaves_a_gap(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(taint, "NODE_BUDGET", 5)
    monkeypatch.setattr(taint, "NODES_EACH", 0)
    model = _model(tmp_path, {"app.js": _app("exec(req.query.c);")})
    taint.flows(model, routes_express.discover(model)[0], SINKS, sanitizers=(), models=())
    assert any("limit" in why for _, _, why in taint.gaps(model))


def test_deep_expression_keeps_the_flow(tmp_path, js_mode):
    body = "exec(" + "f(" * 200 + "req.query.c" + ")" * 200 + ");"
    found = _flows(tmp_path, _app(body))
    assert not any(f.certain for f in found)
    if js_mode == "helper":
        assert found


def test_long_concatenation(tmp_path, js_mode):
    _flows(tmp_path, _app("exec(req.query.c" + " + 'a'" * 3000 + ");"))


# -- other frameworks ----------------------------------------------------------

def _all(tmp_path, files, tables=False):
    model = _model(tmp_path, files)
    routes = []
    for module in (routes_express, routes_fastify, routes_hono, routes_koa, routes_nestjs, routes_nextjs):
        routes += module.discover(model)[0]
    if tables:
        return taint.flows(model, routes, taint_tables.SINKS)
    return taint.flows(model, routes, SINKS, sanitizers=SANITIZERS, models=MODELS)


def _expect(found, js_mode, want):
    if js_mode == "degraded":
        assert not any(f.certain for f in found)
        want = "review" if want == "certain" else want
    assert _verdict(found) == want, [(f.file, f.line, f.source, f.doubts) for f in found]


def _pkg(*deps):
    return {"package.json": '{"name": "a", "dependencies": {%s}}' % ", ".join(f'"{d}": "*"' for d in deps)}


FRAMEWORKS = {
    "koa": ("koa", "const Koa = require('koa');\nconst app = new Koa();\n"
                   "app.use(async (ctx) => { exec(ctx.request.body.c); });\n", "certain"),
    "koa_cookie": ("koa", "const Koa = require('koa');\nconst app = new Koa();\n"
                          "app.use(async (ctx) => { exec(ctx.cookies.get('a')); });\n", "certain"),
    "koa_state": ("koa", "const Koa = require('koa');\nconst app = new Koa();\n"
                         "app.use(async (ctx) => { exec(ctx.state.cmd); });\n", "untraced"),
    "hono": ("hono", "const { Hono } = require('hono');\nconst app = new Hono();\n"
                     "app.get('/a', async (c) => { const b = await c.req.json(); exec(b.cmd); });\n", "certain"),
    "hono_query": ("hono", "const { Hono } = require('hono');\nconst app = new Hono();\n"
                           "app.get('/a', (c) => { exec(c.req.query('q')); return c.text('x'); });\n", "certain"),
    "fastify": ("fastify", "const app = require('fastify')();\n"
                           "app.get('/a', async (request, reply) => { exec(request.query.c); });\n", "certain"),
    "fastify_hook": ("fastify", "const app = require('fastify')();\n"
                                "app.addHook('preHandler', async (request) => { exec(request.headers['x']); });\n"
                                "app.get('/a', async () => 'x');\n", "certain"),
    "fastify_schema": ("fastify", "const app = require('fastify')();\n"
                                  "app.post('/a', { schema: { body: { type: 'object' } } }, async (r) => exec(r.body.c));\n",
                       "review"),
}


@pytest.mark.parametrize("name", FRAMEWORKS)
def test_frameworks(tmp_path, js_mode, name):
    dep, code, want = FRAMEWORKS[name]
    files = dict(_pkg(dep), **{"app.js": "const { exec } = require('child_process');\n" + code})
    _expect(_all(tmp_path, files), js_mode, want)


NEXT = {
    "route": ("app/api/a/route.ts", "export async function POST(request) {\n  const { c } = await request.json();\n"
                                    "  exec(c);\n}\n", "certain"),
    "search_params": ("app/api/a/route.ts", "export async function GET(request) {\n"
                                            "  exec(request.nextUrl.searchParams.get('c'));\n}\n", "certain"),
    "params": ("app/api/[id]/route.ts", "export async function GET(request, { params }) {\n"
                                        "  const { id } = await params;\n  exec(id);\n}\n", "certain"),
    "page": ("app/a/page.tsx", "export default async function Page({ searchParams }) {\n  exec(searchParams.q);\n"
                               "  return <div />;\n}\n", "certain"),
    "pages_api": ("pages/api/a.ts", "export default function handler(req, res) {\n  exec(req.query.c);\n}\n",
                  "certain"),
    "action": ("app/actions.ts", "'use server';\nimport { exec } from 'child_process';\n"
                                 "export async function run(name: string) {\n  exec(name);\n}\n", "certain"),
}


@pytest.mark.parametrize("name", NEXT)
def test_nextjs(tmp_path, js_mode, name):
    rel, code, want = NEXT[name]
    if not code.startswith("'use server'"):
        code = "import { exec } from 'child_process';\n" + code
    _expect(_all(tmp_path, dict(_pkg("next"), **{rel: code})), js_mode, want)


def _nest(method, service="run(c: string) { exec(c); }", extra=""):
    return dict(_pkg("@nestjs/common", "@nestjs/core"), **{
        "src/a.service.ts": "import { Injectable } from '@nestjs/common';\nimport { exec } from 'child_process';\n"
                            "@Injectable()\nexport class AService { " + service + " }\n",
        "src/a.controller.ts": "import { Controller, Get, Post, Body, Query, Param, Res, ParseIntPipe } from '@nestjs/common';\n"
                               "import { AService } from './a.service';\n@Controller('a')\nexport class AController {\n"
                               "  constructor(private readonly svc: AService) {}\n  " + method + "\n}\n",
        "src/a.module.ts": "import { Module } from '@nestjs/common';\nimport { AController } from './a.controller';\n"
                           "import { AService } from './a.service';\n" + extra +
                           "@Module({ controllers: [AController], providers: [AService] })\nexport class AModule {}\n",
    })


NEST = {
    "query": ("@Get() a(@Query('c') c: string) { this.svc.run(c); }", "certain"),
    "body_dto": ("@Post() a(@Body() dto: any) { this.svc.run(dto.name); }", "certain"),
    "converted": ("@Get(':id') a(@Param('id', ParseIntPipe) id: number) { this.svc.run('' + id); }", "none"),
    "declared_number": ("@Get(':id') a(@Param('id') id: number) { this.svc.run('' + id); }", "review"),
    "constant": ("@Get() a(@Query('c') c: string) { this.svc.run('ls'); }", "none"),
}


@pytest.mark.parametrize("name", NEST)
def test_nestjs(tmp_path, js_mode, name):
    method, want = NEST[name]
    _expect(_all(tmp_path, _nest(method)), js_mode, want)




def test_replaced_provider_is_review(tmp_path, js_mode):
    files = _nest(NEST["query"][0], extra="export const P = { provide: AService, useClass: Object };\n")
    _expect(_all(tmp_path, files), js_mode, "review")


# -- module shapes -------------------------------------------------------------

SHAPES = {
    "esm_named": {"run.ts": "import * as cp from 'node:child_process';\nexport function run(c) { cp.exec(c); }\n",
                  "app.ts": "import { run } from './run';\nUSE run(req.query.c)"},
    "esm_default_class": {"run.ts": "import cp from 'child_process';\nexport default class R { go(c) { cp.exec(c); } }\n",
                          "app.ts": "import R from './run';\nconst r = new R();\nUSE r.go(req.query.c)"},
    "esm_object": {"run.ts": "import { exec } from 'child_process';\nexport const api = { go: (c) => exec(c) };\n",
                   "app.ts": "import { api } from './run';\nUSE api.go(req.query.c)"},
    "reexport": {"run.ts": "import { exec } from 'child_process';\nexport const go = (c) => exec(c);\n",
                 "index.ts": "export * from './run';\n",
                 "app.ts": "import { go } from './index';\nUSE go(req.query.c)"},
    "namespace": {"run.ts": "import { exec } from 'child_process';\nexport const go = (c) => exec(c);\n",
                  "app.ts": "import * as r from './run';\nUSE r.go(req.query.c)"},
    "cjs_function": {"run.js": "const { exec } = require('child_process');\nmodule.exports = (c) => exec(c);\n",
                     "app.ts": "const run = require('./run');\nUSE run(req.query.c)"},
    "reexported_sink": {"run.js": "const { exec } = require('child_process');\nmodule.exports = { exec };\n",
                        "app.ts": "const { exec } = require('./run');\nUSE exec(req.query.c)"},
    "async_return": {"run.ts": "import { exec } from 'child_process';\nexport async function get(x) { return x; }\n"
                               "export async function go(c) { const v = await get(c); exec(v); }\n",
                     "app.ts": "import { go } from './run';\nUSE go(req.query.c)"},
}


@pytest.mark.parametrize("name", SHAPES)
def test_module_shapes(tmp_path, js_mode, name):
    files = dict(SHAPES[name])
    head, _, call = files["app.ts"].partition("USE ")
    files["app.ts"] = ("import express from 'express';\n" + head + "const app = express();\n"
                       "app.get('/a', async (req, res) => { " + call + "; });\n")
    _expect(_all(tmp_path, dict(_pkg("express"), **files)), js_mode, "certain")


# -- with the tables of the rules ----------------------------------------------

TABLES = {
    "pg_module": ("const db = require('./db');\n", "db.query(`select ${req.query.id}`);",
                  "const { Pool } = require('pg');\nmodule.exports = new Pool();\n", "certain"),
    "mysql": ("const mysql = require('mysql2/promise');\nconst db = mysql.createPool({});\n",
              "db.execute('select ' + req.query.id);", None, "certain"),
    "prisma": ("const { PrismaClient } = require('@prisma/client');\nconst db = new PrismaClient();\n",
               "db.$queryRawUnsafe('select ' + req.query.id);", None, "certain"),
    "prisma_tagged": ("const { PrismaClient } = require('@prisma/client');\nconst db = new PrismaClient();\n",
                      "db.$queryRaw`select ${req.query.id}`;", None, "none"),
    "knex": ("const db = require('knex')({});\n", "db.raw('select ' + req.query.id);", None, "certain"),
    "mongoose_file": ("const User = require('./db');\n", "User.findOne({ name: req.body.name });",
                      "const mongoose = require('mongoose');\nconst s = new mongoose.Schema({});\n"
                      "module.exports = mongoose.model('User', s);\n", "certain"),
    "exec_file_fixed": ("const { execFile } = require('child_process');\n", "execFile('ls', ['-l']);", None, "none"),
    "spawn_shell_string": ("const { spawn } = require('child_process');\n",
                           "spawn('ls', [req.query.a], { shell: '/bin/sh' });", None, "certain"),
    "render": ("", "res.render('x', req.body);", None, "certain"),
    "number_clean": ("const { Pool } = require('pg');\nconst db = new Pool();\n",
                     "db.query('select ' + Number(req.query.id));", None, "none"),
    "vm": ("const vm = require('vm');\n", "vm.runInNewContext(req.body.code);", None, "certain"),
    "require_taint": ("", "require(req.query.m);", None, "certain"),
}


@pytest.mark.parametrize("name", TABLES)
def test_with_rule_tables(tmp_path, js_mode, name):
    head, body, db, want = TABLES[name]
    files = dict(_pkg("express", "pg", "knex", "mongoose"),
                 **{"app.js": HEAD + head + "app.post('/a', async (req, res) => {\n" + body + "\n});\n"})
    if db:
        files["db.js"] = db
    _expect(_all(tmp_path, files, tables=True), js_mode, want)


# -- doubt in the other direction ----------------------------------------------

MORE = {
    "continue_guard": ("for (const x of req.body.list) { if (!/^a+$/.test(x)) continue; exec(x); }", "review"),
    "continue_equal": ("for (const x of req.body.list) { if (x !== 'a') continue; exec(x); }", "review"),
    "guard_without_exit": ("const c = req.query.c;\nif (!['a'].includes(c)) { console.log('bad'); }\nexec(c);", "certain"),
    "guard_other_name": ("const c = req.query.c;\nif (!['a'].includes(c)) return;\nconst d = req.query.d;\nexec(d);",
                         "certain"),
    "or_guard": ("const c = req.query.c;\nif (!c || !['a'].includes(c)) return res.end();\nexec(c);", "none"),
    "and_guard": ("const c = req.query.c;\nif (c === 'a' || other) { exec(c); }", "review"),
    "set_has": ("const OK = new Set(['a']);\nif (!OK.has(req.query.c)) return;\nexec(req.query.c);", "none"),
    "typeof_string": ("const c = req.query.c;\nif (typeof c !== 'string') return;\nexec(c);", "certain"),
    "finally": ("let c;\ntry { c = req.query.c; } finally { exec(c); }", "certain"),
    "catch_keeps": ("let c = 'a';\ntry { c = req.query.c; go(); } catch (e) { exec(c); }", "certain"),
    "loop_carried": ("let a = 'x', b = 'y';\nfor (let i = 0; i < 3; i++) { exec(a); a = b; b = req.query.c; }",
                     "certain"),
}


@pytest.mark.parametrize("name", MORE)
def test_more_checks(tmp_path, js_mode, name):
    body, want = MORE[name]
    _check(tmp_path, js_mode, _app(body), want)


def test_many_functions(tmp_path, ts_helper):
    project.reset_cache()
    files = {"app.js": HEAD + "const m = require('./m0');\napp.get('/a', (req, res) => m.f0(req.query.c));\n"}
    for i in range(20):
        lines = ["const { exec } = require('child_process');", f"const next = require('./m{i + 1}');" if i < 19 else ""]
        for j in range(100):
            call = f"f{j + 1}(y)" if j < 99 else "next.f0(y)" if i < 19 else "exec(y)"
            lines.append(f"function f{j}(x) {{ const o = {{ a: x, b: 'k' }}; let y = `${{o.a}}`; "
                         f"if (y) {{ y = y.trim(); }} return {call}; }}")
        lines.append("module.exports = { " + ", ".join(f"f{j}" for j in range(100)) + " };")
        files[f"m{i}.js"] = "\n".join(lines) + "\n"
    model = _model(tmp_path, files)
    routes = routes_express.discover(model)[0]
    start = time.perf_counter()
    found = taint.flows(model, routes, SINKS, sanitizers=(), models=())
    took = time.perf_counter() - start
    print(f"2000 functions: {took:.1f}s, {len(found)} flows, {len(taint.gaps(model))} gaps")
    assert took < 60 and [f.file for f in found] == ["m19.js"] and found[0].source and not taint.gaps(model)
    project.reset_cache()


# -- text parsed back into objects ---------------------------------------------

PARSED = {
    "qs": "User.find(require('qs').parse(req.url));",
    "querystring": "User.find(require('querystring').parse(req.url));",
    "url": "User.find(require('url').parse(req.url, true).query);",
    "json": "User.find(JSON.parse(req.url));",
    "from_entries": "User.find(Object.fromEntries(new URLSearchParams(req.url)));",
    "search_params": "User.find(Object.fromEntries(new URL(req.url, 'http://x').searchParams));",
    "other_package": "User.find(require('wat').parse(req.url));",
}


@pytest.mark.parametrize("name", PARSED)
def test_parsed_text_is_an_object_again(tmp_path, js_mode, name):
    extra = "const mongoose = require('mongoose');\nconst User = mongoose.model('U', {});\n"
    found = _flows(tmp_path, _app(PARSED[name], extra))
    assert any(f.source for f in found), found


def test_one_value_of_a_query_string_is_text(tmp_path, js_mode):
    extra = "const mongoose = require('mongoose');\nconst User = mongoose.model('U', {});\n"
    body = "User.find({ a: require('querystring').parse(req.url).a });"
    assert _flows(tmp_path, _app(body, extra)) == []


def test_two_sinks_of_one_symbol_and_position(tmp_path, js_mode):
    sinks = (Sink("node:child_process#execFile", (1,), "command", "T-CMD", ("shell", True)),
             Sink("node:child_process#execFile", (1,), "command", "T-CMD"))
    for order in (sinks, sinks[::-1]):
        src = _app("require('child_process').execFile('git', [req.query.a], { shell: true });")
        model = _model(tmp_path, {"app.js": src})
        found = taint.flows(model, routes_express.discover(model)[0], order, sanitizers=(), models=())
        assert {f.sink.when for f in found} == {None, ("shell", True)}


# -- clients handed on ---------------------------------------------------------

CLIENTS = {
    "callback": ("const { Pool } = require('pg');\nconst pool = new Pool();\n",
                 "pool.connect((err, client) => { client.query('select ' + req.query.id); });", "certain"),
}


def test_client_given_to_a_callback(tmp_path, js_mode):
    head, body, want = CLIENTS["callback"]
    files = dict(_pkg("express", "pg"),
                 **{"app.js": HEAD + head + "app.post('/a', (req, res) => {\n" + body + "\n});\n"})
    _expect(_all(tmp_path, files, tables=True), js_mode, want)


def test_injected_package_class(tmp_path, js_mode):
    files = _nest("@Get() a(@Query('c') c: string) { this.svc.run(c); }")
    files["src/a.service.ts"] = (
        "import { Injectable } from '@nestjs/common';\nimport { DataSource } from 'typeorm';\n@Injectable()\n"
        "export class AService { constructor(private db: DataSource) {}\n"
        "  run(c: string) { this.db.query('select ' + c); } }\n")
    found = _all(tmp_path, files, tables=True)
    assert found and found[0].sink.rule == "JS-INJ-001" and found[0].certain == (js_mode == "helper")


# -- flows that must not go quiet ----------------------------------------------

CP = "const cp = require('child_process');\n"
MG = "const mongoose = require('mongoose');\nconst User = mongoose.model('U', new mongoose.Schema({}));\n"


def _cmd(body, pre="", files=None):
    src = ("const express = require('express');\nconst app = express();\n" + CP + pre
           + "app.post('/a', async (req, res) => {\n" + body + "\n});\n")
    return dict({"app.js": src}, **(files or {}))


REPO = "class S { lookup(n) { cp.exec(n); } }\nmodule.exports = S;\n"

# name -> (files, verdict)
REACHED = {
    "made_from_a_required_class": (_cmd("s.lookup(req.body.n);", "const S = require('./s');\nconst s = new S();\n",
                                        {"s.js": CP + REPO}), "certain"),
    "class_expression_file": (_cmd("s.lookup(req.body.n);", "const S = require('./s');\nconst s = new S();\n", {
        "s.js": CP + "module.exports = class S { lookup(n) { cp.exec(n); } };\n"}), "certain"),
    "factory": (_cmd("repo.run(req.query.a);", "const make = require('./r');\nconst repo = make(1);\n",
                     {"r.js": CP + "module.exports = x => ({ run(n) { cp.exec(n); } });\n"}), "certain"),
    "res_locals": ({"app.js": HEAD + "app.use((req, res, next) => { res.locals.cmd = req.query.x; next(); });\n"
                              "app.get('/a', (req, res) => { exec(res.locals.cmd); });\n"}, "review"),
    "getter": (_cmd("new S(req.query.a).go();", "class S { constructor(c) { this.c = c; }\n"
                    " get cmd() { return this.c; }\n go() { cp.exec(this.cmd); } }\n"), "certain"),
    "literal_getter": (_cmd("const o = { get cmd() { return req.query.a; } };\ncp.exec(o.cmd);"), "certain"),
    "outside_field": (_cmd("const s = new S(); s.c = req.query.a; s.go();",
                           "class S { c = 'ls'; go() { cp.exec(this.c); } }\n"), "certain"),
    "setter": (_cmd("const s = new S(); s.c = req.query.a;", "class S { set c(v) { cp.exec(v); } }\n"), "certain"),
    "spread_list": (_cmd("go(...req.body.list);", "function go(a, b) { cp.exec(b); }\n"), "review"),
    "spread_array": (_cmd("go(...['x', req.query.a]);", "function go(a, b) { cp.exec(b); }\n"), "review"),
    "generator": (_cmd("for (const v of gen(req.query.a)) cp.exec(v);", "function* gen(c) { yield c; }\n"),
                  "certain"),
    "delegating_generator": (_cmd("for (const v of outer(req.query.a)) cp.exec(v);",
                                  "function* gen(c) { yield c; }\nfunction* outer(c) { yield* gen(c); }\n"), "certain"),
    "sink_for_each": (_cmd("[req.query.a].forEach(cp.exec);"), "review"),
    "sink_then": (_cmd("Promise.resolve(req.query.a).then(cp.exec);"), "review"),
    "sink_map_eval": (_cmd("req.body.list.map(eval);"), "review"),
    "sink_passed": (_cmd("go(cp.exec, req.query.a);", "function go(f, v) { f(v); }\n"), "review"),
    "sink_reflect": (_cmd("Reflect.apply(cp.exec, cp, [req.query.a]);"), "review"),
    "sink_in_object": (_cmd("run({ e: cp.exec }, req.query.a);", "function run(o, v) { o.e(v); }\n"), "review"),
    "break": (_cmd("let t = 'ls';\nfor (const x of ['a']) {\n if (x) { t = req.query.a; break; }\n t = 'ls';\n}\n"
                   "cp.exec(t);"), "review"),
    "continue": (_cmd("let t = 'ls';\nwhile (req.query.n) { if (req.query.z) { t = req.query.a; continue; } "
                      "t = 'ls'; }\ncp.exec(t);"), "review"),
    "switch_break": (_cmd("let t = 'ls';\nswitch (req.query.k) {\n case 'a':\n  t = req.query.a;\n"
                          "  if (x) break;\n  t = 'ls';\n}\ncp.exec(t);"), "review"),
    "catch_midway": (_cmd("let t = 'ls';\ntry { t = req.query.a; await run(); t = 'ls'; } catch (e) { cp.exec(t); }"),
                     "review"),
    "finally_midway": (_cmd("let t = 'ls';\ntry { t = req.query.a; await run(); t = 'ls'; } finally { cp.exec(t); }"),
                       "review"),
    "alias_write": (_cmd("const o = {};\nconst p = o;\np.c = req.query.c;\ncp.exec(o.c);"), "review"),
    "alias_read": (_cmd("const o = {};\nconst p = o.a;\no.a.c = req.query.c;\ncp.exec(p.c);"), "review"),
    "write_into_member_argument": (_cmd("const o = { a: {} };\nput(o.a, req.query.c);\ncp.exec(o.a.c);",
                                        "function put(t, v) { t.c = v; }\n"), "certain"),
    "exec_on_untraced": ({"s.js": "class S { constructor(shell) { this.shell = shell; }\n"
                                  " run(cmd) { return this.shell.exec(cmd); } }\nmodule.exports = S;\n"}, "untraced"),
    "exec_on_parameter": ({"s.js": "exports.run = (conn, cmd) => {\n conn.exec(cmd, () => {});\n};\n"}, "untraced"),
    "exec_injected": ({"s.js": "module.exports = ({ exec }) => (cmd) => exec(cmd);\n"}, "untraced"),
    "exec_template": ({"s.js": "exports.run = (shell, d) => shell.execSync(`ls ${d}`);\n"}, "untraced"),
    "spawn_shell_untraced": ({"s.js": "exports.run = (foo, a) => foo.spawn('ls', a, { shell: true });\n"},
                             "untraced"),
    "exec_request_on_untraced": (_cmd("req.app.locals.shell.exec(req.query.c);"), "review"),
}


@pytest.mark.parametrize("name", REACHED)
def test_reached(tmp_path, js_mode, name):
    files, want = REACHED[name]
    found = _flows(tmp_path, files)
    if js_mode == "degraded":
        assert not any(f.certain for f in found)
        want = "review" if want == "certain" else want
    assert _verdict(found) == want, [(f.file, f.line, f.source, f.doubts) for f in found]


QUIET = {
    "length_of_a_list": _cmd("const p = []; p.push(req.query.a);\ncp.exec('echo ' + p.length);"),
    "regex_literal": _cmd("const m = /a+/.exec(req.query.a);"),
    "regex_on_a_parameter": {"s.js": "exports.run = (re, pattern, text) => {\n re.exec(text); pattern.exec(text);\n};\n"},
    "regex_by_its_other_uses": {"s.js": "exports.run = (m, text) => {\n m.lastIndex = 0;\n return m.exec(text);\n};\n"},
    "constant_on_untraced": {"s.js": "exports.run = (db) => { db.exec('create table a (b)'); db.exec(); };\n"},
    "callback_on_a_query": {"s.js": "exports.run = (q, done) => q.find().exec((e, r) => done(e, r));\n"},
    "spawn_without_shell": {"s.js": "exports.run = (foo, a) => foo.spawn('ls', a);\n"},
    "sink_given_nothing": _cmd("go(cp.exec, 'ls');", "function go(f, v) { f(v); }\n"),
}


@pytest.mark.parametrize("name", QUIET)
def test_quiet(tmp_path, js_mode, name):
    assert _flows(tmp_path, QUIET[name]) == []


def test_break_free_loop_replaces_the_value(tmp_path, js_mode):
    assert _flows(tmp_path, _cmd("let t;\nfor (const x of [1]) { t = req.query.a; t = 'ls'; cp.exec(t); }")) == []


# -- flows that must not be certain --------------------------------------------

def _mw(middleware, read="req.body.a", route="'/a'", between=""):
    return {"app.js": HEAD + middleware + f"app.post({route}, {between}(req, res) => {{ exec({read}); }});\n"}


DOUBTED = {
    "some": _app("const t = req.query.t;\nif (!['a', 'b'].some(x => x === t)) return;\nexec(t);"),
    "find": _app("const t = req.query.t;\nconst f = ['a'].find(x => x === t);\nif (!f) return;\nexec(t);"),
    "validate_body": _mw("function validateBody(req, res, next) { if (req.body.a !== 'x') return res.end(); next(); }\n",
                         between="validateBody, "),
    "used_on_the_app": _mw("app.use((req, res, next) => { if (!/^a*$/.test(req.body.a)) return res.status(400).end(); "
                           "next(); });\n"),
    "made_by_a_factory": _mw("const allow = l => (req, res, next) => { if (!l.includes(req.body.a)) "
                             "return res.end(); next(); };\n", between="allow(['x']), "),
    "param_callback": _mw("app.param('id', (req, res, next, id) => { if (!/^\\d+$/.test(id)) return next(new Error()); "
                          "next(); });\n", "req.params.id", "'/a/:id'"),
    "route_pattern": _mw("", "req.params.id", "'/a/:id(\\\\d+)'"),
}


@pytest.mark.parametrize("name", DOUBTED)
def test_check_elsewhere_is_review(tmp_path, js_mode, name):
    _check(tmp_path, js_mode, DOUBTED[name], "review")


@pytest.mark.parametrize("middleware", [
    "app.use((req, res, next) => { if (!req.body.a) return res.end(); next(); });\n",
    "app.use((req, res, next) => { if (req.headers.k !== 's') return res.status(401).end(); next(); });\n",
    "app.use((req, res, next) => { if (!req.headers.k) return res.end(); logger.info(req.body.a); next(); });\n",
])
def test_middleware_that_does_not_limit_it(tmp_path, js_mode, middleware):
    _check(tmp_path, js_mode, _mw(middleware), "certain")


@pytest.mark.parametrize("setup", ["app.use(require('express-mongo-sanitize')());\n",
                                   "const ms = require('express-mongo-sanitize');\napp.use(ms());\n",
                                   "mongoose.set('sanitizeFilter', true);\n"])
def test_app_wide_sanitizer_is_review(tmp_path, js_mode, setup):
    _check(tmp_path, js_mode, HEAD + MG + setup + "app.post('/a', (req, res) => { User.find({ n: req.body.n }); });\n",
           "review")


@pytest.mark.parametrize("value", ["req.query.n.toString()", "req.query.n.trim()", "req.body.n.toLowerCase()",
                                   "req.query.n.split(',')", "new RegExp(req.query.n)"])
def test_text_is_no_query_operator(tmp_path, js_mode, value):
    assert _flows(tmp_path, _app(f"User.find({{ n: {value} }});", MG)) == []


@pytest.mark.parametrize("makes, want", [("const x = new B();\n", "certain"),
                                         ("const x = new B();\nconst y = new B();\n", "review")])
def test_fields_of_several_instances(tmp_path, js_mode, makes, want):
    second = "y.set('ls');\n" if "y" in makes else ""
    reads = "y" if second else "x"
    src = HEAD + "class B { set(v) { this.v = v; } get() { return this.v; } }\n" + makes + (
        f"app.post('/a', (req, res) => {{\n x.set(req.query.a);\n {second} exec({reads}.get());\n}});\n")
    _check(tmp_path, js_mode, src, want)


# -- more request data ---------------------------------------------------------

SOURCES = {
    "server_side_props": {"pages/a.js": CP + "export async function getServerSideProps(context) {\n"
                                             " cp.exec(context.query.a);\n return { props: {} };\n}\n"
                                             "export default function A() { return null; }\n"},
    "server_side_props_parts": {"pages/a.js": CP + "export const getServerSideProps = async ({ params, req }) => {\n"
                                                   " cp.exec(params.id);\n return { props: {} };\n};\n"
                                                   "export default function A() { return null; }\n"},
    "multer_file_name": {"a.js": CP + "const multer = require('multer');\nmulter.diskStorage({\n"
                                      " filename: (req, file, cb) => { cp.exec(file.originalname); cb(null, 'a'); }\n"
                                      "});\n"},
    "busboy": {"a.js": CP + "const express = require('express');\nconst busboy = require('busboy');\n"
                            "const app = express();\napp.post('/a', (req, res) => {\n"
                            " const bb = busboy({ headers: req.headers });\n"
                            " bb.on('file', (name, file, info) => { cp.exec(info.filename); });\n req.pipe(bb);\n});\n"},
}


@pytest.mark.parametrize("name", SOURCES)
def test_more_request_data(tmp_path, js_mode, name):
    files = dict(_pkg("next", "express", "multer", "busboy"), **SOURCES[name])
    found = _all(tmp_path, files)
    assert found and all(f.source for f in found), found


# -- responses as sink receivers -----------------------------------------------

ANSWER_SINKS = (
    Sink("npm:koa#Context.redirect", (0,), "command", "T-ANS"),
    Sink("npm:hono#Context.header", (1,), "command", "T-ANS"),
    Sink("npm:express#Response.setHeader", (1,), "command", "T-ANS"),
    Sink("npm:fastify#Reply.header", (1,), "command", "T-ANS"),
    Sink("npm:koa#Context.body=", (), "command", "T-ANS"),
    Sink("npm:express#Response.innerHTML=", (), "command", "T-ANS"),
    Sink("any:outerHTML=", (), "command", "T-ANS"),
)
KOA = "const Koa = require('koa');\nconst app = new Koa();\n"
HONO = "const { Hono } = require('hono');\nconst app = new Hono();\n"
ANSWERS = {
    "koa": ("koa", KOA + "app.use(async (ctx) => { ctx.redirect(ctx.query.u); });\n", "certain"),
    "koa_response": ("koa", KOA + "app.use(async (ctx) => { ctx.response.redirect(ctx.query.u); });\n", "certain"),
    "koa_passed": ("koa", KOA + "function go(c, u) { c.redirect(u); }\n"
                          "app.use(async (ctx) => { go(ctx, ctx.query.u); });\n", "certain"),
    "koa_response_passed": ("koa", KOA + "function go(r, u) { r.redirect(u); }\n"
                                   "app.use(async (ctx) => { go(ctx.response, ctx.query.u); });\n", "certain"),
    "koa_body": ("koa", KOA + "app.use(async (ctx) => { ctx.body = ctx.query.u; });\n", "certain"),
    "koa_response_body": ("koa", KOA + "app.use(async (ctx) => { ctx.response.body = ctx.query.u; });\n", "certain"),
    "hono": ("hono", HONO + "app.get('/a', (c) => { c.header('X', c.req.query('v')); });\n", "certain"),
    "hono_passed": ("hono", HONO + "function go(x, v) { x.header('X', v); }\n"
                            "app.get('/a', (c) => { go(c, c.req.query('v')); });\n", "certain"),
    "express_passed": ("express", HEAD + "function go(r, v) { r.setHeader('X', v); }\n"
                                  "app.get('/a', (req, res) => { go(res, req.query.v); });\n", "certain"),
    "express_property": ("express", HEAD + "app.get('/a', (req, res) => { res.innerHTML = req.query.v; });\n", "certain"),
    "any_property": ("express", HEAD + "app.get('/a', (req, res) => { el.outerHTML = req.query.v; });\n", "review"),
}


@pytest.mark.parametrize("name", ANSWERS)
def test_response_sinks(tmp_path, js_mode, name):
    package, src, want = ANSWERS[name]
    model = _model(tmp_path, dict(_pkg(package), **{"app.js": src}))
    routes = []
    for module in (routes_express, routes_hono, routes_koa):
        routes += module.discover(model)[0]
    _expect(taint.flows(model, routes, ANSWER_SINKS, sanitizers=(), models=()), js_mode, want)


@pytest.mark.parametrize("kind, package", [("Response", "express"), ("FastifyReply", "fastify")])
def test_nest_response_is_a_sink_receiver(tmp_path, js_mode, kind, package):
    header = "setHeader" if package == "express" else "header"
    files = _nest(f"@Get() a(@Query('c') c: string, @Res() res: {kind}) {{ res.{header}('X', c); }}")
    model = _model(tmp_path, files)
    found = taint.flows(model, routes_nestjs.discover(model)[0], ANSWER_SINKS, sanitizers=(), models=())
    assert found and found[0].source and found[0].certain == (js_mode == "helper"), found


# -- what a handler returns ----------------------------------------------------------

_RETURNS = tuple(Sink(symbol, (0,), "t", "T-RET") for symbol in (
    "return:nestjs", "return:nestjs#url", "return:fastify", "return:hono", "return:nextjs.app_route",
    "return:nextjs.server_props#redirect.destination", "return:nextjs.static_props#redirect.destination"))


def _returned(tmp_path, files, discover):
    model = _model(tmp_path, files)
    found = taint.flows(model, discover(model)[0], _RETURNS, sanitizers=SANITIZERS, models=MODELS)
    return {(f.sink.symbol, _verdict([f])) for f in found}


@pytest.mark.parametrize("method,want", [
    ("@Get() a(@Query('q') q: string) { return q; }", {("return:nestjs", "certain")}),
    ("@Get() a(@Query('q') q: string) { return { url: q }; }",
     {("return:nestjs", "certain"), ("return:nestjs#url", "certain")}),
    ("@Get() a(@Query('q') q: string) { return { other: q }; }", {("return:nestjs", "certain")}),
    ("@Get() a() { return { url: '/x' }; }", set()),
])
def test_nest_returns(tmp_path, js_mode, method, want):
    code = ("import { Controller, Get, Query, Redirect } from '@nestjs/common';\n@Controller('x')\n"
            "export class X {\n" + method + "\n}\n")
    files = {"x.controller.ts": code, "package.json": '{"dependencies":{"@nestjs/common":"10"}}'}
    if js_mode == "degraded":
        want = {(s, "review") for s, _ in want}
    assert _returned(tmp_path, files, routes_nestjs.discover) == want


@pytest.mark.parametrize("discover,name,code,symbol", [
    (routes_fastify.discover, "s.js", "const fastify = require('fastify')();\n"
     "fastify.get('/a', async (request, reply) => { return request.query.q; });\n", "return:fastify"),
    (routes_hono.discover, "s.ts", "import { Hono } from 'hono';\nconst app = new Hono();\n"
     "app.get('/a', (c) => { return c.req.query('q'); });\n", "return:hono"),
    (routes_nextjs.discover, "app/a/route.ts", "export async function GET(request) {\n"
     "  return new URL(request.url).searchParams.get('q');\n}\n", "return:nextjs.app_route"),
    (routes_nextjs.discover, "pages/a.js", "export async function getServerSideProps({ query }) {\n"
     "  return { redirect: { destination: query.q } };\n}\nexport default function P() { return null; }\n",
     "return:nextjs.server_props#redirect.destination"),
    (routes_nextjs.discover, "pages/[q].js", "export async function getStaticProps({ params }) {\n"
     "  return { redirect: { destination: params.q } };\n}\nexport default function P() { return null; }\n",
     "return:nextjs.static_props#redirect.destination"),
])
def test_returns_of_other_frameworks(tmp_path, js_mode, discover, name, code, symbol):
    files = {name: code, "package.json": '{"dependencies":{"next":"15.0.0"}}'}
    found = _returned(tmp_path, files, discover)
    assert {s for s, _ in found} == {symbol}, found


def _constraints(cases, sink=""):
    """A loop around a large `switch` that fills one object from many parts of another, with calls to itself."""
    body = "".join(
        f"      case '$c{i}': {{\n        const s = constraint[key];\n        if (s && s.p{i}) {{ answer[key] = s.p{i}.q; "
        f"answer.k{i} = {{ a: s.p{i}, b: [s.x, answer.k{i - 1}] }}; }} else {{ answer.j{i} = conv(s, field); }}\n"
        f"        break;\n      }}\n" for i in range(1, cases))
    return HEAD + ("function conv(constraint, field) {\n  const answer = {};\n  for (const key in constraint) {\n"
                   "    switch (key) {\n" + body + "    }\n  }\n" + sink + "  return answer;\n}\n"
                   "app.post('/a', (req, res) => { const r = conv(req.body, req.query.f); exec(r.k3.a); });\n")


def test_a_large_switch_that_fills_one_object_is_read_quickly(tmp_path, js_mode):
    start = time.process_time()
    found = _flows(tmp_path, _constraints(60))
    assert time.process_time() - start < 15
    assert _verdict(found) == "review"


def test_merged_values_keep_what_reaches_a_sink(tmp_path, js_mode):
    assert _verdict(_flows(tmp_path / "in", _constraints(40, "  exec(answer.k7.b);\n"))) in ("certain", "review")
    # what is stored beside the many values can still be used
    kept = "const h = { run: exec, n: 1 };\n" + "".join(f"h.v{i} = req.body.a{i}.b{i};\n" for i in range(200))
    assert _verdict(_flows(tmp_path / "beside", _app(kept + "if (req.query.z) { h.v1 = req.query.y; }\nh.run(h.v1);"))) != "none"


def test_too_much_joining_leaves_a_gap(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(taint, "JOIN_BUDGET", 50)
    model = _model(tmp_path, {"app.js": _constraints(20)})
    taint.flows(model, routes_express.discover(model)[0], SINKS, sanitizers=SANITIZERS, models=MODELS)
    assert taint.gaps(model)


def test_merging_again_gives_the_same_value():
    from checks.jsengine import taint_values as V

    def val(*doubts):
        return V.traced(V.Trace(("p", "f", 0), doubts=frozenset(doubts)))
    old = V.coarser(val("a"))
    for other in (val("b", "c"), val("b", "c", "d"), val("b")):
        for joined in (V.join(old, other), V.join(other, old)):
            assert V.signature(joined) == V.signature(old)
    assert V.better(*(next(iter(v.traces.values())) for v in (old, val()))).doubts == frozenset()


def test_parameters_of_unrelated_functions_do_not_wake_the_readers(tmp_path, js_mode, monkeypatch):
    callers = "".join(f"function c{i}(a, b) {{ keep(a.x{i}); keep(b); }}\n" for i in range(60))
    code = _app("exec(kept);", "let kept;\nfunction keep(v) { kept = v; }\nfunction show() { exec(kept); }\n" + callers)
    walks = []
    walk = taint.Solver.walk
    monkeypatch.setattr(taint.Solver, "walk", lambda self, fid: (walks.append(fid), walk(self, fid)))
    found = _flows(tmp_path, code)
    assert len(walks) < 4 * 66
    assert _verdict(found) == "untraced"  # still said to be unknown, not a constant


def test_recursion_into_a_nested_argument_settles(tmp_path, js_mode, monkeypatch):
    code = _app("const o = { list: [{}] };\nfill(o, req.body.u);\nexec(o.a.b.c.d.e.url);\nexec(o.url);",
                "function fill(node, v) {\n  node.url = v;\n  fill(node.a, v);\n  fill(node.b, v);\n  fill(node[v], v);\n}\n")
    code = code.replace("exec(o.url)", "exec(\n  o.url)")
    walks = []
    walk = taint.Solver.walk
    monkeypatch.setattr(taint.Solver, "walk", lambda self, fid: (walks.append(fid), walk(self, fid)))
    model = _model(tmp_path, {"app.js": code})
    found = taint.flows(model, routes_express.discover(model)[0], SINKS, sanitizers=SANITIZERS, models=MODELS)
    assert not [g for g in taint.gaps(model) if "settle" in g[2]] and len(walks) < 40
    assert len({f.line for f in found if f.source}) == 2  # the deep one and the one at the top


def test_a_package_object_kept_in_a_map_is_not_called_with_the_key(tmp_path, js_mode):
    sinks = SINKS + (Sink("node:vm#Script", (0,), "code", "T-VM"), Sink("node:vm#runInContext", (0,), "code", "T-VM"))

    def rules(name, text):
        model = _model(tmp_path / name, {"app.js": HEAD + "const vm = require('vm');\nconst cache = new Map();\n" + text})
        return {f.line for f in taint.flows(model, routes_express.discover(model)[0], sinks)}
    use = ("app.post('/a', (req, res) => {\n  let s = cache.get(req.body.k);\n"
           "  if (!s) { s = new vm.Script(%s); cache.set(req.body.k, s); }\n  s.runInContext({ p: req.body.p });\n});\n")
    assert rules("constant", use % "'1 + 1'") == set()
    assert rules("request", use % "req.body.code") == {8}
    assert rules("direct", "app.post('/a', (req, res) => { vm.runInContext(req.body.code, {}); });\n") == {6}


def test_joining_what_is_already_there_changes_nothing():
    from checks.jsengine import taint_values as V
    t = V.Trace(("p", "f", 0), whole=True)
    doubted = t._replace(doubts=frozenset(["d"]))
    whole, part = V.traced(t), V.traced(t._replace(path=("x",)))
    assert V.join(whole, V.traced(doubted)) is whole
    assert V.join(V.traced(doubted), whole).traces[t.key].doubts == frozenset()
    assert not V.join(whole, V.traced(t._replace(whole=False))).traces[t.key].whole
    assert len(V.join(whole, part).traces) == 2
    assert V.join(whole, V.unknown("why")).unk == "why"
    closed = V.Val(fields={"a": whole}, closed=True)
    assert V.join(closed, V.Val(fields={"a": whole}, closed=True)) is closed
    assert "b" in V.join(closed, V.Val(fields={"a": whole, "b": part}, closed=True)).fields
    assert not V.join(closed, V.Val(fields={"a": whole})).closed
    assert V.join(V.CONST.with_(lit=True), V.CONST.with_(lit=False)).lit is V.NOT_LITERAL


def test_functions_that_call_each_other_with_nested_options_settle(tmp_path, js_mode, monkeypatch):
    monkeypatch.setattr(taint, "MAX_WALKS", 25)
    names = [f"m{i}" for i in range(8)]
    calls = "".join(f"    if (o.x{i}) this.{n}(d.k{i}, {{ all: o, more: o?.more?.[d.k{i}], on: (p) => o.on(p) }});\n"
                    for i, n in enumerate(names))
    methods = "".join(f"  {n}(d, o) {{\n    this.last{i} = o;\n{calls}    cp.exec(o.cmd);\n  }}\n" for i, n in enumerate(names))
    code = ("const express = require('express');\nconst cp = require('child_process');\nconst app = express();\n"
            f"class S {{\n{methods}}}\napp.post('/a', (req, res) => {{ new S().m0(req.body, {{ cmd: req.body.c }}); }});\n")
    model = _model(tmp_path, {"a.js": code})
    routes, _ = routes_express.discover(model)
    from checks.jsengine.taint_tables import SINKS
    assert any(f.source for f in taint.flows(model, routes, SINKS))
    assert not taint.gaps(model)


def test_many_gaps_of_one_file_are_one_line(tmp_path):
    (tmp_path / "a.js").write_text("const a = 1;\n", encoding="utf-8")
    model = project.get_model(tmp_path)
    model.cache["js_taint_gaps"] = {("a.js", n, "not followed"): None for n in (9, 2, 5, 7)} | {
        ("a.js", 3, "did not settle"): None, ("b.js", 1, "not followed"): None, ("b.js", 4, "not followed"): None}
    assert taint.gaps(model) == [
        ("a.js", 2, "not followed. The same holds in this file at lines 5, 7, 9"), ("a.js", 3, "did not settle"),
        ("b.js", 1, "not followed"), ("b.js", 4, "not followed")]
