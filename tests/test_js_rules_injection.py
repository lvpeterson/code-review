"""JS-INJ rules on the flows of the solver; the first part uses hand-made flows. Both frontends."""
import pytest

from checks.jsengine import project, routes_express, rules_injection
from checks.jsengine.taint_tables import SINKS
from checks.jsengine.taint_types import Flow
from languages.javascript.analyzers import ExpressAnalyzer


def _model(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return project.get_model(tmp_path)


def _sink(symbol, args=None, when=None):
    found = [s for s in SINKS if s.symbol == symbol and (args is None or s.args == args) and s.when == when]
    assert found, symbol
    return found[0]


def _flow(sink, line, source=True, certain=True, doubts=(), at=1):
    return Flow(sink, "a.js", line, ("a.js", at, "req.query.q") if source else None, [], certain, list(doubts))


def _run(tmp_path, code, flows):
    return rules_injection.findings_of(_model(tmp_path, {"a.js": code}), [], flows)


_PG = "const { Pool } = require('pg');\nconst db = new Pool();\n"
_CP = "const cp = require('child_process');\n"


def test_certain_flow_is_a_normal_finding(tmp_path, js_mode):
    f, = _run(tmp_path, _PG + "db.query('x' + q);\n", [_flow(_sink("npm:pg#*.query"), 3)])
    assert (f.check_id, f.severity, f.line) == ("JS-INJ-001", "high", 3)
    assert (f.confidence == "REVIEW") == (js_mode == "degraded")
    assert "req.query.q" in f.description and "pg query" in f.description


def test_doubtful_flow_names_the_doubt(tmp_path, js_mode):
    f, = _run(tmp_path, _PG + "db.query('x' + q);\n",
              [_flow(_sink("npm:pg#*.query"), 3, certain=False, doubts=["helper() was not followed"])])
    assert f.confidence == "REVIEW" and "helper() was not followed" in f.description


def test_one_finding_for_each_sink_line(tmp_path, js_mode):
    sink = _sink("npm:pg#*.query")
    found = _run(tmp_path, _PG + "db.query(a + b);\n",
                 [_flow(sink, 3, source=False, certain=False), _flow(sink, 3, at=1), _flow(sink, 3, at=2)])
    f, = found
    assert "not a constant" not in f.description and "1 other traced value" in f.description


@pytest.mark.parametrize("symbol,line,kept", [
    ("npm:pg#*.query", "db.query(text);", True),
    ("node:child_process#exec", "cp.exec(cmd);", True),
    ("global:eval", "eval(cmd);", True),
    ("npm:mongoose#*.find", "User.find(filter);", False),
    ("npm:ejs#render", "ejs.render(t);", False),
    ("global:setTimeout", "setTimeout(cb, 10);", False),
    ("global:require", "require(name);", False),
])
def test_untraced_values_count_only_for_sql_commands_and_code(tmp_path, js_mode, symbol, line, kept):
    found = _run(tmp_path, line + "\n", [_flow(_sink(symbol, (0,)), 1, source=False, certain=False)])
    assert bool(found) == kept
    assert all(f.confidence == "REVIEW" and f.severity == "medium" for f in found)


@pytest.mark.parametrize("call,expected", [
    ("db.query({ query: 'select ?', replacements: [req.body.x] });", None),
    ("db.query({ text: 'select $1', values: [req.body.x] });", None),
    ("db.query({ text: 'select ' + req.body.x, values: [] });", "certain"),
    ("db.query(`select ${req.body.x}`);", "certain"),
])
def test_what_the_query_argument_looks_like(tmp_path, js_mode, call, expected):
    found = _run(tmp_path, _PG + call + "\n", [_flow(_sink("npm:pg#*.query"), 3)])
    _check(found, expected, js_mode)


def _check(found, expected, js_mode):
    if expected is None:
        assert not found
        return
    f, = found
    assert (f.confidence == "REVIEW") == (expected == "review" or js_mode == "degraded"), f.description


def test_options_object_kept_in_a_variable(tmp_path, js_mode):
    code = _PG + "const q = { query: 'select ?', replacements: [req.body.x] };\ndb.query(q);\n"
    assert not _run(tmp_path, code, [_flow(_sink("npm:pg#*.query"), 4)])


@pytest.mark.parametrize("call,source,found", [
    ("cp.spawn(bin, list);", False, 0), ("cp.spawn(cmd, [], { shell: true });", False, 1),
    ("cp.spawn(cmd, [], opts);", False, 1), ("const list = [a];\ncp.spawn('ls', list);", True, 0),
    ("cp.spawn('ls', list);", True, 1),
])
def test_a_shell_that_was_not_asked_for(tmp_path, js_mode, call, source, found):
    sink = _sink("node:child_process#spawn", (0, 1), ("shell", True))
    line = 1 + call.count("\n") + 1
    assert len(_run(tmp_path, _CP + call + "\n", [_flow(sink, line, source=source, certain=False)])) == found


def test_filter_function_is_an_array_method(tmp_path, js_mode):
    code = "rows.find((r) => r.id === req.query.id);\nUser.find({ id: req.query.id });\n"
    sink = _sink("npm:mongoose#*.find")
    assert [f.line for f in _run(tmp_path, code, [_flow(sink, 1), _flow(sink, 2)])] == [2]


@pytest.mark.parametrize("call,expected", [
    ("cp.spawn('ls', [x]);", None),
    ("cp.spawn('ls', args);", None),
    ("cp.spawn('sh', ['-c', x]);", "certain"),
    ("cp.spawn('/bin/bash', ['-c', 'grep -r \"$0\" .', x]);", None),
    ("cp.spawn('bash', ['run.sh', x]);", None),
    ("cp.spawn('bash', [x]);", "review"),
    ("cp.spawn(process.execPath, ['-e', x]);", "certain"),
    ("cp.spawn('node', ['worker.js', x]);", None),
    ("cp.spawn('cmd.exe', ['/c', x]);", "certain"),
    ("cp.spawn(shell, ['-c', x]);", "review"),
    ("cp.spawn('sh', args);", "review"),
    ("cp.spawn(tool, [x]);", None),
])
def test_arguments_of_a_program_run_without_a_shell(tmp_path, js_mode, call, expected):
    found = _run(tmp_path, _CP + call + "\n", [_flow(_sink("node:child_process#spawn", (1,)), 2)])
    _check(found, expected, js_mode)


def test_builder_conditions_as_values_are_bound(tmp_path, js_mode):
    sink = _sink("npm:typeorm#*.where")
    assert not _run(tmp_path, "qb.where({ id: req.params.id });\n", [_flow(sink, 1)])


@pytest.mark.parametrize("options,found", [("{ filter: '(uid=*)', attributes: a }", 0),
                                           ("{ filter: '(uid=' + u + ')' }", 1), ("opts", 1)])
def test_ldap_search_options(tmp_path, js_mode, options, found):
    code = f"client.search('dc=example', {options});\n"
    sink = _sink("npm:ldapjs#*.search")
    assert len(_run(tmp_path, code, [_flow(sink, 1)])) == found


# -- small projects through the solver -------------------------------------------

_APP = "const express = require('express');\nconst app = express();\napp.use(express.json());\n"


def _scan(tmp_path, setup, body):
    """The findings of a one-route app: `setup` at the top, `body` in the handler."""
    code = _APP + setup + "\napp.post('/a', async (req, res) => {\n" + body + "\n  res.json({});\n});\n"
    model = _model(tmp_path, {"a.js": code})
    routes, _ = routes_express.discover(model)
    return rules_injection.check(model, routes)


_LIBS = {
    "pg": "const { Pool, Client } = require('pg');\nconst db = new Pool();",
    "mysql2": "const mysql = require('mysql2/promise');\nconst db = mysql.createPool({});",
    "mysql": "const mysql = require('mysql');\nconst db = mysql.createConnection({});",
    "sqlite3": "const sqlite3 = require('sqlite3');\nconst db = new sqlite3.Database('d');",
    "better": "const Database = require('better-sqlite3');\nconst db = new Database('d');",
    "knex": "const db = require('knex')({ client: 'pg' });",
    "sequelize": "const { Sequelize } = require('sequelize');\nconst db = new Sequelize('u');",
    "prisma": "const { PrismaClient } = require('@prisma/client');\nconst db = new PrismaClient();",
    "generated": "const { PrismaClient } = require('../generated/prisma/client');\nconst db = new PrismaClient();",
    "alias": "import { PrismaClient } from '@/generated/client';\nconst db = new PrismaClient();",
    "clickhouse": "const { createClient } = require('@clickhouse/client');\nconst db = createClient({});",
    "typeorm": "const { DataSource } = require('typeorm');\nconst db = new DataSource({});",
    "mongoose": "const mongoose = require('mongoose');\nconst User = mongoose.model('User', new mongoose.Schema({}));",
    "mongodb": "const { MongoClient } = require('mongodb');\nconst client = new MongoClient('mongodb://x');\n"
               "const users = client.db('a').collection('users');",
    "cp": "const cp = require('child_process');",
    "execa": "const { execa, execaCommand } = require('execa');",
    "vm": "const vm = require('vm');",
    "ejs": "const ejs = require('ejs');",
    "lodash": "const _ = require('lodash');",
    "xpath": "const xpath = require('xpath');",
    "ldap": "const ldap = require('ldapjs');\nconst client = ldap.createClient({ url: 'ldap://x' });",
}

_REPORTED = [
    ("pg", "db.query('select * from t where a = ' + req.query.a);", "JS-INJ-001"),
    ("pg", "db.query({ text: `select ${req.body.a}` });", "JS-INJ-001"),
    ("mysql2", "await db.execute(`select ${req.body.a}`);", "JS-INJ-001"),
    ("mysql", "db.query('select ' + req.body.a, () => {});", "JS-INJ-001"),
    ("sqlite3", "db.all('select ' + req.query.a, () => {});", "JS-INJ-001"),
    ("better", "db.prepare('select ' + req.query.a).all();", "JS-INJ-001"),
    ("knex", "await db.raw('select ' + req.query.a);", "JS-INJ-001"),
    ("sequelize", "await db.query('select ' + req.query.a);", "JS-INJ-001"),
    ("prisma", "await db.$queryRawUnsafe('select ' + req.query.a);", "JS-INJ-001"),
    ("generated", "await db.$queryRawUnsafe('select ' + req.query.a);", "JS-INJ-001"),
    ("alias", "await db.$executeRawUnsafe('select ' + req.query.a);", "JS-INJ-001"),
    ("clickhouse", "await db.query({ query: 'select ' + req.query.a, format: 'JSON' });", "JS-INJ-001"),
    ("typeorm", "await db.query('select ' + req.query.a);", "JS-INJ-001"),
    ("mongoose", "await User.find({ name: req.body.name });", "JS-INJ-002"),
    ("mongoose", "await User.findOne(req.body);", "JS-INJ-002"),
    ("mongoose", "await User.find({ $where: \"this.a == '\" + req.body.a + \"'\" });", "JS-INJ-002"),
    ("mongodb", "await users.findOne({ name: req.body.name });", "JS-INJ-002"),
    ("cp", "cp.exec('ping ' + req.query.host);", "JS-INJ-003"),
    ("cp", "cp.spawn('sh', ['-c', req.body.c]);", "JS-INJ-003"),
    ("cp", "cp.spawn(req.body.bin, []);", "JS-INJ-003"),
    ("cp", "cp.execFile('git', [req.body.ref], { shell: true });", "JS-INJ-003"),
    ("execa", "await execaCommand(req.body.c);", "JS-INJ-003"),
    ("cp", "eval(req.body.x);", "JS-INJ-004"),
    ("cp", "new Function('a', req.body.x);", "JS-INJ-004"),
    ("vm", "vm.runInNewContext(req.body.x);", "JS-INJ-004"),
    ("ejs", "ejs.render(req.body.t, {});", "JS-INJ-005"),
    ("lodash", "_.template(req.body.t);", "JS-INJ-005"),
    ("cp", "res.render('page', req.query);", "JS-INJ-005"),
    ("xpath", "xpath.select(\"//a[@n='\" + req.query.n + \"']\", {});", "JS-INJ-007"),
    ("ldap", "client.search('dc=x', { filter: '(uid=' + req.query.u + ')' }, () => {});", "JS-INJ-007"),
]

_QUIET = [
    ("pg", "db.query('select * from t where a = $1', [req.query.a]);"),
    ("pg", "db.query({ text: 'select $1', values: [req.body.a] });"),
    ("pg", "db.query('select ' + Number(req.query.a));"),
    ("mysql2", "await db.execute('select ?', [req.body.a]);"),
    ("mysql", "db.query('select ' + db.escape(req.body.a));"),
    ("knex", "await db.raw('select ?', [req.query.a]);"),
    ("sequelize", "await db.query('select ?', { replacements: [req.query.a] });"),
    ("sequelize", "await db.query({ query: 'select ?', values: [req.query.a] });"),
    ("prisma", "await db.$queryRaw`select ${req.query.a}`;"),
    ("generated", "await db.$queryRaw`select ${req.query.a}`;"),
    ("clickhouse", "await db.query({ query: 'select {a:String}', query_params: { a: req.query.a } });"),
    ("mongoose", "await User.find({ name: String(req.body.name) });"),
    ("mongoose", "await User.findOne({ name: `${req.body.name}` });"),
    ("cp", "cp.execFile('ls', [req.query.d]);"),
    ("cp", "cp.spawn('ls', [req.query.d]);"),
    ("cp", "cp.exec('ls -la');"),
    ("cp", "res.render('page', { name: req.query.name });"),
    ("ejs", "ejs.render('<p><%= a %></p>', { a: req.body.a });"),
]


@pytest.mark.parametrize("lib,body,rule", _REPORTED)
def test_request_data_at_a_sink(tmp_path, js_mode, lib, body, rule):
    found = _scan(tmp_path, _LIBS[lib], body)
    assert rule in [f.check_id for f in found], found


@pytest.mark.parametrize("lib,body", _QUIET)
def test_safe_forms_are_quiet(tmp_path, js_mode, lib, body):
    assert not _scan(tmp_path, _LIBS[lib], body)


@pytest.mark.parametrize("lib,body,rule", [_REPORTED[i] for i in (0, 2, 6, 8, 9, 11, 13, 17, 22)])
def test_direct_flows_are_certain_with_the_helper(tmp_path, js_mode, lib, body, rule):
    f, = _scan(tmp_path, _LIBS[lib], body)
    assert (f.confidence == "REVIEW") == (js_mode == "degraded"), f.description
    assert f.route and f.route.path == "/a" and "api2023" in f.owasp


def test_a_value_that_was_not_traced_is_review(tmp_path, js_mode):
    f, = _scan(tmp_path, _LIBS["pg"] + "\nconst table = process.env.TABLE;", "db.query('select from ' + table);")
    assert f.confidence == "REVIEW" and f.severity == "medium"


def test_the_analyzer_reports_injection(tmp_path, js_mode):
    (tmp_path / "a.js").write_text(
        _APP + "const cp = require('child_process');\napp.post('/a', (req, res) => { cp.exec(req.body.c); });\n",
        encoding="utf-8")
    result = ExpressAnalyzer(tmp_path).analyze()
    f, = [f for f in result.findings if f.check_id == "JS-INJ-003"]
    assert f.route.path == "/a" and f.line == 5
    assert not [f for f in result.findings if f.check_id == "CMD-001"]


def test_a_telling_method_name_counts_on_an_object_that_is_not_traced(tmp_path, js_mode):
    model = _model(tmp_path, {
        "db.js": "function run(client, sql) { return client.$queryRawUnsafe(sql); }\n"
                 "function fixed(client) { return client.$queryRawUnsafe('select 1'); }\n"
                 "function other(list, f) { return list.find(f); }\n"
                 "module.exports = { run, fixed, other };\n",
        "sort.js": "module.exports = function sorted(q, by) { return q.orderByRaw(by); };\n"})
    found = rules_injection.check(model, [])
    assert [(f.check_id, f.file, f.line, f.confidence) for f in found] == [
        ("JS-INJ-001", "db.js", 1, "REVIEW"), ("JS-INJ-001", "sort.js", 1, "REVIEW")]


def test_an_ordinary_name_on_an_untraced_object_needs_request_data_through_a_helper_too(tmp_path, js_mode):
    helper = ("const { createClient } = require('@clickhouse/client');\nconst db = createClient({});\n"
              "function match(route, path) { return route.pattern.exec(path); }\n")
    assert not _scan(tmp_path / "unknown", helper, "match(load(), process.env.P);")
    f, = _scan(tmp_path / "request", helper, "match(load(), req.query.p);")
    assert f.confidence == "REVIEW"


_WRAP = ("class Db {\n  constructor(pool) { this.pool = pool; }\n"
         "  async query(statement, options) {\n    const t = options || statement;\n    return this.pool.query(statement);\n  }\n}\n"
         "const wrapped = new Db(db);\nfunction run(s) { return wrapped.query(s, { a: 1 }); }\n")


@pytest.mark.parametrize("body,reported", [
    ("await run({ text: 'select $1', values: [req.body.a] });", False),
    ("await run({ text: `select ${req.body.a}`, values: [] });", True),
    ("await run('select ' + req.body.a);", True),
    ("await run(req.body.a ? 'select ' + req.body.a : { text: 'select 1', values: [] });", True),
    ("await run(req.body);", True),
    ("await run({ ...req.body, values: [] });", True),
])
def test_a_statement_object_goes_through_helpers(tmp_path, js_mode, body, reported):
    found = _scan(tmp_path, _LIBS["pg"] + "\n" + _WRAP, body)
    assert bool(found) == reported, found
    assert all("request data" in f.title for f in found)


@pytest.mark.parametrize("call,reported", [
    ("this.db.query(`SELECT * FROM t WHERE id = ${id}`)", True),
    ("this.db.query({ text: `select * from t where id = ${id}`, values: [] })", True),
    ("this.db.execute('DELETE FROM t WHERE id = ' + id)", True),
    ("this.db.query({ text: 'SELECT * FROM t WHERE id = $1', values: [id] })", False),
    ("this.db.query('SELECT 1')", False),
    ("this.client.query({ query: gql`query { a(id: ${id}) }` })", False),
    ("this.list.get('selected ' + id)", False),
])
def test_built_sql_text_on_an_object_that_is_not_traced(tmp_path, js_mode, call, reported):
    model = _model(tmp_path, {"a.js": "class Repo {\n  constructor(db) { this.db = db; }\n  find(id) {\n"
                                      f"    return {call};\n  }}\n}}\nmodule.exports = Repo;\n"})
    found = rules_injection.check(model, [])
    assert [(f.check_id, f.line, f.confidence) for f in found] == ([("JS-INJ-001", 4, "REVIEW")] if reported else [])


def test_untraced_sql_is_one_finding_for_a_file(tmp_path, js_mode):
    body = "".join(f"  f{i}(db, a) {{ const q = `SELECT * FROM ${{a}}`; return db.query(q); }}\n" for i in range(15))
    f, = rules_injection.check(_model(tmp_path, {"a.js": "class R {\n" + body + "}\nmodule.exports = R;\n"}), [])
    assert f.line == 2 and "lines 3, 4, 5," in f.description and "and 2 more" in f.description


_BUILDS = {
    "where": "const mongoose = require('mongoose');\nconst User = mongoose.model('User', new mongoose.Schema({}));\n"
             "function run(n) { return User.find({ $where: \"this.name == '\" + n + \"'\" }); }",
    "values": _LIBS["pg"] + "\nfunction run(row) { return db.query(`INSERT INTO p VALUES ('${Object.values(row).join()}')`); }",
    "entries": _LIBS["pg"] + "\nfunction run(f) {\n  const w = Object.entries(f).map(([k, v]) => `${k}='${v}'`).join(' AND ');\n"
                             "  return db.query('SELECT * FROM p WHERE ' + w);\n}",
    "keys": _LIBS["pg"] + "\nfunction run(c) {\n  const s = [];\n  for (const k in c) s.push(k + '=' + c[k]);\n"
                          "  return db.query('UPDATE p SET ' + s.join());\n}",
    "json": _LIBS["pg"] + "\nfunction run(f) { return db.query('SELECT * FROM p WHERE d = ' + JSON.stringify(f)); }",
}


@pytest.mark.parametrize("helper,argument", [
    ("where", "String(req.body.n)"), ("where", "`${req.body.n}`"), ("where", "req.body.n.trim().toLowerCase()"),
    *[(h, "{ %s: 'fixed', author: req.body.a }" % key) for h in ("values", "entries", "keys", "json")
      for key in ("text", "query", "sql")],
])
def test_a_helper_that_builds_the_query_from_its_argument_is_reported(tmp_path, js_mode, helper, argument):
    found = _scan(tmp_path, _BUILDS[helper], f"await run({argument});")
    assert found and all("request data" in f.title for f in found)


def test_statements_in_a_list(tmp_path, js_mode):
    setup = _LIBS["pg"] + "\nasync function all(list) { for (const s of list) { await db.query(s); } }"
    assert not _scan(tmp_path / "bound", setup, "await all([{ text: 'select $1', values: [req.body.a] }]);")
    assert _scan(tmp_path / "built", setup, "await all([{ text: 'select ' + req.body.a, values: [] }]);")


@pytest.mark.parametrize("setup,body,reported", [
    ("", "for (const h of [req.body.a]) cp.exec(h);", True),
    ("", "for (const r of [{ n: req.body.a }]) cp.exec('x ' + r.n);", True),
    ("", "let r;\n  for (r of [{ n: req.body.a }]) cp.exec('x ' + r.n);", True),
    ("function f(rows) { for (const r of rows) cp.exec('x ' + r.n); }", "f([{ n: req.body.a }]);", True),
    ("function f(rows) { for (const { n } of rows) cp.exec('x ' + n); }", "f([{ n: req.body.a }]);", True),
    ("function f(rows) { rows.forEach((r) => cp.exec('x ' + r.n)); }", "f([{ n: req.body.a }]);", True),
    ("function f(o) { for (const k in o) cp.exec('x ' + o[k].n); }", "f({ q: { n: req.body.a } });", True),
    ("function f(rows) { for (const r of rows) cp.exec('x ' + r.n); }", "f([{ n: 'a', m: req.body.a }]);", False),
    ("function f(rows) { for (const r of rows) cp.exec('x ' + r); }", "f(['a', 'b']);", False),
    ("", "for (const k in { a: 1 }) cp.exec('x ' + k);", False),
])
def test_a_loop_over_a_list(tmp_path, js_mode, setup, body, reported):
    assert bool(_scan(tmp_path, _LIBS["cp"] + "\n" + setup, body)) == reported


def test_sql_text_after_many_comments_is_read_quickly():
    import time

    from checks.jsengine.taint_doubts import _SQL_TEXT
    start = time.process_time()
    assert not _SQL_TEXT.match("/* a */ " * 2000 + "hello")
    assert _SQL_TEXT.match("/* a **/ -- b\n/* c */ SELECT 1")
    assert time.process_time() - start < 1


def test_sql_text_given_to_an_unknown_package(tmp_path, js_mode):
    setup = "const sql = require('some-database');\nconst db = sql.connect({});"
    f, = _scan(tmp_path / "built", setup, "await db.query('select * from t where id = ' + req.query.id);")
    assert f.confidence == "REVIEW" and "request data" in f.title
    assert not _scan(tmp_path / "bound", setup, "await db.query('select * from t where id = $1', [req.query.id]);")


def test_untraced_values_in_test_code_are_one_finding(tmp_path, js_mode):
    built = _LIBS["pg"] + "\nmodule.exports = (t) => db.query('select * from ' + t);\n"
    traced = _APP + _LIBS["pg"] + "\napp.get('/b', async (req, res) => { await db.query('select ' + req.query.a); });\n"
    model = _model(tmp_path, {
        "a.js": _APP + "const used = require('./used.test');\napp.get('/a', (req, res) => { used(lookup()); res.json({}); });\n",
        "used.test.js": built, "store.js": built, "test/one.test.js": built, "test/two.test.js": built,
        "test/app.test.js": traced})
    routes, _ = routes_express.discover(model)
    found = rules_injection.check(model, routes)
    assert sorted(f.file for f in found if "not traced" in f.title) == ["store.js", "test/one.test.js", "used.test.js"]
    assert "test/two.test.js:" in next(f for f in found if f.file == "test/one.test.js").description
    assert [f.file for f in found if "request data" in f.title] == ["test/app.test.js"]


_HELPED = (_LIBS["pg"] + "\n" + _LIBS["mongoose"] + "\nconst { exec, spawn } = require('child_process');\n")


def _judged(tmp_path, js_mode, setup, body, want):
    """`want`: None, "REVIEW", or the rule of a finding that is certain with the helper."""
    found = _scan(tmp_path, _HELPED + setup, body)
    if want is None:
        assert not found, [(f.check_id, f.line, f.confidence, f.description) for f in found]
        return
    assert found
    sure = [f for f in found if f.confidence != "REVIEW"]
    if want == "REVIEW":
        assert not sure, [(f.check_id, f.line, f.description) for f in sure]
    else:
        assert want in [f.check_id for f in (sure if js_mode == "helper" else found)], found


def _deep(inner, depth, method=False, lead=""):
    """`run(a)` of `inner`, behind `depth` helpers; `method` puts a class method in between; `lead` is a
    first parameter that each of them passes on."""
    out, name = [inner], "run"
    for i in range(1, depth):
        out.append(f"function run{i}({lead}a) {{ return {name}({lead}a); }}")
        name = f"run{i}"
    if method:
        out.append(f"class Svc {{ go({lead}a) {{ return {name}({lead}a); }} }}\nconst svc = new Svc();")
        name = "svc.go"
    return "\n".join(out), name


_DEPTHS = [(1, False), (2, False), (3, False), (2, True)]

# (the helper `run(a)`, its argument, what is expected)
_HANDED = {
    "where_string": ("function run(c) { return User.find({ $where: c }); }", "String(req.query.q)", "JS-INJ-002"),
    "where_template": ("function run(c) { return User.find({ $where: c }); }", "`${req.query.q}`", "JS-INJ-002"),
    "where_in_copy": ("function run(c) { return User.find({ ...{ a: 1 }, $where: c }); }", "String(req.query.q)",
                      "JS-INJ-002"),
    "where_of_copy": ("function run(q) { const f = { $where: q.c }; return User.find({ ...f, b: 1 }); }",
                      "{ c: String(req.query.q) }", "JS-INJ-002"),
    "where_next_to_copy": ("function run(a) { return User.find({ ...a.q, $where: a.w }); }",
                           "{ q: {}, w: String(req.query.q) }", "JS-INJ-002"),
    "where_sliced": ("function run(l) { return User.find([{ $where: l }].slice()[0]); }", "String(req.query.q)",
                     "JS-INJ-002"),
    "spread_string": ("function run(q) { return User.find({ ...q, deleted: false }); }",
                      "{ email: String(req.body.email) }", None),
    "spread_param": ("function run(q) { return User.find({ ...q, deleted: false }); }", "{ _id: req.params.id }", None),
    "spread_request": ("function run(q) { return User.find({ ...q, deleted: false }); }", "{ email: req.body.email }",
                       "JS-INJ-002"),
    "spread_body": ("function run(q) { return User.find({ ...q, deleted: false }); }", "req.body", "JS-INJ-002"),
    "assign": ("function run(q) { return User.find(Object.assign({}, q)); }", "{ email: String(req.body.email) }", None),
    "assign_request": ("function run(q) { return User.find(Object.assign({}, q)); }", "{ email: req.body.email }",
                       "JS-INJ-002"),
    "slice": ("function run(q) { return User.find({ tag: { $in: q.slice(0, 5) } }); }", "[String(req.body.t)]", None),
    "slice_request": ("function run(q) { return User.find({ tag: { $in: q.slice(0, 5) } }); }", "req.body.t",
                      "JS-INJ-002"),
    "concat": ("function run(q) { return User.find({ tag: { $in: [].concat(q) } }); }", "[String(req.body.t)]", None),
    "concat_request": ("function run(q) { return User.find({ tag: { $in: [].concat(q) } }); }", "req.body.t",
                       "JS-INJ-002"),
    "clone": ("function run(q) { return User.find(structuredClone(q)); }", "{ e: String(req.body.e) }", None),
    "lodash": ("const _ = require('lodash');\nfunction run(q) { return User.find(_.pick(q, 'e')); }",
               "{ e: String(req.body.e) }", None),
    "lodash_request": ("const _ = require('lodash');\nfunction run(q) { return User.find(_.merge({}, q)); }",
                       "{ e: req.body.e }", "JS-INJ-002"),
    "bound_spread": ("function run(q) { return db.query({ ...q, rowMode: 'array' }); }",
                     "{ text: 'select $1', values: [req.query.a] }", None),
    "built_spread": ("function run(q) { return db.query({ ...q, rowMode: 'array' }); }",
                     "{ text: 'select ' + req.query.a, values: [] }", "JS-INJ-001"),
    "text_of_copy": ("function run(a) { return db.query({ ...a.o, text: a.t }); }",
                     "{ o: {}, t: 'select ' + req.query.a }", "JS-INJ-001"),
    "render_spread": ("function run(out, d) { out.render('p', { ...d, title: 'x' }); }", "{ q: req.query.q }", None),
    "render_defaults": ("function run(out, d = {}) { out.render('p', { title: 'x', ...d }); }", "{ q: req.query.q }",
                        None),
    "render_request": ("function run(out, d) { out.render('p', { ...d, title: 'x' }); }", "req.query",
                       "JS-INJ-005"),
    **{f"made_{name}_{key}": (f"function run(f) {{ return db.query('select ' + {made}); }}",
                              "{ %s: 'x', author: req.body.a }" % key, "REVIEW")
       for name, made in (("values", "Object.values(f).join()"), ("json", "JSON.stringify(f)"))
       for key in ("text", "query", "sql")},
}


@pytest.mark.parametrize("depth,method", _DEPTHS)
@pytest.mark.parametrize("name", _HANDED)
def test_what_a_helper_hands_on(tmp_path, js_mode, name, depth, method):
    inner, argument, want = _HANDED[name]
    lead = "out, " if "out." in inner else ""
    setup, call = _deep(inner, depth, method, lead)
    _judged(tmp_path, js_mode, setup, f"await {call}({'res, ' if lead else ''}{argument});", want)


@pytest.mark.parametrize("body,want", [
    ("User.find({ ...{ email: String(req.body.email) }, deleted: false });", None),
    ("User.find({ _id: req.params.id, deleted: false });", None),
    ("User.find({ email: req.body.email });", "JS-INJ-002"),
    ("User.find({ $where: String(req.query.q) });", "JS-INJ-002"),
    ("db.query({ ...{ text: 'select $1', values: [req.query.a] }, rowMode: 'array' });", None),
    ("res.render('p', { title: 'x', ...{ q: req.query.q } });", None),
    ("for (const [k, v] of Object.entries({ c: [req.query.a, 'now'] })) exec(v.join(' '));", "JS-INJ-003"),
    ("for (const [k, v] of Object.entries({ c: { cmd: req.query.a } })) exec(v.cmd);", "JS-INJ-003"),
    ("for (const [k, v] of Object.entries({ c: req.query.a })) exec(k);", None),
    ("Object.entries({ c: req.query.a }).forEach(([k, v]) => exec(v));", "JS-INJ-003"),
])
def test_the_same_without_a_helper(tmp_path, js_mode, body, want):
    _judged(tmp_path, js_mode, "", body, want)


@pytest.mark.parametrize("depth,method", _DEPTHS)
def test_entries_of_an_object_made_in_a_helper(tmp_path, js_mode, depth, method):
    setup, call = _deep("function run(a) { for (const [k, v] of Object.entries({ c: [a, 'now'] })) exec(v.join(' ')); }",
                        depth, method)
    _judged(tmp_path, js_mode, setup, f"{call}(req.query.a);", "JS-INJ-003")


@pytest.mark.parametrize("folder", ["./generated/client", "../db/generated/client"])
@pytest.mark.parametrize("call", [
    "prisma.$queryRaw`select * from t order by ${Prisma.raw(req.body.a)}`;",
    "prisma.$queryRaw(Prisma.raw('select ' + req.body.a));",
    "prisma.$queryRawUnsafe('select ' + req.body.a);",
])
def test_a_generated_client_in_any_folder(tmp_path, js_mode, folder, call):
    setup = f"const {{ PrismaClient, Prisma }} = require('{folder}');\nconst prisma = new PrismaClient();"
    _judged(tmp_path, js_mode, setup, call, "JS-INJ-001")


# -- a wrapper with spread arguments ------------------------------------------

_WRAPPERS = {
    "rest": "const run = (...args) => db.query(...args);",
    "named_first": "const run = (text, ...rest) => db.query(text, ...rest);",
    "apply": "function run(...args) { return db.query.apply(db, args); }",
    "call": "function run(...args) { return db.query.call(db, ...args); }",
    "closure": "function run(...args) { return new Promise((done) => done(db.query(...args))); }",
}
_BOUND = "'select * from t where id = $1', [req.params.id]"
_BUILT = "'select * from t where id = ' + req.params.id"


def _wrapped(kind, depth, shape):
    out, name = [_WRAPPERS[kind]], "run"
    if depth == 2:
        out.append("const outer = (...all) => run(...all);" if shape == "rest" else
                   "const outer = (first, ...more) => run(first, ...more);")
        name = "outer"
    return "\n".join(out), name


@pytest.mark.parametrize("across", [False, True])
@pytest.mark.parametrize("depth,shape", [(1, "rest"), (2, "rest"), (2, "named")])
@pytest.mark.parametrize("kind", _WRAPPERS)
def test_a_wrapper_with_spread_arguments(tmp_path, js_mode, kind, depth, shape, across):
    helpers, call = _wrapped(kind, depth, shape)
    for arguments, reported in ((_BOUND, False), (_BUILT, True), (_BUILT + ", [1]", True)):
        if across:
            code = _APP + f"const {{ {call} }} = require('./db');\napp.post('/a', async (req, res) => {{\n" \
                   f"  await {call}({arguments});\n}});\n"
            files = {"a.js": code, "db.js": f"{_LIBS['pg']}\n{helpers}\nmodule.exports = {{ {call} }};\n"}
        else:
            files = {"a.js": _APP + _LIBS["pg"] + f"\n{helpers}\napp.post('/a', async (req, res) => {{\n"
                                                  f"  await {call}({arguments});\n}});\n"}
        model = _model(tmp_path / str(len(arguments)), files)
        found = rules_injection.check(model, routes_express.discover(model)[0])
        assert bool(found) == reported, [(f.line, f.confidence, f.description) for f in found]
        assert all("request data" in f.title for f in found), found


@pytest.mark.parametrize("setup,body,want", [
    # which argument is handed on cannot be told: a doubt, never nothing
    ("function run(args) { return db.query(...args); }", f"run([{_BUILT}]);", "REVIEW"),
    ("function run(args) { return db.query(...args); }", f"run([{_BOUND}]);", "REVIEW"),
    ("function run(...args) { args.shift(); return db.query(...args); }", f"run(1, {_BUILT});", "REVIEW"),
    ("function run(...args) { return db.query(...args.slice(1)); }", f"run(1, {_BUILT});", "REVIEW"),
    ("function run(...args) { args = args.slice(1); return db.query(...args); }", f"run(1, {_BUILT});", "REVIEW"),
    ("function run(...args) { args.unshift('select 1'); return db.query(...args); }", f"run({_BUILT});", "REVIEW"),
    ("function send(text, values) { db.query(text, values); }\nfunction run(args) { send(...args); }",
     f"run([{_BOUND}]);", "REVIEW"),
    ("const send = (...args) => db.query(...args);", f"send(...[{_BUILT}]);", "REVIEW"),
    ("function send(text, values) { db.query(text, values); }\nconst run = (...args) => send(...args);",
     f"run({_BOUND});", None),
    ("function send(text, values) { db.query(text, values); }\nconst run = (...args) => send(...args);",
     f"run({_BUILT});", "JS-INJ-001"),
    ("const run = (...args) => db.query(args[0], args[1]);", f"run({_BOUND});", None),
    # the elements moved: any of them may be the one that is read
    ("const run = (...args) => db.query(args.slice(1)[0]);", f"run(1, {_BUILT});", "REVIEW_OR_SURE"),
    ("function run(...args) { args.shift(); return db.query(args[0]); }", f"run(1, {_BUILT});", "REVIEW_OR_SURE"),
    ("const run = (...args) => { const [a, ...more] = args; db.query(more[0]); };", f"run(1, {_BUILT});",
     "REVIEW_OR_SURE"),
    ("const run = (...args) => db.query(args.reverse()[0]);", f"run({_BUILT}, 1);", "REVIEW_OR_SURE"),
    ("const run = (...args) => db.query(args.filter(Boolean)[0]);", f"run(0, {_BUILT});", "REVIEW_OR_SURE"),
    ("const run = (...args) => { for (const a of args) exec(a); };", "run('ls', req.body.a);", "JS-INJ-003"),
    ("const run = (...args) => spawn(...args);", "run('sh', ['-c', req.body.a]);", "REVIEW"),
])
def test_spread_arguments(tmp_path, js_mode, setup, body, want):
    if want == "REVIEW_OR_SURE":
        assert _scan(tmp_path, _HELPED + setup, body)
    else:
        _judged(tmp_path, js_mode, setup, body, want)


# -- a helper that unpacks the arguments it was given -------------------------

_UNPACKS = {
    "destructured": "const run = (...args) => { const [text, params] = args; db.query(text, params); };",
    "with_a_default": "const run = (...args) => { const [sql, values = []] = args; db.query(sql, values); };",
    "in_the_parameter": "const run = (...[text, params]) => db.query(text, params);",
    "shifted": "const run = (...args) => { const text = args.shift(); db.query(text, ...args); };",
    "shifted_twice": "function run(...args) { const text = args.shift(); const p = args.shift(); db.query(text, p); }",
    "at": "const run = (...args) => db.query(args.at(0), args.at(1));",
    "sliced": "const run = (...args) => db.query(args.slice(0, 1)[0], ...args.slice(1));",
}
_SHIFTS = ("shifted", "shifted_twice")


@pytest.mark.parametrize("kind", _UNPACKS)
def test_bound_values_are_not_certain_when_a_helper_unpacks_them(tmp_path, js_mode, kind):
    found = _scan(tmp_path, _HELPED + _UNPACKS[kind], f"run({_BOUND});")
    assert all(f.confidence == "REVIEW" for f in found), [(f.line, f.description) for f in found]


@pytest.mark.parametrize("kind", _UNPACKS)
def test_built_text_is_reported_when_a_helper_unpacks_it(tmp_path, js_mode, kind):
    # alone, there is only one argument it can be
    _judged(tmp_path / "alone", js_mode, _UNPACKS[kind], f"run({_BUILT});", "JS-INJ-001")
    # which one `shift` takes of several is not followed
    _judged(tmp_path / "first", js_mode, _UNPACKS[kind], f"run({_BUILT}, [1]);",
            "REVIEW" if kind in _SHIFTS else "JS-INJ-001")


@pytest.mark.parametrize("run", [
    "function run(list) { const [text, params] = list; db.query(text, params); }",
    "function run(list) { const text = list.shift(); db.query(text, ...list); }",
    "function run(list) { db.query(list.pop(), list); }",
    "function inner(list) { db.query(list.shift(), list); }\nfunction run(list) { inner(list); }",
])
def test_a_list_parameter_that_is_unpacked(tmp_path, js_mode, run):
    found = _scan(tmp_path / "bound", _HELPED + run, f"run([{_BOUND}]);")
    assert all(f.confidence == "REVIEW" for f in found), [(f.line, f.description) for f in found]
    _judged(tmp_path / "text", js_mode, run, f"run([{_BUILT}]);", "JS-INJ-001")
    # request data taken from a list of its own is as certain as before
    _judged(tmp_path / "request", js_mode, run, "run(req.body.list);", "JS-INJ-001")


_NINE = "'log', '--oneline', '--graph', '--all', '--stat', '-n', '5', '--', req.query.path"
_EIGHT = "'log', '--oneline', '--graph', '--all', '--stat', '-n', '--', req.query.path"
_GIT = {
    "rest": "const git = (...a) => run('git', ...a);",
    "apply": "function git(...a) { return run.apply(null, a); }",
    "call": "function git(...a) { return run.call(null, ...a); }",
    "twice": "const mid = (...m) => run('git', ...m);\nconst git = (...a) => mid('-C', ...a);",
}


@pytest.mark.parametrize("kind", _GIT)
def test_arguments_after_the_eighth_are_handed_on(tmp_path, js_mode, kind):
    setup = "function run(...p) { exec(p.join(' ')); }\n" + _GIT[kind]
    _judged(tmp_path / "nine", js_mode, setup, f"git({_NINE});", "REVIEW")
    f = _scan(tmp_path / "eight", _HELPED + setup, f"git({_EIGHT});")
    assert f and all("request data" in x.title for x in f)
    assert not _scan(tmp_path / "fixed", _HELPED + setup,
                     "git('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j');")


@pytest.mark.parametrize("last", ["j", "k"])
def test_a_named_parameter_after_the_eighth(tmp_path, js_mode, last):
    setup = ("function run(a, b, c, d, e, f, g, h, i, j, k) { exec(" + last + "); }\n"
             "const git = (...all) => run(...all);")
    given = "'1', '2', '3', '4', '5', '6', '7', '8', '9', req.query.p, req.query.q"
    _judged(tmp_path, js_mode, setup, f"git({given});", "REVIEW")


@pytest.mark.parametrize("run", [
    "const run = (...args) => send(...args);",
    "const run = (...args) => send.apply(null, args);",
])
def test_bound_values_stay_quiet_behind_a_spread_of_a_spread(tmp_path, js_mode, run):
    setup = "function send(...a) { db.query(a[0], a[1]); }\n" + run
    _judged(tmp_path, js_mode, setup, f"run({_BOUND});", None)


@pytest.mark.parametrize("run", [
    "const run = (...a) => hi.apply(...a);",
    "function run(a) { return hi.apply(...a); }",
])
def test_apply_with_spread_arguments_does_not_stop_the_analysis(tmp_path, js_mode, run):
    setup = "function hi(x) { return x; }\n" + run
    _judged(tmp_path, js_mode, setup, "run(null, [req.body.a]); exec(req.body.b);", "JS-INJ-003")


@pytest.mark.parametrize("run,around", [
    ("const run = (...a) => sh.apply(...a);", "run(%s);"),
    ("function run(a) { return sh.apply(...a); }", "run([%s]);"),
    ("function run(...a) { return sh.apply(...a.slice(0)); }", "run(%s);"),
])
def test_apply_with_spread_arguments_hands_on_the_list(tmp_path, js_mode, run, around):
    setup = "function sh(x) { exec(x); }\n" + run
    _judged(tmp_path / "request", js_mode, setup, around % "null, [req.body.a]", "REVIEW")
    assert not _scan(tmp_path / "fixed", _HELPED + setup, around % "null, ['ls']")


_LISTED = "function sh(r) { exec(r.body.c); }\nfunction other(r) {}\n"


@pytest.mark.parametrize("call", [
    "mws.slice(1).forEach((h) => h(req));",
    "mws.slice(1).map((h) => h(req));",
    "mws.slice(1).reduce((x, h) => h(req), 1);",
    "mws.slice().forEach((h) => h(req));",
    "mws.slice(1).slice(0).forEach((h) => h(req));",
    "[other, sh].slice(1).forEach((h) => h(req));",
    "mws.push(other); mws.slice(1).forEach((h) => h(req));",
    "for (const h of mws.slice(1)) h(req);",
    "mws.slice(1)[0](req);",
])
def test_a_slice_of_a_list_of_handlers_is_not_quiet(tmp_path, js_mode, call):
    found = _scan(tmp_path, _HELPED + _LISTED + "const mws = [other, sh];", call)
    assert [f.check_id for f in found] == ["JS-INJ-003"]


@pytest.mark.parametrize("body,want", [
    ("const l = ['a']; l.push(req.body.a); exec(l.slice(1).join(' '));", "JS-INJ-003"),
    ("[req.body.a, 'b'].slice(0).forEach((x) => exec(x));", "JS-INJ-003"),
    ("['a', 'b'].slice(1).forEach((x) => exec(x));", None),
])
def test_a_slice_of_a_list_of_data(tmp_path, js_mode, body, want):
    _judged(tmp_path, js_mode, "", body, want)


@pytest.mark.parametrize("run", [
    "function run(o) { for (const [k, v] of Object.entries(o)) exec(v.join(' ')); }",
    "function run(o) { Object.entries(o).forEach(([k, v]) => exec(v.join(' '))); }",
])
def test_unpacking_what_was_made_of_a_parameter_stays_certain(tmp_path, js_mode, run):
    _judged(tmp_path, js_mode, run, "run({ c: [req.query.a, 'now'] });", "JS-INJ-003")


# -- which element of a list it is -------------------------------------------

_SPREAD = "'select * from t where id = $1', [req.query.a]"


@pytest.mark.parametrize("setup,body", [
    ("function run(...args) { args.shift(); db.query(args[0]); }", "run(req.query.a, 'select 1');"),
    ("function run(list) { list.shift(); db.query(list[0]); }", "run([req.query.a, 'select 1']);"),
    ("function run(...args) { args.reverse(); db.query(args[0], args[1]); }", "run([req.query.a], 'select $1');"),
    ("function run(...args) { db.query(args.reverse()[0]); }", "run(req.query.a, 'select 1');"),
    ("", "const q = [[req.query.a], 'select $1'];\nq.reverse();\ndb.query(q[0], q[1]);"),
    ("", "const q = [req.query.a, 'select 1'];\nq.shift();\ndb.query(q[0]);"),
    ("", f"db.query(...[{_SPREAD}]);"),
    ("", f"const q = [{_SPREAD}];\ndb.query(...q);"),
    ("const build = x => ['select * from t where id = $1', [x]];", "db.query(...build(req.query.a));"),
])
def test_a_value_at_another_position_is_not_certain(tmp_path, js_mode, setup, body):
    found = _scan(tmp_path, _HELPED + setup, body)
    assert all(f.confidence == "REVIEW" for f in found), [(f.line, f.description) for f in found]


@pytest.mark.parametrize("setup,body,want", [
    ("function run(...args) { args.shift(); db.query(args[0]); }", "run('tag', 'select ' + req.query.a);", "REVIEW"),
    ("function run(...args) { args.reverse(); db.query(args[0]); }", "run([1], 'select ' + req.query.a);", "REVIEW"),
    ("function run(...args) { args.reverse(); db.query(args[0]); }", "run('select ' + req.query.a);", "JS-INJ-001"),
    ("", "db.query(...['select ' + req.query.a, [1]]);", "REVIEW"),
    ("", "db.query(...['select ' + req.query.a]);", "JS-INJ-001"),
    ("", "const l = req.body.list;\nl.shift();\ndb.query(l[0]);", "JS-INJ-001"),
    ("", "const parts = ['select ', req.query.a];\ndb.query(parts.join(''));", "JS-INJ-001"),
    ("", "const parts = ['select '];\nparts.push(...['x', req.query.a]);\ndb.query(parts.join(''));", "JS-INJ-001"),
    ("", "const todo = [req.query.a];\nwhile (todo.length) { db.query('select ' + todo.shift()); }", "JS-INJ-001"),
])
def test_built_text_at_another_position_is_reported(tmp_path, js_mode, setup, body, want):
    _judged(tmp_path, js_mode, setup, body, want)
