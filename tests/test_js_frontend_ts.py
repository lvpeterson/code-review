import json
from pathlib import Path

import pytest

from checks.jsengine import frontend_ts, helper, ir, project


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _lower(root: Path, files: dict[str, str]):
    for rel, text in files.items():
        _w(root, rel, text)
    model = project.discover(root)
    return frontend_ts.lower_files(model, list(model.files))


def _top(fir):
    return fir.function(fir.top).body


def _check_express(files):
    f = files["a.js"]
    assert f.approx
    init = _top(f)[1]["init"]
    assert init["callee"]["sym"] == "npm:express#default"
    assert f.imports[0].resolved is None
    assert f.imports[0].names == [{"imported": "default", "local": "express"}]


def _check_named(files):
    f = files["a.ts"]
    assert f.imports[0].names == [{"imported": "Router", "local": "Router"}]
    assert _top(f)[0]["init"]["callee"]["sym"] == "npm:express#Router"


def _check_relative(files):
    server = files["server.ts"]
    assert server.imports[0].resolved == "routes.ts"
    call = _top(server)[1]["e"]
    assert call["args"][1]["sym"] == "routes.ts#api@2"
    assert files["routes.ts"].exports[0].sym == "routes.ts#api@2"


def _check_workspace(files):
    main = files["packages/api/src/main.ts"]
    assert main.imports[0].resolved == "packages/db/src/index.ts"
    assert _top(main)[0]["init"]["sym"] == "packages/db/src/index.ts#q@1"


SNIPPETS = [
    ({"a.js": "const express = require('express');\nconst app = express();\n"}, _check_express),
    ({"a.ts": "import { Router } from 'express';\nconst r = Router();\n"}, _check_named),
    ({"routes.ts": "import { Router } from 'express';\nexport const api = Router();\n",
      "server.ts": "import { api } from './routes';\nconst app: any = {};\napp.use('/api', api);\n"},
     _check_relative),
    ({"package.json": json.dumps({"workspaces": ["packages/*"]}),
      "packages/api/package.json": json.dumps({"name": "@acme/api"}),
      "packages/api/src/main.ts": "import { q } from '@acme/db';\nexport const z = q;\n",
      "packages/db/package.json": json.dumps({"name": "@acme/db", "main": "dist/index.js"}),
      "packages/db/src/index.ts": "export const q = 1;\n"}, _check_workspace),
]


@pytest.mark.parametrize("snippet", range(len(SNIPPETS)))
def test_same_facts_as_helper(tmp_path, snippet):
    files, check = SNIPPETS[snippet]
    check(_lower(tmp_path, files))


def test_workspace_rules(tmp_path):
    _w(tmp_path, "a.ts", "import { q } from '@acme/db';\nimport * as ns from '@acme/db';\n"
                         "import { r } from '@acme/db/sub';\nimport { s } from './nope';\nconst z = q;\n")
    model = project.discover(tmp_path)
    model.workspace_entries = {"@acme/db": "packages/db/src/index.ts"}
    f = frontend_ts.lower_files(model, ["a.ts"])["a.ts"]
    assert [i.resolved for i in f.imports] == ["packages/db/src/index.ts"] * 3 + [None]
    assert _top(f)[0]["init"]["sym"] is None  # entry not in model.files


@pytest.mark.requires_node
def test_crlf_bom_lines_match_helper(ts_helper, tmp_path):
    (tmp_path / "a.js").write_bytes(b"\xef\xbb\xbfconst a = 1;\r\n\r\nfoo(a);\r\n")
    model = project.discover(tmp_path)
    mine = frontend_ts.lower_files(model, ["a.js"])["a.js"]
    theirs, _f, _n = ir.load_response(helper.run_ir(ts_helper, helper.build_request(model)))
    assert [s["line"] for s in _top(mine)] == [s["line"] for s in _top(theirs["a.js"])] == [1, 3]
    assert _top(mine)[1]["e"]["k"] == "call" and _top(mine)[1]["e"]["line"] == 3


def test_cp1252_file_decodes(tmp_path):
    (tmp_path / "a.js").write_bytes(b"const s = '\xe9';\nfoo(s);\n")
    model = project.discover(tmp_path)
    f = frontend_ts.lower_files(model, ["a.js"])["a.js"]
    assert _top(f)[0]["init"]["v"] == "é"
    assert _top(f)[1]["e"]["k"] == "call" and _top(f)[1]["e"]["line"] == 2


def test_line_terminators_match_typescript(tmp_path):
    (tmp_path / "a.js").write_bytes("a();\r\rb(); c(); d();\n".encode("utf-8"))
    f = frontend_ts.lower_files(project.discover(tmp_path), ["a.js"])["a.js"]
    assert [s["line"] for s in _top(f)] == [1, 3, 4, 5]


def test_unlowered_syntax_is_unknown_not_dropped(tmp_path):
    files = _lower(tmp_path, {"a.js": "const obj = {};\nwith (obj) { inside(); }\nafter();\n"
                                      "const broken = ;\nlater();\n"})
    f = files["a.js"]
    blob = json.dumps(_top(f))
    for name in ("inside", "after", "later"):
        assert name in blob
    unknowns = [e for e in ir.iter_exprs(_top(f)) if e["k"] == "unknown"]
    assert any(u["line"] == 4 for u in unknowns)  # the error region is surfaced, not skipped
    assert any(s["k"] == "block" for s in _top(f))  # `with` lowered structurally


def test_constructs_without_schema_form_are_not_dropped(tmp_path):
    src = (
        "namespace N { exec(nsq); }\n"
        "enum E { A = enumcall() }\n"
        "class C { static { staticcall(); } }\n"
        "function f(x = defparam()) {}\n"
        "const { a = destrcall() } = o;\n"
    )
    f = _lower(tmp_path, {"a.ts": src})["a.ts"]
    top = json.dumps(_top(f))
    assert "exec" in top and "enumcall" in top
    static = next(fn for fn in f.functions if fn.name == "<static>")
    assert static.id in f.classes[0].methods and static.class_ == "C"
    assert any(c["callee"]["id"] == "staticcall" for c in ir.iter_calls(static))
    pat = f.function("a.ts#f2").params[0].pattern
    assert pat["k"] == "assignx" and pat["value"]["callee"]["id"] == "defparam"
    decl = next(s for s in _top(f) if s["k"] == "var" and s["pattern"])
    assert decl["pattern"]["props"][0]["value"]["value"]["callee"]["id"] == "destrcall"


def test_local_symbols_and_function_ids(tmp_path):
    src = ("function outer(p) {\n  const q = p;\n  return () => q + p;\n}\n"
           "const h = async (req) => outer(req);\napp.get('/x', function (req, res) { res.send(1); });\n")
    f = _lower(tmp_path, {"a.js": src})["a.js"]
    assert [fn.id for fn in f.functions] == ["a.js#f0", "a.js#f1", "a.js#f2", "a.js#f3", "a.js#f4"]
    assert f.function("a.js#f2").line == 3
    h = f.function("a.js#f3")
    assert h.name == "h" and h.is_async
    inner = f.function("a.js#f2").body[0]["e"]
    assert inner["l"]["sym"] == "a.js#q@2" and inner["r"]["sym"] == "a.js#p@1"
    assert h.body[0]["e"]["sym"] == "a.js#outer@1"


@pytest.mark.requires_node
def test_matches_helper_structure(ts_helper, tmp_path):
    src = (
        "import express from 'express';\nconst app = express();\n"
        "class K extends Base { static s = 1; m(a, b = 2) { return a?.b[c] ?? `x${b}y`; } }\n"
        "app.get('/p/:id', async (req, res) => { const { id } = req.params; for (const k of ks) { res.send(k); } });\n"
        "try { go(); } catch (e) { fail(e); } finally { done(); }\n"
        "switch (v) { case 1: one(); break; default: other(); }\n"
    )
    _w(tmp_path, "a.js", src)
    model = project.discover(tmp_path)
    mine = frontend_ts.lower_files(model, ["a.js"])["a.js"]
    theirs = ir.load_response(helper.run_ir(ts_helper, helper.build_request(model)))[0]["a.js"]

    def strip(node):
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in ("type", "sym")}
        if isinstance(node, list):
            return [strip(v) for v in node]
        return node

    assert [(f.id, f.name, f.line, f.end_line, f.is_async) for f in mine.functions] == \
        [(f.id, f.name, f.line, f.end_line, f.is_async) for f in theirs.functions]
    assert strip([f.body for f in mine.functions]) == strip([f.body for f in theirs.functions])
    assert strip([vars(i) for i in mine.imports]) == strip([vars(i) for i in theirs.imports])


def _calls(fir):
    names = set()
    for fn in fir.functions:
        for c in ir.iter_calls(fn):
            if c["callee"]["k"] == "name":
                names.add(c["callee"]["id"])
    for c in fir.classes:
        for fld in c.fields:
            for e in ir.iter_exprs(fld["init"] or {}):
                if e["k"] == "call" and e["callee"]["k"] == "name":
                    names.add(e["callee"]["id"])
    return names


def _unknowns(fir):
    out = []
    for fn in fir.functions:
        out += [e for e in ir.iter_exprs(fn.body) if e["k"] == "unknown"]
    for c in fir.classes:
        for fld in c.fields:
            out += [e for e in ir.iter_exprs(fld["init"] or {}) if e["k"] == "unknown"]
    return out


def test_class_body_errors_and_computed_members_not_dropped(tmp_path):
    f = _lower(tmp_path, {"a.ts": "class A { m() { ok1(); } @@@ bad1(; x = ok2(); }\n"
                                  "class B { [mk9()]() {} @d(mk12()) prop = 1 }\n"})["a.ts"]
    assert {"ok1", "ok2", "mk9"} <= _calls(f)
    assert any("bad1" in u["text"] for u in _unknowns(f))
    b = next(c for c in f.classes if c.name == "B")
    prop = next(x for x in b.fields if x["name"] == "prop")
    deco = prop["decorators"][0]
    assert deco["callee"]["id"] == "d" and deco["args"][0]["callee"]["id"] == "mk12"


def test_switch_body_errors_not_dropped(tmp_path):
    f = _lower(tmp_path, {"a.js": "switch (v) { case 1: ok4(); @@ bad3(; default: ok5(); }\n"})["a.js"]
    assert {"ok4", "ok5"} <= _calls(f)
    assert any("bad3" in u["text"] for u in _unknowns(f))


def test_export_equals_expression_is_lowered(tmp_path):
    f = _lower(tmp_path, {"a.ts": "export = mk1();\n"})["a.ts"]
    assert "mk1" in _calls(f)


def test_deep_expression_does_not_lose_following_statements(tmp_path):
    chain = "a" + "\n.b()" * 5000
    f = _lower(tmp_path, {"a.js": f"{chain};\nfoo();\n"})["a.js"]
    stmts = _top(f)
    assert any(x["e"]["k"] == "call" and x["e"]["callee"].get("id") == "foo" for x in stmts)
    assert stmts[0]["e"]["k"] == "unknown"


def _all_call_names(fir):
    names = []
    for fn in fir.functions:
        names += [c["callee"].get("id") for c in ir.iter_calls(fn) if c["callee"]["k"] == "name"]
    for c in fir.classes:
        for fld in c.fields:
            names += [e["callee"].get("id") for e in ir.iter_exprs(fld["init"] or {})
                      if e["k"] == "call" and e["callee"]["k"] == "name"]
    return names


@pytest.mark.parametrize("src,markers", [
    ("class D { @@@ if (q) { ok12(); } ok13(); }\n", {"ok12", "ok13"}),
    ("class A { m() {} x = ok51() @@ ok52(); }\n", {"ok51", "ok52"}),
    ("enum E { A = ok22(), @@ ok23() }\n", {"ok22", "ok23"}),
    ("const t = `a ${ ok34() @@ ok35() } b`;\n", {"ok34", "ok35"}),
])
def test_residual_error_shapes_keep_calls(tmp_path, src, markers):
    f = _lower(tmp_path, {"a.ts": src})["a.ts"]
    assert markers <= set(_all_call_names(f))


def test_stray_switch_error_is_not_default_case(tmp_path):
    f = _lower(tmp_path, {"a.js": "switch (v) { @@ bad3(; case 1: ok(); }\n"})["a.js"]
    sw = next(s for s in _top(f) if s["k"] == "switch")
    assert all(c["test"] is not None for c in sw["cases"][:1])


def test_function_body_deep_chain_keeps_following_call(tmp_path):
    chain = "a" + "\n.b()" * 5000
    f = _lower(tmp_path, {"a.js": f"function g() {{\n{chain};\nfoo();\n}}\n"})["a.js"]
    g = next(fn for fn in f.functions if fn.name == "g")
    assert any(x["e"]["k"] == "call" and x["e"]["callee"].get("id") == "foo" for x in g.body)


def test_safety_net_adds_nothing_for_well_formed_file(tmp_path):
    src = ("import express from 'express';\nconst app = express();\n"
           "class K { m() { return z(1); } x = w(); [key()]() {} }\n"
           "app.get('/p', async (req, res) => { res.send(new Foo(bar())); });\n"
           "try { go(); } catch (e) { fail(e); }\nswitch (v) { case 1: one(); }\n")
    _w(tmp_path, "a.ts", src)
    model = project.discover(tmp_path)
    f = frontend_ts._Session(model).file("a.ts")
    with_net = frontend_ts._lower_one(f)
    without = frontend_ts._lower_one(f, safety_net=False)
    to_json = lambda x: json.dumps([vars(fn) for fn in x.functions], default=str, sort_keys=True)
    assert to_json(with_net) == to_json(without)


def _call_callees(fir):
    out = []
    for fn in fir.functions:
        out += [c["callee"] for c in ir.iter_calls(fn)]
    return out


@pytest.mark.parametrize("src,name", [
    ("const r = outer(inner1(), () => { deep(); } @@ tail());\n", "outer"),
    ("foo(a(), (x) => { bar(); } @@ z());\n", "foo"),
])
def test_head_of_errored_statement_keeps_callee(tmp_path, src, name):
    f = _lower(tmp_path, {"a.js": src})["a.js"]
    assert name in {c.get("id") for c in _call_callees(f)}


def test_route_registration_with_error_keeps_member_callee(tmp_path):
    f = _lower(tmp_path, {"a.js": "app.get('/p', (req) => { h(req); } @@ zz(1));\n"})["a.js"]
    assert any(c["k"] == "member" and c["prop"] == "get" and c["obj"].get("id") == "app" for c in _call_callees(f))


def test_error_calls_attach_by_byte_range_not_line(tmp_path):
    src = "const p = function () { one(); }; app.get('/x', function () { h(); } @@ zz(1));\n"
    f = _lower(tmp_path, {"a.js": src})["a.js"]
    p = next(fn for fn in f.functions if fn.name == "p")
    assert "get" not in {c["callee"].get("prop") for c in ir.iter_calls(p)}
    assert "get" in {c["callee"].get("prop") for c in ir.iter_calls(f.function(f.top))}


def test_keywords_are_not_calls(tmp_path):
    f = _lower(tmp_path, {"a.ts": "class D { @@@ if (q) { ok12(); } ok13(); }\n"})["a.ts"]
    assert "if" not in {c.get("id") for c in _call_callees(f)} | set(_all_call_names(f))


@pytest.mark.parametrize("src,name", [
    ("function g(x) { return x; }\nbad( @@ ;\n", "g"),
    ("class K { m() { return 1; } }\nbad( @@ ;\n", "m"),
    ("const z = 1;\nfunction g(x) { return x; } @@ zz(1);\n", "g"),
])
def test_clean_declaration_next_to_error_is_not_a_call(tmp_path, src, name):
    f = _lower(tmp_path, {"a.js": src})["a.js"]
    assert name not in {c.get("id") for c in _call_callees(f)}
    assert name not in {c.get("prop") for c in _call_callees(f)}


def test_constructor_decorator_is_kept(tmp_path):
    f = _lower(tmp_path, {"a.ts": "class A { @constructor() m() {} }\n"})["a.ts"]
    decs = [d for fn in f.functions for d in fn.decorators]
    assert "constructor" in {d["callee"].get("id") for d in decs}


def test_frontend_source_has_no_literal_separator_characters():
    from checks.jsengine import frontend_ts
    src = Path(frontend_ts.__file__).read_text(encoding="utf-8")
    assert not any(c in src for c in "\u2028\u2029\ufffd")


# -- facts both frontends give: assigned function names, JSX, re-exports, default-export values --

def _ir_of(root: Path, files: dict) -> dict:
    for rel, text in files.items():
        _w(root, rel, text)
    return project.get_model(root).ir


def _named(fir) -> list:
    return sorted(f.name for f in fir.functions if f.name)


@pytest.mark.parametrize("src,names", [
    ("exports.isAuth = (q, r, n) => {}\n", ["isAuth"]),
    ("module.exports.b = function () {}\n", ["b"]),
    ("const o = { verify: () => {} }\n", ["verify"]),
    ("class C { run = async () => {} }\n", ["run"]),
    ("const f = ((a) => a) as Handler\n", ["f"]),
    ("const g = (((a) => a) satisfies Handler)!\n", ["g"]),
    ("a.b = (() => {})\nx = function () {}\nq['r'] = () => {}\n", ["b", "r", "x"]),
    ("const o = { 'a-b': function () {} }\n", ["a-b"]),
    ("exports.a = function own() {}\n", ["own"]),
    ("module.exports = () => {}\n", []),
    ("module.exports = exports.handler = () => {}\n", ["handler"]),
    ("exports = () => {}\n", []),
    ("o[key] = () => {}\nconst p = { [key]: () => {} }\nuse(() => {})\nexport default () => {}\n", []),
])
def test_assigned_functions_are_named(tmp_path, js_mode, src, names):
    assert _named(_ir_of(tmp_path, {"a.ts": src})["a.ts"]) == names


def _exprs(fir):
    for fn in fir.functions:
        yield from ir.iter_exprs(fn.body)


def test_jsx_functions_and_calls_are_lowered(tmp_path, js_mode):
    f = _ir_of(tmp_path, {"a.tsx":
        "export const P = () => <form action={async () => { 'use server'; await save() }}>\n"
        "  {items.map(i => <Row key={i.id} {...i} />)}\n"
        "</form>\n"})["a.tsx"]
    inline = next(e for e in _exprs(f) if e["k"] == "func" and f.function(e["ref"]).is_async)
    assert f.function(inline["ref"]).body[0]["e"] == {"k": "str", "line": 1, "v": "use server"}
    callees = [e["callee"] for e in _exprs(f) if e["k"] == "call"]
    assert {c.get("id") or c.get("prop") for c in callees} == {"save", "map"}
    form = next(e for e in _exprs(f) if e["k"] == "jsx")
    tag, attrs, child = form["items"]
    assert tag["k"] == "str" and tag["v"] == "form" and attrs["props"][0]["key"] == "action" and child["k"] == "call"
    row = next(e for e in _exprs(f) if e["k"] == "jsx" and e is not form)
    assert row["items"][0]["k"] == "name" and row["items"][0]["id"] == "Row"
    key, spread = row["items"][1]["props"]
    assert key["key"] == "key" and not key["spread"]
    assert spread["spread"] and spread["key"] is None and spread["value"]["id"] == "i"


def test_jsx_shapes(tmp_path, js_mode):
    f = _ir_of(tmp_path, {"a.tsx":
        "x = <><a.b c d='e&amp;\\n' e={<i/>} xlink:href={g}>text &amp; {/* no */} {} {...rest}"
        "<this.y/><my-el/><svg:path/></a.b></>\n"})["a.tsx"]

    def strip(v):
        if isinstance(v, dict):
            return {k: strip(x) for k, x in v.items() if k not in ("line", "sym", "type", "optional", "computed")}
        return [strip(x) for x in v] if isinstance(v, list) else v

    name = lambda i: {"k": "name", "id": i}
    tg = lambda tag: {"k": "str", "v": tag} if isinstance(tag, str) else tag
    el = lambda tag, props=(), *kids: {"k": "jsx", "items": [tg(tag), {"k": "obj", "props": list(props)}, *kids]}
    prop = lambda key, value: {"key": key, "value": value, "spread": False}
    assert strip(_top(f)[0]["value"]) == el("", (), el(
        {"k": "member", "obj": name("a"), "prop": "b"},
        [prop("c", {"k": "bool", "v": True}), prop("d", {"k": "str", "v": "e&amp;\\n"}),
         prop("e", el("i")), prop("xlink:href", name("g"))],
        {"k": "spread", "e": name("rest")},
        el({"k": "member", "obj": name("this"), "prop": "y"}), el("my-el"), el("svg:path")))


def test_long_jsx_expression_keeps_its_last_call(tmp_path, js_mode):
    rows = "".join(f"<li>{{item{i}}}</li>" for i in range(40))
    f = _ir_of(tmp_path, {"a.jsx": f"const v = <ul>{rows}<li>{{last()}}</li></ul>\n"})["a.jsx"]
    assert [e["callee"]["id"] for e in _exprs(f) if e["k"] == "call"] == ["last"]


def test_reexport_records(tmp_path, js_mode):
    f = _ir_of(tmp_path, {
        "x.ts": "export const a = 1\n",
        "b.ts": "export { a as b } from './x'\nexport * as ns from './x'\nexport * from './x'\n"
                "export { a, default as d } from './x'\nexport type { T } from './x'\n"
                "export { type U, a as c } from './x'\nexport type * from './x'\n"})["b.ts"]
    r = lambda imported, exported: {"imported": imported, "local": None, "exported": exported}
    assert [i.names for i in f.imports] == [
        [r("a", "b")], [r("*", "ns")], [r("*", "*")], [r("a", "a"), r("default", "d")], [], [r("a", "c")], []]
    assert {i.resolved for i in f.imports} == {"x.ts"}


@pytest.mark.parametrize("src,kind", [
    ("export default withAuth(h)\n", "call"),
    ("export default () => 1\n", "func"),
    ("export default function () {}\n", "func"),
    ("export default class {}\n", "class"),
    ("export default { a: 1 }\n", "obj"),
    ("export default app.router\n", "member"),
    ("export default handler\n", None),
    ("export default (handler as Handler) satisfies Handler\n", None),
    ("export default function handler() {}\n", None),
    ("export default class H {}\n", None),
    ("module.exports = withAuth(h)\n", None),
    ("export = withAuth(h)\n", "call"),
    ("export = handler\n", None),
])
def test_default_export_value(tmp_path, js_mode, src, kind):
    f = _ir_of(tmp_path, {"a.ts": "const handler = 1, h = 2\n" + src})["a.ts"]
    value = next(x for x in f.exports if x.name == "default").value
    assert (value and value["k"]) == kind
    if kind == "func":
        assert f.function(value["ref"]) is not None


def test_rest_parameters_are_the_same(tmp_path, js_mode):
    f = _ir_of(tmp_path, {"a.ts": "const a = (...args) => {}\nconst b = (q, ...[x, y]) => {}\n"
                                  "function c(...rest: any[]) {}\n"})["a.ts"]
    got = {fn.name: [(p.name, p.pattern and p.pattern["k"]) for p in fn.params] for fn in f.functions if fn.name}
    assert got == {"a": [("args", None)], "b": [("q", None), (None, "arr")], "c": [("rest", None)]}


def test_safety_net_adds_nothing_for_jsx(tmp_path):
    _w(tmp_path, "a.tsx", "export default wrap(() => (\n  <Layout title={t('x')} {...props()}>\n"
                          "    <>{items.map(i => <Row key={id(i)} on={() => pick(i)} />)}</>\n"
                          "    <this.panel.Body data={new Store()}>{...all()}</this.panel.Body>\n  </Layout>\n))\n")
    model = project.discover(tmp_path)
    f = frontend_ts._Session(model).file("a.tsx")
    with_net = frontend_ts._lower_one(f)
    without = frontend_ts._lower_one(f, safety_net=False)
    to_json = lambda x: json.dumps([vars(fn) for fn in x.functions], default=str, sort_keys=True)
    assert to_json(with_net) == to_json(without)
    assert len([e for e in _exprs(without) if e["k"] in ("call", "new")]) == 8


@pytest.mark.parametrize("src,names", [
    ("export { type } from './x'\n", [("type", None, "type")]),
    ("export { type as a } from './x'\n", [("type", None, "a")]),
    ("export { type, a } from './x'\n", [("type", None, "type"), ("a", None, "a")]),
    ("export { a, type } from './x'\n", [("a", None, "a"), ("type", None, "type")]),
    ("export { type a, b } from './x'\n", [("b", None, "b")]),
    ("import { type } from './x'\n", [("type", "type", None)]),
])
def test_a_name_called_type_is_a_name(tmp_path, js_mode, src, names):
    f = _ir_of(tmp_path, {"x.ts": "export const a = 1\n", "b.ts": src})["b.ts"]
    assert [(n["imported"], n.get("local"), n.get("exported")) for i in f.imports for n in i.names] == names


def test_export_clause_records_the_local_name(tmp_path, js_mode):
    f = _ir_of(tmp_path, {"x.ts": "export const a = 1\n",
                          "b.ts": "import o from './x'\nconst c = 2\nexport { o, c as d, o as default }\n"
                                  "export { a } from './x'\n"})["b.ts"]
    assert [(e.name, e.local) for e in f.exports] == [("o", "o"), ("d", "c"), ("default", "o"), ("a", None)]


def test_quoted_namespace_export_and_anonymous_abstract_default(tmp_path, js_mode):
    ir = _ir_of(tmp_path, {"x.ts": "export const a = 1\n", "b.ts": "export * as 's' from './x'\n",
                           "c.ts": "export default abstract class { m() {} }\n"})
    assert [e.name for e in ir["b.ts"].exports] == ["s"]
    (default,) = ir["c.ts"].exports
    assert default.name == "default" and default.value["k"] == "class"


def _expr(tmp_path, src):
    f = _lower(tmp_path, {"a.ts": src})["a.ts"]
    s = _top(f)[-1]
    return s.get("e") or s.get("init") or s.get("value")


def _shape(e):
    """The expression as one line: operators around calls and members."""
    k = e["k"]
    if k == "name":
        return e["id"]
    if k == "member":
        return f"{_shape(e['obj'])}.{e['prop']}"
    if k == "call":
        return f"{_shape(e['callee'])}({','.join(_shape(a) for a in e['args'])})"
    if k == "await":
        return f"await[{_shape(e['e'])}]"
    if k == "unary":
        return f"{e['op']}[{_shape(e['e'])}]"
    if k == "bin":
        return f"[{_shape(e['l'])} {e['op']} {_shape(e['r'])}]"
    if k == "tpl":
        return f"{_shape(e['tag'])}`"
    return str(e.get("v", k))


@pytest.mark.parametrize("src,want", [
    ("await a.f<T>(1);", "await[a.f(1)]"),
    ("!a.f<T>(1);", "![a.f(1)]"),
    ("await a.b.c<T>(1).d();", "await[a.b.c(1).d()]"),
    ("!await a.f<T>(1);", "![await[a.f(1)]]"),
    ("await !a.f<T>(1);", "await[![a.f(1)]]"),
    ("typeof a.f<T>(1);", "typeof[a.f(1)]"),
    ("void a.f<T>(1);", "void[a.f(1)]"),
    ("delete a.f<T>(1).x;", "delete[a.f(1).x]"),
    ("-a.f<T>(1);", "-[a.f(1)]"),
    ("++a.f<T>(1).x;", "++[a.f(1).x]"),
    ("x + a.f<T>(1);", "[x + a.f(1)]"),
    ("x + y * !a.f<T>(1).g();", "[x + [y * ![a.f(1).g()]]]"),
    ("await a.f<T>(1)['k']!.g;", "await[a.f(1).k.g]"),
    ("await a.f<T>(1)`t`;", "await[a.f(1)`]"),
    ("(await a.f)<T>(1);", "await[a.f](1)"),
    ("await a.f(1);", "await[a.f(1)]"),
    ("(!x).f<T>();", "![x].f()"),
])
def test_type_arguments_after_a_prefix_operator(tmp_path, src, want):
    assert _shape(_expr(tmp_path, src + "\n")) == want


def test_turned_call_keeps_sym_line_and_column_and_is_lowered_once(tmp_path):
    src = "import {a} from 'pkg';\nawait\n  a<T>(1);\nx = y +\n  !a<T>(2).b();\n"
    f = _lower(tmp_path, {"a.ts": src})["a.ts"]
    calls = [c for c in ir.iter_calls(f.function(f.top)) if c["callee"]["k"] == "name"]
    assert [(c["line"], c["col"], c["sym"]) for c in calls] == [(3, 3, "npm:pkg#a"), (5, 4, "npm:pkg#a")]
    assert len(list(ir.iter_calls(f.function(f.top)))) == 3


def test_awaited_require_with_type_arguments_binds_no_import_name(tmp_path):
    f = _lower(tmp_path, {"a.ts": "const x = await require<T>('pkg');\n"})["a.ts"]
    assert [(i.spec, i.names) for i in f.imports] == [("pkg", [])]
    assert _top(f)[0]["init"]["k"] == "await"


@pytest.mark.parametrize("src", [
    "tag<T>`x`;", "await tag<T>`x`;", "!a.f<T>`x`;", "tag<T, U>`x`;", "x && a.f<T>`x`;",
    "y = tag<T>`${g()}`;",
])
def test_tagged_template_with_type_arguments_is_unknown(tmp_path, src):
    e = _expr(tmp_path, src + "\n")
    found = list(ir.iter_exprs(e))
    assert any(x["k"] == "unknown" for x in found)
    assert not any(x["k"] == "bin" and x["op"] in ("<", ">") for x in found)
    assert ("g()" in src) == any(x["k"] == "call" for x in found)
