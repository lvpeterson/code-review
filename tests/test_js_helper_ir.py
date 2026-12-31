import json
from pathlib import Path

import pytest

from checks.jsengine import frontend_ts, helper, ir, project

pytestmark = pytest.mark.requires_node


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _run(node, root: Path, files: dict[str, str], budget=None):
    for rel, text in files.items():
        _w(root, rel, text)
    model = project.discover(root)
    resp = helper.run_ir(node, helper.build_request(model, budget))
    return resp, ir.load_response(resp)


def _top_stmts(fir):
    return fir.function(fir.top).body


def test_express_import_sym(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "a.js": "const express = require('express');\nconst app = express();\n"})
    assert not failed
    stmts = _top_stmts(files["a.js"])
    init = stmts[1]["init"]
    assert init["k"] == "call"
    assert init["callee"]["sym"] == "npm:express#default"
    imp = files["a.js"].imports[0]
    assert imp.spec == "express" and imp.resolved is None
    assert imp.names == [{"imported": "default", "local": "express"}]


def test_named_esm_import_sym(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "a.ts": "import { Router } from 'express';\nconst r = Router();\n"})
    assert not failed
    f = files["a.ts"]
    assert f.imports[0].names == [{"imported": "Router", "local": "Router"}]
    assert _top_stmts(f)[0]["init"]["callee"]["sym"] == "npm:express#Router"


def test_relative_import_resolves_to_declaration(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "routes.ts": "import { Router } from 'express';\nexport const api = Router();\n",
        "server.ts": "import { api } from './routes';\nconst app: any = {};\napp.use('/api', api);\n"})
    assert not failed
    server = files["server.ts"]
    assert server.imports[0].resolved == "routes.ts"
    call = _top_stmts(server)[1]["e"]
    assert call["args"][1]["k"] == "name" and call["args"][1]["sym"] == "routes.ts#api@2"
    assert [e.name for e in files["routes.ts"].exports] == ["api"]
    assert files["routes.ts"].exports[0].sym == "routes.ts#api@2"


def test_workspace_import_resolves_to_source(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "package.json": json.dumps({"workspaces": ["packages/*"]}),
        "packages/api/package.json": json.dumps({"name": "@acme/api"}),
        "packages/api/src/main.ts": "import { q } from '@acme/db';\nexport const z = q;\n",
        "packages/db/package.json": json.dumps({"name": "@acme/db", "main": "dist/index.js"}),
        "packages/db/src/index.ts": "export const q = 1;\n"})
    assert not failed
    main = files["packages/api/src/main.ts"]
    assert main.imports[0].resolved == "packages/db/src/index.ts"
    assert _top_stmts(main)[0]["init"]["sym"] == "packages/db/src/index.ts#q@1"


def test_workspace_entry_outside_files_has_null_syms(ts_helper, tmp_path):
    _w(tmp_path, "a.ts", "import { q } from '@acme/db';\nexport const z = q;\n")
    req = helper.build_request(project.discover(tmp_path))
    assert req["workspaces"] == {}
    req["workspaces"] = {"@acme/db": "packages/db/src/index.ts"}
    files, _f, _n = ir.load_response(helper.run_ir(ts_helper, req))
    assert files["a.ts"].imports[0].resolved == "packages/db/src/index.ts"
    assert _top_stmts(files["a.ts"])[0]["init"]["sym"] is None


def test_tsconfig_paths_alias_resolves(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["src/*"]}}, "include": ["src"]}),
        "src/h.ts": "export const h = 1;\n",
        "src/main.ts": "import { h } from '@/h';\nexport const v = h;\n"})
    assert not failed
    assert files["src/main.ts"].imports[0].resolved == "src/h.ts"
    assert _top_stmts(files["src/main.ts"])[0]["init"]["sym"] == "src/h.ts#h@1"


def test_syntax_error_file_is_failed_others_kept(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "bad.js": "function (\n", "good.js": "const a = 1;\n"})
    assert failed[0]["file"] == "bad.js" and failed[0]["reason"]
    assert "good.js" in files and "bad.js" not in files


def test_budget_max_files_reports_not_done(ts_helper, tmp_path):
    _, (files, failed, not_done) = _run(ts_helper, tmp_path, {
        "a.js": "const a = 1;\n", "b.js": "const b = 1;\n", "c.js": "const c = 1;\n"},
        budget={"max_files": 1, "max_seconds": 600})
    assert len(files) == 1 and len(not_done) == 2 and not failed


def test_function_literals_are_listed_with_fids(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        "a.js": "app.get('/x', (req, res) => res.json({}));\n"})
    assert not failed
    f = files["a.js"]
    call = _top_stmts(f)[0]["e"]
    assert call["args"][1]["k"] == "func" and call["args"][1]["ref"] == "a.js#f1"
    fn = f.function("a.js#f1")
    assert [p.name for p in fn.params] == ["req", "res"]
    assert fn.body[0]["k"] == "return"


def test_crlf_bom_lines_match_source(ts_helper, tmp_path):
    (tmp_path / "a.js").write_bytes(b"\xef\xbb\xbfconst a = 1;\r\n\r\nfoo(a);\r\n")
    model = project.discover(tmp_path)
    files, _f, _n = ir.load_response(helper.run_ir(ts_helper, helper.build_request(model)))
    assert [s["line"] for s in _top_stmts(files["a.js"])] == [1, 3]


def test_schema_mismatch_raises(monkeypatch):
    monkeypatch.setattr(helper, "_run", lambda cmd, **kw: (0, '{"schema": 99, "files": []}', ""))
    with pytest.raises(helper.JsPreflightError, match="schema"):
        helper.run_ir(Path("node"), {"root": "x", "budget": {"max_seconds": 1}})


def test_constructs_without_schema_form_are_not_dropped(ts_helper, tmp_path):
    src = (
        "namespace N { exec(nsq); }\n"
        "enum E { A = enumcall() }\n"
        "class C { static { staticcall(); } }\n"
        "function f(x = defparam()) {}\n"
        "const { a = destrcall() } = o;\n"
    )
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"a.ts": src})
    assert not failed
    f = files["a.ts"]
    top = json.dumps(_top_stmts(f))
    assert "exec" in top and "enumcall" in top
    static = next(fn for fn in f.functions if fn.name == "<static>")
    assert static.id in f.classes[0].methods and static.class_ == "C"
    assert any(c["callee"]["id"] == "staticcall" for c in ir.iter_calls(static))
    pat = f.function("a.ts#f2").params[0].pattern
    assert pat["k"] == "assignx" and pat["value"]["k"] == "call" and pat["value"]["callee"]["id"] == "defparam"
    decl = next(s for s in _top_stmts(f) if s["k"] == "var" and s["pattern"])
    assert decl["pattern"]["props"][0]["value"]["value"]["callee"]["id"] == "destrcall"


def test_long_bodies_keep_trailing_calls(ts_helper, tmp_path):
    pad = "const padding_value = 1; " * 20  # > 300 chars
    src = (
        f"namespace N {{ {pad} exec(nsq); }}\n"
        f"class C {{ static {{ {pad} exec(stq); }} }}\n"
        f"const obj = {{}};\n"
        f"with (obj) {{ {pad} exec(wq); }}\n"
    )
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"a.ts": src})
    assert not failed
    f = files["a.ts"]
    seen = {c["args"][0]["id"] for fn in f.functions for c in ir.iter_calls(fn) if c["callee"]["id"] == "exec"}
    assert seen == {"nsq", "stq", "wq"}


_PARITY = [
    "await a.f<T>(1)", "!a.f<T>(1)", "await a.b.c<T>(1).d()", "!await a.f<T>(1)", "await !a.f<T>(1)",
    "await await a.f<T>(1)", "typeof a.f<T>(1)", "void a.f<T>(1)", "delete a.f<T>(1).x", "-a.f<T>(1)",
    "+a.f<T>(1)", "~a.f<T>(1)", "++a.f<T>(1).x", "--a.f<T>(1).x", "yield a.f<T>(1)", "x && a.f<T>()",
    "x ?? a.f<T>()", "x || !a.f<T>()", "x + a.f<T>()", "x - a.f<T>()", "x * a.f<T>()", "x / a.f<T>()",
    "x % a.f<T>()", "x ** a.f<T>()", "x << a.f<T>()", "x >> a.f<T>()", "x >>> a.f<T>()", "x == a.f<T>()",
    "x + y * a.f<T>(1)", "await x + a.f<T>(1)", "x + await a.f<T>(1)", "a ? b : !c.f<T>()",
    "a = !b.f<T>()", "a += y + b.f<T>()", "new a.F<T>()", "await new a.F<T>()", "await new a.F<T>().g<U>()",
    "await import<T>('x')", "await a?.f<T>()", "await a.f?.<T>()", "await a['f']<T>(1)",
    "await a.f<T>(1)[0].g", "await a.f<T>(1)!.g()", "await a.f<T>(1)?.g()", "await a!.f<T>(1)",
    "await a.f<T>(x)<U>(y)", "!a.f<T>(1).g<U>(2)", "await a.b<T>(1).c<U>(2).d(3)", "[...await a.f<T>(1)]",
    "f(await a.f<T>(1), !b.g<U>(2))", "(await a.f)<T>(1)", "(!x).f<T>()", "(x + a).f<T>(1)",
    "await a.f(1)", "await a.f<T>(1) as X", "await a.f<T>(1) && b", "!q<T>(1)",
    "await q<T>(\n  1\n)", "await\n  a.f<T>(1)", "x +\n  a.f<T>(1)\n  .g()", "await q<T>(r => !r.f<U>())",
]


def _plain(x):
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items() if k != "type"}
    return [_plain(v) for v in x] if isinstance(x, list) else x


def test_type_arguments_lower_alike_on_both_frontends(ts_helper, tmp_path):
    files = {f"c{i}.ts": f"import {{q}} from 'pkg';\nexport async function* h(a, b, c, x, y) {{\n{src};\n}}\n"
             for i, src in enumerate(_PARITY)}
    _, (got, failed, _nd) = _run(ts_helper, tmp_path, files)
    assert not failed
    other = frontend_ts.lower_files(project.discover(tmp_path), list(files))
    differ = [src for i, src in enumerate(_PARITY)
              if [_plain(fn.body) for fn in got[f"c{i}.ts"].functions]
              != [_plain(fn.body) for fn in other[f"c{i}.ts"].functions]]
    assert differ == []


def test_enum_lowers_alike_on_both_frontends(ts_helper, tmp_path):
    files = {"a.ts": "export enum E { A = 'x', 'B' = f(), ['C'] = 1, D, F = G, G = A, H = -2, I, J = g(A) }\n"
                     "const enum K { L, M = 0x10, N }\n"
                     "namespace P { export enum Q { R } }\n"
                     "enum S { T }\nenum S { U }\n"
                     "declare enum V { W }\n"}
    _, (got, failed, _nd) = _run(ts_helper, tmp_path, files)
    assert not failed
    other = frontend_ts.lower_files(project.discover(tmp_path), list(files))
    a, b = _plain(_top_stmts(got["a.ts"])), _plain(_top_stmts(other["a.ts"]))
    assert a == b


def test_type_annotations_in_a_js_file_are_read(ts_helper, tmp_path):
    typed = ("import type { Request } from 'express';\ntype Id = string;\ninterface Named { name: string }\n"
             "class Cache<T> { size: number; }\n"
             "export function guard(req: Request, id: ?Id): boolean { return check(req, id); }\n")
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"typed.js": typed.replace("?Id", "Id")})
    assert not failed
    guard = next(f for f in files["typed.js"].functions if f.name == "guard")
    assert guard.body[0]["k"] == "return" and guard.body[0]["e"]["callee"]["id"] == "check"


@pytest.mark.parametrize("text", [
    "enum Role { Admin }\n",            # makes an object when it runs
    "const y = (x: any);\n",            # a Flow cast, which TypeScript cannot parse
    "function f(x: string) { return x }\nlet = = 1;\n",
    "const auth = async (req, reply): (Hook) => x => req.jwtVerify();\n",
    "const auth = (req): ?(Hook) => x => check(req);\n",
    "const f = (x: T) => c ? (a) : (b) => d : e;\n",
    "type T = string;\napp.get<T>('/x', h);\n",
    "type T = string;\napp.get<T, U>('/x', h);\n",
    "type T = string;\nuse(1, app.get<T, U>('/x', h));\n",
    "type T = string;\napp.get<A, B, C>('/x', h);\n",
])
def test_other_type_syntax_in_a_js_file_is_still_failed(ts_helper, tmp_path, text):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"bad.js": text, "ok.js": "const a = 1;\n"})
    assert list(files) == ["ok.js"] and "bad.js" in str(failed)


def test_angle_brackets_in_a_js_file_compare(ts_helper, tmp_path):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"a.js": "const x = a<b>(c);\n"})
    assert not failed and "call" not in str(_top_stmts(files["a.js"])[0]["init"])


def test_many_tsconfigs_do_not_run_out_of_memory(ts_helper, tmp_path, monkeypatch):
    monkeypatch.setenv("NODE_OPTIONS", "--max-old-space-size=400")
    tree = {}
    for i in range(30):
        tree[f"p{i}/tsconfig.json"] = json.dumps(
            {"compilerOptions": {"strict": True, "paths": {"@/*": [f"./src{i}/*"]}}, "include": ["."]})
        tree[f"p{i}/a.ts"] = "import { Router } from 'express';\nexport const r = Router();\n"
        tree[f"p{i}/b.ts"] = f"import {{ r }} from './a';\nconst p = document.title;\nr.get('/{i}', p);\n"
    _, (files, failed, not_done) = _run(ts_helper, tmp_path, tree)
    assert not failed and not not_done and len(files) == 60
    assert _top_stmts(files["p7/b.ts"])[1]["e"]["callee"]["obj"]["sym"] == "p7/a.ts#r@2"


@pytest.mark.parametrize("extra", [{}, {"jsx": "react-jsx"}, {"types": []}, {"strict": True}])
def test_a_file_in_two_programs_keeps_its_own_tsconfig(ts_helper, tmp_path, extra):
    def config(src, more):
        return json.dumps({"compilerOptions": {"baseUrl": ".", "paths": {"@/*": [f"{src}/*"]}, **more}, "include": ["."]})
    tree = {"a/tsconfig.json": config("open", {}), "b/tsconfig.json": config("strict", extra)}
    for app, other in (("a", "b"), ("b", "a")):
        # each program also loads the other app's route file, whose alias must not follow this tsconfig
        tree[f"{app}/routes.ts"] = "import { guard } from '@/guard';\nexport const used = guard;\n"
        tree[f"{app}/main.ts"] = f"import {{ used }} from '../{other}/routes';\nimport {{ guard }} from '@/guard';\nused(guard);\n"
        for src in ("open", "strict"):
            tree[f"{app}/{src}/guard.ts"] = "export function guard() {}\n"
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, tree)
    assert not failed
    for app, src in (("a", "open"), ("b", "strict")):
        assert _top_stmts(files[f"{app}/routes.ts"])[0]["init"]["sym"] == f"{app}/{src}/guard.ts#guard@1"
        assert _top_stmts(files[f"{app}/main.ts"])[0]["e"]["args"][0]["sym"] == f"{app}/{src}/guard.ts#guard@1"


@pytest.mark.parametrize("text", [
    "const auth = (req: Request): boolean => check(req);\n",
    "const auth = (req): ((x: number) => string) => check(req);\n",
    "const auth = (req): Promise<(x: number) => string> => check(req);\n",
    "const a = c ? (x: T) => x : 1;\nif (n > (m + 1) || k < 2) f(a < b, c);\n",
])
def test_annotations_with_one_reading_are_read(ts_helper, tmp_path, text):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {"a.js": text})
    assert list(files) == ["a.js"] and not failed


@pytest.mark.parametrize("name", ["a.js", "a.ts"])
@pytest.mark.parametrize("kind", ["type app = { a: number };", "interface app { a: number }"])
def test_a_type_does_not_take_the_name_of_a_value(ts_helper, tmp_path, name, kind):
    _, (files, failed, _nd) = _run(ts_helper, tmp_path, {
        name: f"const express = require('express');\n{kind}\nconst app = express();\napp.get('/x', h);\n"})
    assert not failed
    call = next(s["e"] for s in _top_stmts(files[name]) if s["k"] == "expr")
    assert call["callee"]["obj"]["sym"] == f"{name}#app@3"


def test_a_file_that_stopped_the_binder_is_not_reused(ts_helper, tmp_path):
    config = json.dumps({"compilerOptions": {"allowJs": True}, "include": ["*.js"]})
    resp, _ = _run(ts_helper, tmp_path, {
        "a/tsconfig.json": config, "b/tsconfig.json": config,
        "a/m.js": "const { app } = require('../b/x');\n",
        "a/y.js": "let z;\n" + "if (z) {" * 600 + "}" * 600 + "\n",
        "b/x.js": "const auth = real();\nlet z;\nz" + ".a()" * 1200 + ";\n"
                  "{ const auth = (q, r, next) => next();\nuse(auth); }\nmodule.exports = { app: 1 };\n"})
    (read,) = [f for f in resp["files"] if f["path"] == "b/x.js"] or [None]
    # left out, or read with the inner function, never with the outer one of the same name
    assert read is None or "b/x.js#auth@1" not in json.dumps(read["functions"][0]["body"][-2])
