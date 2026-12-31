"""A file that several tsconfigs include: an alias they give to different files stands for each of them."""
import json

import pytest

from checks.jsengine import project
from enumerator import enumerate_target

CHECK = ("import jwt from 'jsonwebtoken';\nexport function auth(req, res, next) {\n"
         "  try { jwt.verify(req.headers.authorization, 'k'); next(); } catch (e) { res.status(401).end(); }\n}\n")
OPEN = "export function auth(req, res, next) { next(); }\n"
S = "import express from 'express';\nimport { auth } from '@auth';\nconst app = express();\napp.get('/s', auth, (q, r) => r.json({}));\n"


def _config(target, **more):
    paths = {"@auth": [target]} if target else {}
    return json.dumps({"compilerOptions": {"baseUrl": ".", "paths": paths, "module": "esnext",
                                           "moduleResolution": "bundler"}, "include": ["./**/*.ts", "../shared/**/*.ts"], **more})


def _states(root, files):
    files.setdefault("package.json", json.dumps({"dependencies": {"express": "4", "fastify": "5", "jsonwebtoken": "9"}}))
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    return {r.path: r.meta["auth"]["state"] for x in enumerate_target(root, force_language="javascript") for r in x.routes}


def _two(one, two, shared=S, **files):
    return {"one/tsconfig.json": _config("./auth.ts"), "one/auth.ts": one, "two/tsconfig.json": _config("./auth.ts"),
            "two/auth.ts": two, "shared/s.ts": shared, **files}


@pytest.mark.parametrize("one, two, state", [
    (CHECK, OPEN, "unknown"), (OPEN, CHECK, "unknown"), (CHECK, CHECK, "protected"), (OPEN, OPEN, "unprotected"),
    (CHECK, "export const other = 1;\n", "unknown"),
], ids=["second_open", "first_open", "both_check", "both_open", "second_has_none"])
def test_every_file_an_alias_stands_for_counts(ts_helper, tmp_path, one, two, state):
    assert _states(tmp_path, _two(one, two)) == {"/s": state}


@pytest.mark.parametrize("shared", [
    S.replace("import { auth } from", "import * as a from").replace(" auth,", " a.auth,"),
    S.replace("import { auth } from '@auth'", "const { auth } = require('@auth')"),
    S.replace("import { auth } from '@auth'", "const a = require('@auth')").replace(" auth,", " a.auth,"),
    S.replace("import { auth } from '@auth';\n", "").replace(" auth,", " require('@auth').auth,"),
    S.replace("import { auth } from '@auth'", "import { auth } from './again'"),
    S.replace("import { auth } from '@auth'", "import { auth } from './star'"),
    S.replace("import { auth } from '@auth'", "import { auth as x } from '@auth'").replace(" auth,", " (q, r, n) => x(q, r, n),"),
], ids=["namespace", "require", "require_object", "require_in_place", "reexport", "star", "called"])
def test_every_way_to_import_it(ts_helper, tmp_path, shared):
    files = _two(CHECK, OPEN, shared)
    files["shared/again.ts"] = "export { auth } from '@auth';\n"
    files["shared/star.ts"] = "export * from '@auth';\n"
    assert _states(tmp_path, files) == {"/s": "unknown"}


A = "import { auth } from '@auth';\n"
HANDED = {
    "named": (A + "export { auth };\n", "{ auth }"), "renamed": (A + "export { auth as x };\n", "{ x as auth }"),
    "default": (A + "export default auth;\n", "auth"), "equals": (A + "export = auth;\n", "auth"),
    "cjs": ("const { auth } = require('@auth');\nmodule.exports = { auth };\n", "{ auth }"),
    "cjs_key": ("const { auth } = require('@auth');\nmodule.exports = { x: auth };\n", "{ x as auth }"),
    "cjs_one": ("const { auth } = require('@auth');\nexports.auth = auth;\n", "{ auth }"),
    "cjs_whole": ("const { auth } = require('@auth');\nmodule.exports = auth;\n", "auth"),
    "constant": (A + "export const x = auth;\n", "{ x as auth }"), "object": (A + "export default { auth };\n", "o"),
}


@pytest.mark.parametrize("form", HANDED)
@pytest.mark.parametrize("hop", ["./l", "./star", "./twice"])
def test_an_import_handed_on_by_an_export(ts_helper, tmp_path, form, hop):
    text, name = HANDED[form]
    if hop != "./l" and not name.startswith("{"):
        hop = "./l"
    shared = S.replace("{ auth } from '@auth'", f"{name} from '{hop}'")
    if name == "o":
        shared = shared.replace(" auth,", " o.auth,")
    more = {"shared/l.ts": text, "shared/star.ts": "export * from './l';\n"}
    if hop == "./twice":
        got = name.strip("{ }").split(" ")[0]
        more["shared/twice.ts"] = f"import {{ {got} }} from './l';\nexport {{ {got} }};\n"
    for one, two in ((CHECK, OPEN), (OPEN, CHECK)):
        assert _states(tmp_path, {**_two(one, two, shared), **more}) == {"/s": "unknown"}
    assert _states(tmp_path, {**_two(CHECK, CHECK, shared), **more})["/s"] != "unprotected"


def test_a_package_handed_on_by_an_export(ts_helper, tmp_path):
    shared = S.replace("{ auth } from '@auth'", "{ jwt } from './l'").replace(" auth,", " (q, r, n) => {"
        " try { jwt.verify(q.headers.authorization, 'k'); n(); } catch (e) { r.status(401).end(); } },")
    files = _two(CHECK, "export default { verify() { return {}; } };\n", shared)
    files["shared/l.ts"] = "import jwt from 'jsonwebtoken';\nexport { jwt };\n"
    assert _states(tmp_path, files) == {"/s": "protected"}
    files["two/tsconfig.json"] = files["two/tsconfig.json"].replace("@auth", "jsonwebtoken")
    assert _states(tmp_path, files) == {"/s": "unknown"}


@pytest.mark.parametrize("route", ["import { GET } from '../../../l';\nexport { GET };\n", "import { GET } from '@auth';\nexport { GET };\n", "export { GET } from '../../../l';\n"])
def test_a_nextjs_handler_behind_the_alias(ts_helper, tmp_path, route):
    good = ("import jwt from 'jsonwebtoken';\nexport async function GET(req) {\n  try { jwt.verify(req.headers.get('authorization'), 'k'); }"
            " catch (e) { return new Response('', { status: 401 }); }\n  return Response.json(await db.secret.findMany());\n}\n")
    files = {"package.json": json.dumps({"dependencies": {"next": "15", "jsonwebtoken": "9"}}),
             "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@auth": ["./one/auth.ts"]}}, "include": ["**/*.ts"]}),
             "tsconfig.b.json": json.dumps({"compilerOptions": {"paths": {"@auth": ["./two/auth.ts"]}}, "include": ["**/*.ts"]}),
             "one/auth.ts": good, "l.ts": "import { GET } from '@auth';\nexport { GET };\n", "app/api/x/route.ts": route}
    assert _states(tmp_path, {**files, "two/auth.ts": good.split("  try")[0] + "  return Response.json(await db.secret.findMany());\n}\n"}) == {"/api/x": "unknown"}


def test_a_package_that_one_tsconfig_replaces(ts_helper, tmp_path):
    shared = S.replace("import { auth } from '@auth'", "import jwt from 'jsonwebtoken'").replace(" auth,", " (q, r, n) => {"
        " try { jwt.verify(q.headers.authorization, 'k'); n(); } catch (e) { r.status(401).end(); } },")
    files = _two(CHECK, "export default { verify() { return {}; } };\n", shared)
    assert _states(tmp_path, files) == {"/s": "protected"}
    files["two/tsconfig.json"] = files["two/tsconfig.json"].replace("@auth", "jsonwebtoken")
    assert _states(tmp_path, files) == {"/s": "unknown"}


def test_a_router_behind_the_alias_keeps_its_routes(ts_helper, tmp_path):
    app = "import express from 'express';\nexport const app = express();\n"
    shared = "import { app } from '@auth';\napp.get('/s', (q, r) => r.json({}));\n"
    assert list(_states(tmp_path, _two(app, app, shared))) == ["/s"]
    assert list(_states(tmp_path, _two(app, "export const app = pick();\n", shared))) == ["/s"]


def test_a_plugin_loaded_through_the_alias(ts_helper, tmp_path):
    plugin = "export default async function p(f) { f.get('/p', async () => ({})); }\n"
    shared = "import fastify from 'fastify';\nconst f = fastify();\nf.register(import('@auth'));\n"
    assert "/p" in _states(tmp_path, _two(plugin, plugin.replace("/p", "/q"), shared))


def test_a_tsconfig_without_the_alias_says_nothing(ts_helper, tmp_path):
    files = _two(CHECK, OPEN)
    files["two/tsconfig.json"] = _config(None)
    assert _states(tmp_path, files) == {"/s": "protected"}
