"""A router the engine cannot follow lists no routes; the scan says so instead of looking clean."""
import json

import pytest

from checks.jsengine import project, routes_express, routes_hono

E = "const express = require('express');\nconst h = (q, r) => r.json({});\nconst app = express();\napp.get('/ok', h);\n"
H = "import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/ok', (c) => c.text('x'));\n"
NOTE = "no routes were found on"


def _notes(root, files, spec=routes_express):
    files.setdefault("package.json", json.dumps({"dependencies": {"express": "4", "hono": "4"}}))
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    model = project.get_model(root)
    spec.discover(model)
    spec.discover(model)  # a second analyzer asks again: still one note
    return [n for n in model.notes if NOTE in n]


@pytest.mark.parametrize("code, line", [
    ("const [a, b] = [express.Router(), express.Router()];\na.get('/x', h);\nb.get('/y', h);\n", 5),
    ("const rs = {};\nfor (const n of ['a', 'b']) {\n  rs[n] = express.Router();\n  rs[n].get('/x', h);\n}\n", 7),
    ("app.use(express.Router().use(express.json()).get('/x', h));\n", 5),
    ("const r = express.Router();\napp.use('/r', r);\nrequire('some-lib')(r);\n", 5),
    ("const web = require('./web');\nclass R {\n  constructor() {\n    this.r = web.make();\n    this.s = web.Router();\n  }\n}\n", 9),
    ("class R {\n  constructor() {\n    this.r = require('express').Router();\n  }\n}\n", 7),
    ("const web = require('express');\nclass R {\n  constructor() {\n    this.r = web();\n  }\n}\n", 8),
], ids=["array", "computed", "chain", "library", "re-export", "require", "renamed"])
def test_a_router_without_routes_is_noted(tmp_path, js_mode, code, line):
    web = "exports.Router = require('express').Router;\nexports.make = () => 1;\n"
    (note,) = _notes(tmp_path, {"app.js": E + code, "web.js": web})
    assert f"app.js:{line}" in note and "were not checked" in note
    assert note.startswith("no routes were found on 2 routers" if "[a, b]" in code else "no routes were found on 1 router ")


@pytest.mark.parametrize("code", [
    "",
    "const r = express.Router();\nr.get('/x', h);\napp.use('/r', r);\n",
    "const r = express.Router(), s = express.Router();\nr.get('/x', h);\ns.get('/y', h);\napp.use(r, s);\n",
    "const top = express.Router();\nconst r = express.Router();\nr.get('/x', h);\ntop.use('/r', r);\napp.use(top);\n",
    "function mk() {\n  const r = express.Router();\n  r.get('/x', h);\n  return r;\n}\napp.use('/a', mk());\napp.use('/b', mk());\n",
    "const r = express.Router();\nr.route('/x').get(h).post(h);\napp.use(r);\n",
    "class S {\n  r = express.Router();\n  constructor() {\n    this.r.get('/x', h);\n    app.use(this.r);\n  }\n}\nnew S();\n",
    "class R {\n  constructor() {\n    this.router = express.Router();\n    this.router.get('/x', h);\n  }\n}\n"
    "app.use(new R().router);\n",
], ids=["none", "plain", "one-line", "nested", "factory", "route-chain", "field", "constructor"])
def test_a_followed_router_is_not_noted(tmp_path, js_mode, code):
    assert _notes(tmp_path, {"app.js": E + code}) == []


def test_routers_of_an_unloaded_test_file_are_not_noted(tmp_path, js_mode):
    assert _notes(tmp_path, {"app.js": E, "app.test.js": E.replace("app.get('/ok', h);\n", "")}) == []


def test_hono(tmp_path, js_mode):
    kept = H + "const v1 = new Hono().basePath('/v1');\nv1.get('/x', (c) => c.text('x'));\n"
    made = H + "class A {\n  constructor() {\n    this.app = new Hono();\n    this.app.get('/x', (c) => c.text('x'));\n  }\n}\n"
    lost = H + "const [a] = [new Hono()];\na.get('/x', (c) => c.text('x'));\n"
    assert _notes(tmp_path / "a", {"app.js": kept}, routes_hono) == []
    assert _notes(tmp_path / "c", {"app.js": made}, routes_hono) == []
    (note,) = _notes(tmp_path / "b", {"app.js": lost}, routes_hono)
    assert "app.js:4" in note
