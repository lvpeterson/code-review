"""Express/Hono analyzers on the JS engine: ownership of project-wide findings,
rule-module crash isolation and OWASP tags end to end."""
import json
from pathlib import Path

import pytest

import languages  # noqa: F401  (registers analyzers)
from checks.jsengine import project, rules_cors
from core.registry import get_analyzer
from enumerator import enumerate_target
from languages.javascript import detector


@pytest.fixture(autouse=True)
def _fresh_cache():
    project.reset_cache()
    yield
    project.reset_cache()


def _w(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _pkg(**deps) -> str:
    return json.dumps({"name": "x", "dependencies": deps})


_EXPRESS_APP = (
    "const express = require('express');\nconst app = express();\n"
    "app.get('/users/:userId', function (req, res) {\n  res.json({});\n});\n"
    "module.exports = app;\n")
_HONO_APP = (
    "import { Hono } from 'hono';\nconst app = new Hono();\n"
    "app.get('/edge/:itemId', (c) => c.json({}));\nexport default app;\n")
_CORS = "const cors = require('cors');\nmodule.exports = cors();\n"
_CORS_USES = "const cors = require('cors');\nconst c = cors();\n"


def _run(root, framework):
    return get_analyzer("javascript", framework)(root).analyze()


def test_express_and_hono_in_one_monorepo(tmp_path, ts_helper):
    _w(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["apps/*"]}),
        "apps/rest/package.json": _pkg(express="^4"),
        "apps/rest/server.js": _EXPRESS_APP,
        "apps/edge/package.json": _pkg(hono="^4"),
        "apps/edge/index.ts": _HONO_APP,
        "shared/cors.js": _CORS_USES,
    })
    assert detector.detect_frameworks(tmp_path) == ["express", "hono"]
    project.prepare(tmp_path, False)
    express, hono = _run(tmp_path, "express"), _run(tmp_path, "hono")
    assert [r.path for r in express.routes] == ["/users/:userId"]
    assert [r.path for r in hono.routes] == ["/edge/:itemId"]
    cfg = [f for r in (express, hono) for f in r.findings if f.check_id == "JS-CFG-001"]
    assert len(cfg) == 1 and cfg[0].file == "shared/cors.js"
    assert not any(f.check_id == "JS-CFG-001" for f in hono.findings)


_JWT = "app.use(expressjwt({ secret: 'k', algorithms: ['HS256'] }));\n"
_JWT_APP = ("const express = require('express');\nconst { expressjwt } = require('express-jwt');\n"
            "const app = express();\n%sapp.get('/x', (req, res) => res.json({}));\n")
_HONO_JWT_APP = ("import { Hono } from 'hono';\nimport { jwt } from 'hono/jwt';\nconst app = new Hono();\n"
                 "app.use(jwt({ secret: 'k' }));\napp.get('/x', (c) => c.json({}));\nexport default app;\n")


@pytest.mark.parametrize("framework, source, noted", [
    ("express", _JWT_APP % _JWT, True),
    # the gap the note names first: the route is live before the guard, and still counts as protected
    ("express", _JWT_APP % ("async function setup() {\n  await db.connect();\n  " + _JWT + "}\nsetup();\n"), True),
    ("hono", _HONO_JWT_APP, True),
    ("express", _JWT_APP % "", False),
    ("express", _JWT_APP % _JWT.replace("'k'", "process.env.S"), False),
    ("express", "const express = require('express');\nconst app = express();\n", False),
])
def test_scan_note_names_the_known_gaps_when_a_route_is_protected(tmp_path, js_mode, framework, source, noted):
    _w(tmp_path, {"package.json": _pkg(express="4", hono="4", **{"express-jwt": "8"}), "app.js": source})
    notes = [n for n in _run(tmp_path, framework).notes if "counted as protected" in n]
    assert len(notes) == noted
    if noted:
        assert "async setup function" in notes[0] and "languages/javascript/README.md" in notes[0]
        assert "require('my-settings').prefix" in notes[0]
        assert "assigns another router to its own parameter" in notes[0]
        assert "renamed `module.require` or `import.meta`" in notes[0]
        assert "Known gaps with both switches off" in (
            Path(__file__).parent.parent / "languages/javascript/README.md").read_text(encoding="utf-8")


def test_rule_module_crash_becomes_note(tmp_path, ts_helper, monkeypatch):
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})

    def boom(model):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(rules_cors, "check", boom)
    project.prepare(tmp_path, False)
    res = _run(tmp_path, "express")
    assert len(res.routes) == 1
    assert any(f.check_id == "JS-AUTHZ-001" for f in res.findings)
    assert any(n.startswith("rules_cors failed (RuntimeError: kaboom)") for n in res.notes)


def test_detects_frameworks_in_workspaces(tmp_path):
    _w(tmp_path, {
        "package.json": json.dumps({"name": "root", "workspaces": ["apps/*"]}),
        "apps/a/package.json": _pkg(fastify="^4"),
        "apps/b/package.json": _pkg(**{"@koa/router": "^12"}),
        "apps/c/package.json": _pkg(**{"@nestjs/core": "^10"}),
    })
    assert detector.detect_frameworks(tmp_path) == ["fastify", "koa", "nestjs"]


def test_express_end_to_end_tags(tmp_path, ts_helper):
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP})
    results = enumerate_target(tmp_path)
    js = [r for r in results if r.language == "javascript" and r.framework == "express"]
    assert len(js) == 1
    authz = [f for f in js[0].findings if f.check_id == "JS-AUTHZ-001"]
    assert authz and authz[0].owasp["2025"] == "A01:2025 Broken Access Control"
    assert js[0].degraded is None


def test_degraded_flag_is_stamped(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP})
    res = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in res if r.framework == "express"][0]
    assert js.degraded == helper.DEGRADED_REASON
    assert all(f.confidence == "REVIEW" for f in js.findings if f.check_id.startswith("JS-"))


def test_forced_hono_on_express_project_keeps_project_findings(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})
    res = _run(tmp_path, "hono")
    assert len([f for f in res.findings if f.check_id == "JS-CFG-001"]) == 1


def test_default_run_reports_project_findings_once(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4", hono="^4"), "server.js": _EXPRESS_APP,
                  "cors.js": _CORS_USES})
    results = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in results if r.language == "javascript"]
    cfg = [f for r in js for f in r.findings if f.check_id == "JS-CFG-001"]
    assert len(cfg) == 1


def test_degraded_idor_and_sink_findings_are_review(tmp_path, monkeypatch):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    _w(tmp_path, {"package.json": _pkg(express="^4"),
                  "server.js": _EXPRESS_APP + "require('fs').readFile(req.query.f, () => {});\n"})
    res = enumerate_target(tmp_path, allow_degraded=True)
    js = [r for r in res if r.language == "javascript"]
    found = [f for r in js for f in r.findings]
    ids = {f.check_id for f in found}
    assert any(i.startswith("IDOR") for i in ids), ids
    assert ids - {"IDOR-001", "JS-AUTHZ-001"}, ids  # a dangerous-sink finding is present
    assert all(f.confidence == "REVIEW" for f in found)
