"""Routes that only test code makes are marked, counted apart and listed after the app's own; none is left out."""
import json

import pytest

from checks.jsengine import project
from core.html_report import render_html
from core.report import print_console
from enumerator import enumerate_target

E = "const express = require('express');\nconst h = (q, r) => r.json({});\nconst app = express();\n"


def _scan(root, files):
    files.setdefault("package.json", json.dumps({"dependencies": {"express": "4", "fastify": "5"}}))
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    project.reset_cache()
    return enumerate_target(root, force_language="javascript", allow_degraded=True)


def _marked(results):
    return [(r.path, bool(r.meta.get("test_code"))) for x in results for r in x.routes]


ANY = "require(process.env.WHAT);\n"  # may load any file, so a file named as a test is listed too


@pytest.mark.parametrize("rel, more", [("a/x.test.js", ANY), ("a/__tests__/x.js", ANY), ("test/x.js", ""), ("spec/x.spec.js", ANY)])
def test_routes_of_test_files_come_last(tmp_path, js_mode, rel, more, capsys):
    results = _scan(tmp_path, {rel: E + "app.get('/t', h);\n", "z/app.js": E + "app.get('/a', h);\n" + more})
    assert _marked(results) == [("/a", False), ("/t", True)]
    print_console(results)
    shown = capsys.readouterr().out
    assert "routes found: 2 (1 from test code)" in shown and "from test code)" in shown.split("/t ->")[1].splitlines()[0]
    page = render_html(results, tmp_path)
    assert "2 routes (1 from test code)" in page
    assert page.count('data-test="1"') == 1 and page.index('data-test="1"') > page.index(">/a<")


@pytest.mark.parametrize("files", [
    {"test/x.js": E + "app.get('/t', h);\n", "app.js": "require('./test/x');\n"},
    {"a/x.test.js": E + "app.get('/t', h);\n", "app.js": "require('./a/x.test');\n"},
    {"test/x.js": E + "app.get('/t', h);\n", "app.js": ANY},
    {"a/x.test.js": E + "app.get('/t', h);\n", "package.json": json.dumps(
        {"dependencies": {"express": "4"}, "scripts": {"start": "node a/x.test.js"}})},
    {"latest/x.js": E + "app.get('/t', h);\n"},
    {"testing.js": E + "app.get('/t', h);\n"},
], ids=["loaded", "loaded_test_name", "may_be_loaded", "started", "latest", "testing"])
def test_in_doubt_a_route_is_the_apps_own(tmp_path, js_mode, files):
    assert _marked(_scan(tmp_path, files)) == [("/t", False)]


PLUGIN = "module.exports = async function (f) { f.get('/p', async () => ({})); };\n"
F = "const f = require('fastify')();\nf.register(require('../plugin'));\n"


def test_an_app_route_on_a_test_app_is_marked_only_when_the_app_has_it_too(tmp_path, js_mode):
    files = {"plugin.js": PLUGIN, "a/x.test.js": F, "load.js": ANY}
    assert _marked(_scan(tmp_path, files)) == [("/p", False)]
    files["src/app.js"] = F
    assert _marked(_scan(tmp_path, files)) == [("/p", False), ("/p", True)]


def test_other_reports_say_nothing_new(tmp_path, js_mode, capsys):
    results = _scan(tmp_path, {"app.js": E + "app.get('/a', h);\n"})
    print_console(results)
    assert "test code" not in capsys.readouterr().out and "from test code</span>" not in render_html(results, tmp_path)
