"""JS-CFG-001 CORS rule on the IR; every test runs on both frontends (js_mode)."""
from checks.jsengine import project, rules_cors

_EX = "const express = require('express');\nconst cors = require('cors');\nconst app = express();\n"
_HONO = "import { Hono } from 'hono'\nimport { cors } from 'hono/cors'\nconst app = new Hono()\n"


def _run(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return rules_cors.check(project.get_model(tmp_path))


def _one(tmp_path, src):
    f = _run(tmp_path, {"server.js": src})
    assert len(f) == 1, f
    return f[0]


def test_bare_cors_call_is_flagged(tmp_path, js_mode):
    f = _one(tmp_path, _EX + "app.use(cors());\n")
    assert (f.check_id, f.severity, f.title, f.line) == ("JS-CFG-001", "medium", "CORS allows any origin", 4)
    assert (f.confidence == "REVIEW") == (js_mode == "degraded")


def test_bare_cors_call_is_flagged_hono(tmp_path, js_mode):
    assert _one(tmp_path, _HONO + "app.use('*', cors())\n").check_id == "JS-CFG-001"


def test_cors_with_specific_origin_is_not_flagged(tmp_path, js_mode):
    assert not _run(tmp_path, {"server.js": _EX + "app.use(cors({ origin: 'https://example.com' }));\n"})


def test_cors_with_specific_origin_is_not_flagged_hono(tmp_path, js_mode):
    assert not _run(tmp_path, {"server.js": _HONO + "app.use(cors({ origin: 'https://example.com' }))\n"})


def test_array_and_regex_origins_not_flagged(tmp_path, js_mode):
    assert not _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: ['https://a.example', 'https://b.example'] }));\n"
                               "app.use(cors({ origin: /\\.example\\.com$/ }));\n"})


def test_star_and_true_origin_flagged(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: '*' }));\napp.use(cors({ origin: true }));\n"})
    assert [x.line for x in f] == [4, 5]


def test_reflected_origin_function_flagged(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: (origin) => origin }));\n"
                        "app.use(cors({ origin: function (o) { return true; } }));\n"
                        "app.use(cors({ origin: (o, cb) => cb(null, true) }));\n"})
    assert [x.line for x in f] == [4, 5, 6]
    assert all((x.confidence == "REVIEW") == (js_mode == "degraded") for x in f)


def test_hono_reflected_origin_flagged(tmp_path, js_mode):
    assert _one(tmp_path, _HONO + "app.use(cors({ origin: (origin) => origin }))\n").check_id == "JS-CFG-001"


def test_origin_function_with_other_body_is_review(tmp_path, js_mode):
    f = _one(tmp_path, _EX + "app.use(cors({ origin: (o) => o.endsWith('.example.com') ? o : false }));\n")
    assert f.confidence == "REVIEW"


def test_credentials_raises_severity(tmp_path, js_mode):
    f = _one(tmp_path, _EX + "app.use(cors({ origin: '*', credentials: true }));\n")
    assert f.severity == "high"


def test_credentials_with_specific_origin_not_flagged(tmp_path, js_mode):
    assert not _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: 'https://a.example', credentials: true }));\n"})


def test_options_object_in_variable_is_evaluated(tmp_path, js_mode):
    f = _one(tmp_path, _EX + "const opts = { origin: '*', credentials: true };\napp.use(cors(opts));\n")
    assert (f.severity, f.line) == ("high", 5)
    assert not _run(tmp_path / "b", {"b.js": _EX + "const opts = { origin: 'https://a.example' };\napp.use(cors(opts));\n"})


def test_unresolvable_options_is_review(tmp_path, js_mode):
    f = _one(tmp_path, _EX + "function mk(opts) { return cors(opts); }\n")
    assert (f.confidence, f.severity) == ("REVIEW", "medium")


def test_spread_and_call_options_are_review(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _EX + "const base = {};\napp.use(cors({ ...base }));\napp.use(cors(loadOptions()));\n"})
    assert [(x.line, x.confidence) for x in f] == [(5, "REVIEW"), (6, "REVIEW")]


def test_cors_call_inside_function_in_other_file(tmp_path, js_mode):
    f = _run(tmp_path, {"lib/cfg.js": "const cors = require('cors');\nexports.mw = function () { return cors(); };\n"})
    assert len(f) == 1 and f[0].file == "lib/cfg.js"


def test_non_cors_call_not_flagged(tmp_path, js_mode):
    assert not _run(tmp_path, {"a.js": "function cors() {}\ncors();\n"})


def test_match_all_regex_origin_flagged(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: /.*/ }));\napp.use(cors({ origin: /^.*$/ }));\n"
                        "app.use(cors({ origin: [ 'https://a.example', /.*/ ] }));\n"})
    assert [x.line for x in f] == [4, 5, 6]


def test_specific_regex_and_star_array_element_not_flagged(tmp_path, js_mode):
    assert not _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: /^https:\\/\\/a\\.example$/ }));\n"
                               "app.use(cors({ origin: ['*'] }));\n"})


def test_two_calls_on_one_line_each_evaluated(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _EX + "app.use(cors({ origin: 'https://x.example' })); app.use(cors());\n"})
    assert len(f) == 1 and f[0].line == 4


_KOA = "const Koa = require('koa');\nconst cors = require('@koa/cors');\nconst app = new Koa();\n"


def test_koa_cors_default_is_flagged(tmp_path, js_mode):
    f = _one(tmp_path, _KOA + "app.use(cors());\n")
    assert (f.check_id, f.severity, f.line) == ("JS-CFG-001", "medium", 4)
    assert "any origin" in f.description


def test_koa_cors_credentials_without_origin_is_reflected(tmp_path, js_mode):
    f = _run(tmp_path, {"a.js": _KOA + "app.use(cors({ credentials: true }));\napp.use(cors({ credentials: flag }));\n"
                        "app.use(cors({ allowMethods: 'GET' }));\n"})
    assert [(x.line, x.severity) for x in f] == [(4, "high"), (5, "high"), (6, "medium")]
    assert "reflect" in f[0].description and "reflect" in f[1].description and "reflect" not in f[2].description
    assert not _run(tmp_path / "b", {"b.js": _KOA + "app.use(cors({ origin: 'https://a.example', credentials: true }));\n"})
