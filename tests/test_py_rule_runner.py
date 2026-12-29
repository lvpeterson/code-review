import copy

import pytest

import enumerator
from checks.py import merge, rulebase, rules
from checks.py import taint_tables as T
from checks.py.project import clear_project_cache, get_project
from core.models import EntryPoint, ScanResult, Route
from languages.python import lambda_analyzer
from pyfix import make_tree
from pyrules import crashing_rule, finding_rule, ids, inject
from pytaint import run

FLASK_APP = (
    "from flask import Flask, jsonify\n"            # 1
    "app = Flask(__name__)\n"                        # 2
    "X = 1\n"                                        # 3
    "@app.route('/a')\n"                             # 4
    "def a():\n"                                     # 5
    "    v = 1\n"                                    # 6
    "    return jsonify({'v': v})\n"                 # 7
)
FASTAPI_APP = (
    "from fastapi import FastAPI\n"
    "api = FastAPI()\n"
    "@api.get('/f')\n"
    "def f():\n"
    "    return {}\n"
)
LAMBDA_HTTP = (
    "def handler(event, context):\n"                 # 1
    "    m = event['httpMethod']\n"                  # 2
    "    return {'statusCode': 200}\n"               # 3
    "\n"                                             # 4
    "def other(event, context):\n"                   # 5
    "    for r in event['Records']:\n"               # 6
    "        print(r['body'])\n"                     # 7
    "    return 1\n"                                 # 8
    "Z = 1\n"                                        # 9
)


def scan(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    return [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]


def all_findings(results):
    return [f for r in results for f in r.findings]


def failure_notes(results):
    return [n for r in results for n in r.notes if "rule(s) failed" in n]


# -- runner and notes -----------------------------------------------------------------------


def test_crashing_rule_keeps_others_and_adds_one_note(tmp_path, monkeypatch):
    inject(monkeypatch, code=(crashing_rule("bad_code"), finding_rule("PY-T-001", "app.py", 3)),
           framework=(crashing_rule("bad_framework"),))
    results = scan(tmp_path, {"requirements.txt": "flask\nfastapi\n", "app.py": FLASK_APP,
                              "api.py": FASTAPI_APP})
    assert {r.framework for r in results} >= {"flask", "fastapi"}
    assert len(ids(all_findings(results), "PY-T-001")) == 1
    notes = failure_notes(results)
    assert notes == ["Python rule(s) failed and were skipped: bad_code, bad_framework. Review those areas by hand."]
    owner = next(r for r in results if r.framework == "flask")
    assert notes[0] in owner.notes


def test_framework_rule_failure_in_non_owner_lands_on_owner(tmp_path, monkeypatch):
    # Only the FastAPI analyzer runs this rule to failure; the note is still on the owner.
    def only_fastapi(project, routes, framework):
        if framework == "fastapi":
            raise RuntimeError("boom")
        return []
    inject(monkeypatch, framework=(only_fastapi,))
    results = scan(tmp_path, {"requirements.txt": "flask\nfastapi\n", "app.py": FLASK_APP,
                              "api.py": FASTAPI_APP})
    notes = failure_notes(results)
    assert len(notes) == 1 and "only_fastapi" in notes[0]
    assert notes[0] in next(r for r in results if r.framework == "flask").notes


def test_lambda_rule_failure_noted_once(tmp_path, monkeypatch):
    inject(monkeypatch, lam=(crashing_rule("bad_lambda"),))
    results = scan(tmp_path, {"requirements.txt": "flask\n", "app.py": FLASK_APP, "lam.py": LAMBDA_HTTP})
    notes = failure_notes(results)
    assert len(notes) == 1 and "bad_lambda" in notes[0]
    assert notes[0] in next(r for r in results if r.framework == "flask").notes


def test_no_note_without_failures(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 3),))
    assert failure_notes(scan(tmp_path, {"requirements.txt": "flask\n", "app.py": FLASK_APP})) == []


def test_code_rules_emitted_once_across_frameworks(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 3),))
    results = scan(tmp_path, {"requirements.txt": "flask\nfastapi\n", "app.py": FLASK_APP,
                              "api.py": FASTAPI_APP, "lam.py": LAMBDA_HTTP})
    assert {"flask", "fastapi", "aws_lambda"} <= {r.framework for r in results}
    assert len(ids(all_findings(results), "PY-T-001")) == 1


def test_code_rules_run_for_generic_and_lambda_only_projects(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "tool.py", 1),))
    assert len(ids(run(tmp_path, {"tool.py": "x = 1\n"}, "generic"), "PY-T-001")) == 1
    inject(monkeypatch, code=(finding_rule("PY-T-001", "lam.py", 9),))
    assert len(ids(run(tmp_path / "l", {"lam.py": LAMBDA_HTTP}, "lambda"), "PY-T-001")) == 1


def test_exact_duplicates_across_results_collapse_first_owner_wins():
    f = rulebase.py_finding("PY-T-001", "low", "t", "d", "a.py", 3)
    f._code_rule = True
    a, b = copy.copy(f), copy.copy(f)
    other = rulebase.py_finding("PY-T-001", "low", "t", "d", "a.py", 4)
    other._code_rule = True
    fa = ScanResult("python", "fastapi", findings=[a, other])
    fl = ScanResult("python", "flask", findings=[b])
    merge.postprocess([fa, fl])
    assert fl.findings == [b] and fa.findings == [other]


def test_unmarked_findings_are_never_collapsed():
    a = rulebase.py_finding("PY-T-001", "low", "t", "d", "a.py", 3)
    b = rulebase.py_finding("PY-T-001", "low", "t", "d", "a.py", 3)
    r = ScanResult("python", "flask", findings=[a, b])
    merge.postprocess([r])
    assert len(r.findings) == 2


# -- attribution ---------------------------------------------------------------------------


def test_finding_inside_handler_gets_api_route(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 3, 6),))
    found = ids(run(tmp_path, {"app.py": FLASK_APP}, "flask"), "PY-T-001")
    by_line = {f.line: f for f in found}
    assert by_line[6].route is not None and by_line[6].route.path == "/a"
    assert by_line[6].api_surface is True
    assert by_line[3].route is None and by_line[3].api_surface is None


def test_finding_in_class_based_view_method_gets_route(tmp_path, monkeypatch):
    app = ("from flask import Flask, jsonify\n"                   # 1
           "from flask.views import MethodView\n"                 # 2
           "app = Flask(__name__)\n"                              # 3
           "class Users(MethodView):\n"                           # 4
           "    def get(self):\n"                                 # 5
           "        v = 1\n"                                      # 6
           "        return jsonify({'v': v})\n"                   # 7
           "app.add_url_rule('/u', view_func=Users.as_view('u'))\n")
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 6, 8),))
    by_line = {f.line: f for f in ids(run(tmp_path, {"app.py": app}, "flask"), "PY-T-001")}
    assert by_line[6].route is not None and by_line[6].route.path == "/u"
    assert by_line[6].api_surface is True
    assert by_line[8].route is None


def test_handler_with_several_routes_picks_api_route(tmp_path, monkeypatch):
    app = ("from flask import Flask, jsonify\n"
           "app = Flask(__name__)\n"
           "@app.route('/z')\n"
           "@app.route('/b')\n"
           "def h():\n"
           "    v = 1\n"
           "    return jsonify({'v': v})\n")
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 6),))
    (f,) = ids(run(tmp_path, {"app.py": app}, "flask"), "PY-T-001")
    assert f.route is not None and f.route.path in ("/z", "/b") and f.api_surface is True


def test_pick_route_prefers_api_surface_route_over_earlier_one():
    def route(path, line, surface):
        return Route(path, ["GET"], "h", "app.py", line, source_file="app.py", source_start_line=1,
                     source_end_line=9, meta={"api_surface": surface})
    f = rulebase.py_finding("PY-T-001", "low", "t", "d", "app.py", 5)
    f._code_rule = True
    r = ScanResult("python", "flask", routes=[route("/a", 1, False), route("/b", 2, True)], findings=[f])
    merge.postprocess([r])
    assert r.findings[0].route.path == "/b" and r.findings[0].api_surface is True
    assert f.route is None  # the original is untouched


def test_attribution_uses_source_file_not_registration_file():
    r = Route("/x", ["GET"], "h", "urls.py", 1, source_file="views.py", source_start_line=3,
              source_end_line=8, meta={"api_surface": False})
    inside = rulebase.py_finding("PY-T-001", "low", "t", "d", "views.py", 4)
    reg_file = rulebase.py_finding("PY-T-001", "low", "t", "d", "urls.py", 4)
    for f in (inside, reg_file):
        f._code_rule = True
    res = ScanResult("python", "django", routes=[r], findings=[inside, reg_file])
    merge.postprocess([res])
    got = {f.file: f for f in res.findings}
    assert got["views.py"].route is r and got["views.py"].api_surface is False
    assert got["urls.py"].route is None


def test_finding_with_preset_surface_is_left_alone():
    r = Route("/x", ["GET"], "h", "a.py", 1, source_start_line=1, source_end_line=9, meta={"api_surface": True})
    f = rulebase.py_finding("PY-T-001", "low", "t", "d", "a.py", 4, api_surface=False)
    f._code_rule = True
    res = ScanResult("python", "flask", routes=[r], findings=[f])
    merge.postprocess([res])
    assert res.findings[0].api_surface is False and res.findings[0].route is None


def test_attribution_does_not_mutate_cached_findings(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 6),))
    files = {"requirements.txt": "flask\n", "app.py": FLASK_APP}
    first = scan(tmp_path, files)
    assert ids(all_findings(first), "PY-T-001")[0].route is not None
    project = get_project(tmp_path)
    second = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    assert ids(all_findings(second), "PY-T-001")[0].route is not None
    cached = rules.code_findings(project)[0]
    assert cached.route is None and cached.api_surface is None


def test_code_finding_in_lambda_handler_gets_trigger_surface(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-T-001", "lam.py", 2, 7, 9),))
    results = scan(tmp_path, {"requirements.txt": "flask\n", "app.py": FLASK_APP, "lam.py": LAMBDA_HTTP})
    by_line = {f.line: f for f in ids(all_findings(results), "PY-T-001")}
    assert by_line[2].api_surface is True      # API Gateway handler
    assert by_line[7].api_surface is False     # SQS handler
    assert by_line[9].api_surface is None      # outside every handler
    owner = next(r for r in results if r.framework == "flask")
    assert {f.line for f in ids(owner.findings, "PY-T-001")} == {2, 7, 9}


def test_lambda_rules_run_once_with_entry_points(tmp_path, monkeypatch):
    calls: list = []

    def lam_rule(project, entry_points):
        calls.append([e.handler_name for e in entry_points])
        return [rulebase.py_finding("PY-T-002", "low", "t", "d", "lam.py", 2, api_surface=False)]
    inject(monkeypatch, lam=(lam_rule,))
    results = scan(tmp_path, {"requirements.txt": "flask\n", "app.py": FLASK_APP, "lam.py": LAMBDA_HTTP})
    assert calls == [["lam.handler", "lam.other"]]
    (f,) = ids(all_findings(results), "PY-T-002")
    assert f.api_surface is False  # a value the rule set survives stamping inside an API handler


def test_stamp_keeps_a_value_the_rule_set():
    ep = EntryPoint("LambdaHandler", "API Gateway / function URL (HTTP)", "h", "lam.py", 1,
                    source_start_line=1, source_end_line=9)
    set_false = rulebase.py_finding("PY-T-002", "low", "t", "d", "lam.py", 3, api_surface=False)
    unset = rulebase.py_finding("PY-T-002", "low", "t", "d", "lam.py", 4)
    fs = [set_false, unset]
    lambda_analyzer.stamp_api_surface(fs, [ep])
    assert fs[0] is set_false and fs[0].api_surface is False
    assert fs[1].api_surface is True and unset.api_surface is None


# -- LMB precedence ---------------------------------------------------------------------------

LMB8 = (
    "import requests\n"                                          # 1
    "def handler(event, context):\n"                             # 2
    "    r = requests.get('http://x', verify=False)\n"           # 3
    "    return r.status_code\n"                                 # 4
)


def test_lmb_id_wins_only_on_the_same_line(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-CRY-006", "lam.py", 3, 4),))
    found = run(tmp_path, {"lam.py": LMB8}, "lambda")
    assert [f.line for f in ids(found, "LMB-008")] == [3]
    assert [f.line for f in ids(found, "PY-CRY-006")] == [4]


def test_lmb_precedence_across_results(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-CRY-006", "lam.py", 3, 4),))
    results = scan(tmp_path, {"requirements.txt": "flask\n", "app.py": FLASK_APP, "lam.py": LMB8})
    found = all_findings(results)
    assert [f.line for f in ids(found, "LMB-008")] == [3]
    assert [f.line for f in ids(found, "PY-CRY-006")] == [4]


def test_lmb_never_drops_by_file_alone(tmp_path, monkeypatch):
    inject(monkeypatch, code=(finding_rule("PY-CRY-006", "other.py", 3),))
    found = run(tmp_path, {"lam.py": LMB8, "other.py": "x = 1\n\n\n"}, "lambda")
    assert len(ids(found, "PY-CRY-006")) == 1 and len(ids(found, "LMB-008")) == 1


def test_lmb_config_is_disjoint_from_taint_ids():
    web = set().union(*merge.LMB_CONFIG.values())
    assert not web & set(T.all_rule_ids())
    assert merge.LMB_CONFIG == {"LMB-007": {"PY-LOG-002"}, "LMB-008": {"PY-CRY-006"}, "LMB-009": {"PY-RES-001"},
                                "LMB-010": {"PY-CRY-001", "PY-CRY-002", "PY-SESS-002"}, "LMB-012": {"PY-ERR-001"}}


# -- guarded post-processing ------------------------------------------------------------------


@pytest.mark.parametrize("step", ["_collapse_code_duplicates", "_attribute_code_findings", "_apply_lmb_precedence"])
def test_new_step_failure_keeps_earlier_results_and_adds_note(tmp_path, monkeypatch, step):
    def boom(*a, **k):
        raise RuntimeError("boom")
    boom.__name__ = step
    monkeypatch.setattr(merge, step, boom)
    inject(monkeypatch, code=(finding_rule("PY-T-001", "app.py", 6),))
    clear_project_cache()
    make_tree(tmp_path, {"app.py": FLASK_APP})
    from languages.python.flask_analyzer import FlaskAnalyzer
    an = FlaskAnalyzer(tmp_path)
    an.peer_frameworks = ["flask"]
    res = an.analyze()
    n_before = len(res.findings)
    out, failed = merge.postprocess([res])   # the failed step is also a failed part now
    assert failed.failed and step in failed.failed
    assert len(out.findings) == n_before
    assert any("post-processing failed" in n for n in out.notes)


# -- call sites, modules --------------------------------------------------------------------

SITES = (
    "import os as o\n"                                           # 1
    "from json import loads as ld\n"                             # 2
    "def deco(n):\n"                                             # 3
    "    return lambda f: f\n"                                   # 4
    "@deco(1)\n"                                                 # 5
    "def outer(x=ld('1')):\n"                                    # 6
    "    def inner():\n"                                         # 7
    "        return o.getcwd()\n"                                # 8
    "    return (lambda: o.system('x'))()\n"                     # 9
    "class C:\n"                                                 # 10
    "    def m(self):\n"                                         # 11
    "        return o.getpid()\n"                                # 12
    "o.listdir('.')\n"                                           # 13
)


def test_call_sites_cover_nested_code(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": SITES})
    sites = rulebase.call_sites(get_project(tmp_path))
    by_q: dict = {}
    for s in sites:
        by_q.setdefault(s.qualified, []).append(s)
    assert set(by_q) >= {"os.getcwd", "os.system", "os.getpid", "os.listdir", "json.loads", "deco", ""}

    def fn(q):
        return by_q[q][0].func.qualname if by_q[q][0].func is not None else None
    assert fn("os.getcwd") == "outer"       # nested def: nearest indexed function
    assert fn("os.system") == "outer"       # lambda
    assert fn("os.getpid") == "C.m"
    assert fn("os.listdir") is None         # module body
    assert fn("json.loads") is None         # default value runs outside the function
    assert fn("deco") is None               # decorator runs outside the function
    assert all(s.module == "m" for s in sites)
    assert rulebase.call_sites(get_project(tmp_path)) == sites  # cached, stable order


def test_call_sites_are_cached_on_the_project(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": "print(1)\n"})
    p = get_project(tmp_path)
    rulebase.call_sites(p)
    assert "_call_sites" in p.__dict__


def test_test_modules_excluded(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"app.py": "print(1)\n", "tests/test_a.py": "print(2)\n", "conftest.py": "print(3)\n",
                         "pkg/test_b.py": "print(4)\n", "pkg/real.py": "print(5)\n"})
    p = get_project(tmp_path)
    assert sorted(m.pf.rel.replace("\\", "/") for m in rulebase.app_modules(p)) == ["app.py", "pkg/real.py"]
    assert sorted(s.call.lineno for s in rulebase.call_sites(p)) == [1, 1]
    assert {s.module for s in rulebase.call_sites(p)} == {"app", "pkg.real"}


def test_py_finding_uses_posix_paths_and_any_api():
    f = rulebase.py_finding("PY-T-001", "low", "t", "d", "pkg\\a.py", 2, confidence="REVIEW", api_surface=True)
    assert f.file == "pkg/a.py" and f.confidence == "REVIEW" and f.api_surface is True and f.route is None
    api = Route("/a", ["GET"], "h", "a.py", 1, meta={"api_surface": True})
    html = Route("/b", ["GET"], "h", "a.py", 1, meta={"api_surface": False})
    assert rulebase.any_api([html, api]) is True
    assert rulebase.any_api([html]) is None and rulebase.any_api([]) is None


# -- fix round 1: true duplicates only, bad lines ---------------------------------------------


def _marked(check_id="PY-X-1", severity="high", title="missing A", desc="d", line=1, file="s.py", mark="_code_rule"):
    f = rulebase.py_finding(check_id, severity, title, desc, file, line)
    setattr(f, mark, True)
    return f


def test_different_findings_on_one_line_are_both_kept_within_a_result():
    a = _marked(title="missing A")
    b = _marked(severity="low", title="missing B")
    b.confidence = "REVIEW"
    r = ScanResult("python", "flask", findings=[a, b])
    merge.postprocess([r])
    assert [f.title for f in r.findings] == ["missing A", "missing B"]


def test_different_findings_on_one_line_are_both_kept_across_results():
    a = _marked(title="missing A")
    b = _marked(title="missing B")
    c = _marked(title="missing A", desc="other text")
    fa = ScanResult("python", "fastapi", findings=[a])
    fl = ScanResult("python", "flask", findings=[b, c])
    merge.postprocess([fa, fl])
    assert len(fa.findings) + len(fl.findings) == 3


def test_true_duplicate_with_same_text_still_collapses():
    a, b = _marked(), _marked()
    r = ScanResult("python", "flask", findings=[a, b])
    merge.postprocess([r])
    assert r.findings == [a]


def test_two_distinct_lambda_rule_findings_on_one_line_are_both_kept(tmp_path, monkeypatch):
    def lam_rule(project, entry_points):
        return [rulebase.py_finding("PY-T-002", "low", "first", "d", "lam.py", 2),
                rulebase.py_finding("PY-T-002", "low", "second", "d", "lam.py", 2),
                rulebase.py_finding("PY-T-002", "low", "second", "d", "lam.py", 2)]
    inject(monkeypatch, lam=(lam_rule,))
    found = ids(run(tmp_path, {"lam.py": LAMBDA_HTTP}, "lambda"), "PY-T-002")
    assert sorted(f.title for f in found) == ["first", "second"]


def test_distinct_code_findings_on_one_line_survive_the_lambda_analyzer(tmp_path, monkeypatch):
    def rule(project):
        return [rulebase.py_finding("PY-T-001", "low", "first", "d", "lam.py", 9),
                rulebase.py_finding("PY-T-001", "low", "second", "d", "lam.py", 9)]
    inject(monkeypatch, code=(rule,))
    found = ids(run(tmp_path, {"lam.py": LAMBDA_HTTP}, "lambda"), "PY-T-001")
    assert sorted(f.title for f in found) == ["first", "second"]


def test_bad_line_or_file_affects_only_that_finding():
    r = Route("/x", ["GET"], "h", "a.py", 1, source_start_line=1, source_end_line=9, meta={"api_surface": True})
    good = _marked(file="a.py", line=4)
    no_line = _marked(file="a.py", line=None, title="no line")
    no_line2 = _marked(file="a.py", line=None, title="no line either")
    no_file = _marked(file=None, line=3, title="no file")
    no_file.file = None
    res = ScanResult("python", "flask", routes=[r], findings=[no_line, good, no_line2, no_file])
    merge.postprocess([res])
    by_title = {f.title: f for f in res.findings}
    assert len(res.findings) == 4
    assert by_title["missing A"].route is r and by_title["missing A"].api_surface is True
    assert by_title["no line"].route is None and by_title["no line either"].route is None
    assert by_title["no file"].route is None
    assert not any("post-processing failed" in n for n in res.notes)


# -- fix round 2: Lambda-owner path ---------------------------------------------------------


def test_lambda_analyzer_survives_a_none_line_finding(tmp_path, monkeypatch):
    def rule(project):
        return [rulebase.py_finding("PY-T-001", "low", "bad", "d", "lam.py", 2),
                rulebase.py_finding("PY-T-001", "low", "good", "d", "lam.py", 2)]
    def broken(project):
        f = rulebase.py_finding("PY-T-003", "low", "no line", "d", "lam.py", 2, api_surface=None)
        f.line = None
        return [f]
    inject(monkeypatch, code=(rule, broken))
    found = run(tmp_path, {"lam.py": LAMBDA_HTTP}, "lambda")
    bad = ids(found, "PY-T-003")
    assert len(bad) == 1 and bad[0].line is None and bad[0].api_surface is None
    assert [f.api_surface for f in ids(found, "PY-T-001")] == [True, True]


def test_lambda_analyzer_attributes_a_path_file(tmp_path, monkeypatch):
    from pathlib import Path

    def rule(project):
        f = rulebase.py_finding("PY-T-001", "low", "p", "d", "lam.py", 2)
        f.file = Path("lam.py")
        return [f]
    inject(monkeypatch, code=(rule,))
    (f,) = ids(run(tmp_path, {"lam.py": LAMBDA_HTTP}, "lambda"), "PY-T-001")
    assert f.api_surface is True


def test_stamp_skips_an_unusable_line_in_place():
    ep = EntryPoint("LambdaHandler", "API Gateway / function URL (HTTP)", "h", "lam.py", 1,
                    source_start_line=1, source_end_line=9)
    bad = rulebase.py_finding("PY-T-002", "low", "t", "d", "lam.py", 3)
    bad.line = None
    ok = rulebase.py_finding("PY-T-002", "low", "t", "d", "lam.py", 4)
    fs = [bad, ok]
    lambda_analyzer.stamp_api_surface(fs, [ep])
    assert fs[0] is bad and bad.api_surface is None and fs[1].api_surface is True


def test_merge_attributes_a_path_file():
    from pathlib import Path
    r = Route("/x", ["GET"], "h", "a.py", 1, source_start_line=1, source_end_line=9, meta={"api_surface": True})
    f = _marked(file="a.py", line=4)
    f.file = Path("a.py")
    res = ScanResult("python", "flask", routes=[r], findings=[f])
    merge.postprocess([res])
    assert res.findings[0].route is r and res.findings[0].api_surface is True
