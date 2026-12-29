"""A part of the scan that fails keeps everything else, and is never mistaken for a clean result."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

import enumerator
import main
from checks import sca
from checks.dnl.helper import PreflightError
from core import failures
from core.models import ScanResult
from core.owasp_web import owasp_for
from core.registry import get_analyzer
from enumerator import LANGUAGE_MODULES, enumerate_target

ROOT = Path(__file__).resolve().parents[1]
SECRET = "SOURCE-LINE-password=hunter2 C:/somewhere/private"
APP = "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/u/<int:user_id>')\ndef u(user_id):\n    return 'x'\n"
API = "from fastapi import FastAPI\napi = FastAPI()\n\n@api.get('/o/{order_id}')\ndef o(order_id: int):\n    return 1\n"
TF = 'resource "aws_security_group" "a" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'


@pytest.fixture(autouse=True)
def catching(monkeypatch):
    monkeypatch.setattr(failures, "RERAISE", False)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    for name, text in (("app.py", APP), ("api.py", API), ("main.tf", TF), ("requirements.txt", "flask\nfastapi\n")):
        (root / name).write_text(text, encoding="utf-8")
    return root


def boom(kind=RuntimeError):
    def fail(*args, **kwargs):
        raise kind(SECRET)
    return fail


def recurse(*args, **kwargs):
    def down():
        down()
    down()


def scan(project, tmp_path, monkeypatch, capsys, *extra):
    out = {k: tmp_path / f"out.{k}" for k in ("json", "html", "sarif")}
    argv = ["main.py", str(project)] + [x for k, p in out.items() for x in (f"--{k}", str(p))] + list(extra)
    monkeypatch.setattr(sys, "argv", argv)
    code = main.main()
    std = capsys.readouterr()
    text = {k: p.read_text(encoding="utf-8") for k, p in out.items()}
    return code, std, text


def check_failed(code, std, text, part, kind="RuntimeError"):
    """Exit 3, the failed part named in every report, the message in none."""
    assert code == 3
    assert std.err.strip().splitlines()[-1].startswith("SCAN INCOMPLETE: ")
    results = json.loads(text["json"])
    failed = [r for r in results if r.get("failed")]
    assert failed, "no failed result"
    hit = [r for r in failed if part in r["failed"]]
    assert hit, [r["failed"] for r in failed]
    r = hit[0]
    assert r["degraded"] == r["failed"] and len(r["notes"]) == 1 and kind in r["failed"]
    finding, = r["findings"]
    assert (finding["check_id"], finding["severity"]) == ("SCAN-FAIL-001", "high")
    assert finding["owasp"] == owasp_for("SCAN-FAIL-001") != {}
    assert "can also be missing findings" in finding["description"] and "Not checked:" in finding["description"]
    for report in (std.out, text["html"], text["sarif"]):
        assert "SCAN-FAIL-001" in report and part in report
    assert 'class="degraded-banner"' in text["html"]
    run = json.loads(text["sarif"])["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert any(x["ruleId"] == "SCAN-FAIL-001" for x in run["results"])
    for report in (std.out, *text.values()):
        assert "hunter2" not in report and "somewhere/private" not in report
    return results


def others(results):
    return {(r["language"], r["framework"]) for r in results if not r.get("failed")}


def test_one_framework_of_two(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(get_analyzer("python", "flask"), "find_routes", boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "python/flask")
    assert {("python", "fastapi"), ("infra", "terraform")} <= others(results)
    assert "tests/test_scan_failure.py:" in next(r["failed"] for r in results if r.get("failed"))
    assert "Traceback" in std.err


@pytest.mark.parametrize("name", ["detect_language", "detect_frameworks"])
def test_detection_failure_is_a_failed_language(project, tmp_path, monkeypatch, capsys, name):
    monkeypatch.setattr(LANGUAGE_MODULES["python"].detector, name, boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "python/all frameworks")
    assert ("infra", "terraform") in others(results)


def test_one_language_of_two(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(get_analyzer("infra", "terraform"), "run_baseline_checks", boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "infra/terraform")
    assert ("python", "flask") in others(results)


def test_postprocess_keeps_what_it_was_given(project, tmp_path, monkeypatch, capsys):
    before = {(r.framework, len(r.findings)) for r in enumerate_target(project) if r.language == "python"}

    def destroy(results):
        for r in results:
            r.findings.clear()
        results.clear()
        raise RuntimeError(SECRET)

    monkeypatch.setattr(LANGUAGE_MODULES["python"], "postprocess", destroy)
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "python/all frameworks")
    assert {(r["framework"], len(r["findings"])) for r in results
            if r["language"] == "python" and not r.get("failed")} == before


@pytest.mark.parametrize("step", ["_drop_repeated_php", "tag_results", "linked_folders"])
def test_clean_up_steps(project, tmp_path, monkeypatch, capsys, step):
    monkeypatch.setattr(enumerator, step, boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "scanner/")
    assert {("python", "flask"), ("infra", "terraform")} <= others(results)


@pytest.mark.parametrize("fail, kind", [(recurse, "RecursionError"), (boom(NameError), "NameError")])
def test_kinds_of_error(project, tmp_path, monkeypatch, capsys, fail, kind):
    monkeypatch.setattr(get_analyzer("python", "flask"), "find_routes", fail)
    check_failed(*scan(project, tmp_path, monkeypatch, capsys), "python/flask", kind)


def test_sca_step(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sca, "run", boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys, "--sca")
    results = check_failed(code, std, text, "infra/dependencies")
    assert ("python", "flask") in others(results)


def test_forced_language(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(LANGUAGE_MODULES["python"].detector, "detect_frameworks", boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys, "--language", "python")
    check_failed(code, std, text, "python/all frameworks")


def test_every_part_failing_and_fail_on(project, tmp_path, monkeypatch, capsys):
    for module in LANGUAGE_MODULES.values():
        monkeypatch.setattr(module.detector, "detect_language", boom())
    code, std, text = scan(project, tmp_path, monkeypatch, capsys, "--fail-on", "low")
    results = check_failed(code, std, text, "python/all frameworks")
    assert len(results) == len(LANGUAGE_MODULES) and not others(results)


@pytest.mark.parametrize("prepare_of, language", [("dotnet", "dotnet"), ("go", "go")])
def test_preparing_a_model(project, monkeypatch, prepare_of, language):
    target = enumerator.project if prepare_of == "dotnet" else enumerator.go_model
    monkeypatch.setattr(target, "prepare", boom())
    monkeypatch.setattr(LANGUAGE_MODULES[language].detector, "detect_language", lambda p: True)
    monkeypatch.setattr(LANGUAGE_MODULES[language].detector, "detect_frameworks", lambda p: ["config"])
    results = enumerate_target(project)
    assert any(r.failed and r.language == language and "preparing the model" in r.failed for r in results)
    assert any(r.framework == "flask" and not r.failed for r in results)


@pytest.mark.parametrize("error", [MemoryError, PreflightError, KeyboardInterrupt, SystemExit])
def test_passes_through(project, monkeypatch, error):
    monkeypatch.setattr(get_analyzer("python", "flask"), "find_routes", boom(error))
    with pytest.raises(error):
        enumerate_target(project)


def test_preflight_still_exits_2(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(get_analyzer("python", "flask"), "find_routes", boom(PreflightError))
    monkeypatch.setattr(sys, "argv", ["main.py", str(project)])
    assert main.main() == 2


def test_unknown_language_still_raises(project):
    with pytest.raises(ValueError):
        enumerate_target(project, force_language="cobol")


def test_suite_reraises_when_the_switch_is_on(project, monkeypatch):
    monkeypatch.setattr(failures, "RERAISE", True)
    monkeypatch.setattr(get_analyzer("python", "flask"), "find_routes", boom())
    with pytest.raises(RuntimeError):
        enumerate_target(project)


def test_default_outside_the_suite_is_catch():
    run = subprocess.run([sys.executable, "-c", "from core import failures; print(failures.RERAISE)"],
                         cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert run.stdout.strip() == "False"


def test_clean_run(project, tmp_path, monkeypatch, capsys):
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    assert code == 0 and "SCAN INCOMPLETE" not in std.err
    assert all("failed" not in r for r in json.loads(text["json"]))
    assert "SCAN-FAIL" not in "".join(text.values()) and "executionSuccessful\": false" not in text["sarif"]


def test_copies_keep_what_analyzers_hang_on_a_result():
    result = ScanResult(language="python", framework="flask", notes=["n"])
    result._taint_root = "root"   # the Python merge reads its notes through this
    copy_, = failures.copies([result])
    assert copy_._taint_root == "root"
    copy_.notes.clear()
    assert result.notes == ["n"]


def returns(value):
    return lambda *args, **kwargs: value


@pytest.mark.parametrize("extra", [(), ("--language", "python")], ids=["full", "forced"])
def test_detector_without_a_list_is_a_failed_language(project, tmp_path, monkeypatch, capsys, extra):
    monkeypatch.setattr(LANGUAGE_MODULES["python"].detector, "detect_frameworks", returns(None))
    check_failed(*scan(project, tmp_path, monkeypatch, capsys, *extra), "python/all frameworks", "TypeError")


def test_analyzer_without_a_result(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(get_analyzer("python", "flask"), "analyze", returns(None))
    results = scan(project, tmp_path, monkeypatch, capsys)
    assert ("python", "fastapi") in others(check_failed(*results, "python/flask", "TypeError"))


@pytest.mark.parametrize("answer", [None, [None]])
def test_postprocess_without_results(project, tmp_path, monkeypatch, capsys, answer):
    monkeypatch.setattr(LANGUAGE_MODULES["python"], "postprocess", returns(answer))
    results = check_failed(*scan(project, tmp_path, monkeypatch, capsys), "python/all frameworks", "TypeError")
    assert {("python", "flask"), ("python", "fastapi")} <= others(results)


def test_sca_without_a_result(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sca, "run", returns(None))
    check_failed(*scan(project, tmp_path, monkeypatch, capsys, "--sca"), "infra/dependencies", "TypeError")


def test_unknown_language_exits_2_with_one_line(project, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", str(project), "--language", "cobol"])
    assert main.main() == 2
    line, = capsys.readouterr().err.strip().splitlines()
    assert "cobol" in line and all(name in line for name in LANGUAGE_MODULES)


@pytest.mark.parametrize("language", ["dotnet", "dotnet_legacy"])
def test_dotnet_failure_names_both(project, monkeypatch, language):
    monkeypatch.setattr(enumerator.project, "prepare", boom())
    monkeypatch.setattr(LANGUAGE_MODULES[language].detector, "detect_language", returns(True))
    monkeypatch.setattr(LANGUAGE_MODULES[language].detector, "detect_frameworks", returns(["config"]))
    text = next(r.failed for r in enumerate_target(project) if r.language == language)
    assert "Other dotnet and dotnet_legacy results can also be missing findings" in text


JS_APP = ("const express = require('express');\nconst app = express();\n"
          "app.get('/a', (req, res) => res.json({}));\napp.listen(1);\n")


@pytest.fixture
def with_js(project):
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}', encoding="utf-8")
    (project / "server.js").write_text(JS_APP, encoding="utf-8")
    return project


def _crash_in_js(monkeypatch, where):
    from checks.jsengine import project as jsproject, rules_auth, rules_cors
    from languages.javascript import analyzers
    if where in (0, 1, 2):   # finding routes, the login check, the never-denying check
        entry = list(analyzers._FRAMEWORKS["express"])
        entry[where] = boom()
        monkeypatch.setitem(analyzers._FRAMEWORKS, "express", tuple(entry))
    else:
        target, name = {"rule": (rules_cors, "check"), "login rule": (rules_auth, "check"),
                        "prepare": (jsproject, "prepare"), "results": (analyzers, "_results"),
                        "extra": (analyzers, "frameworks_with_routes"),
                        "analyzer": (get_analyzer("javascript", "express"), "find_routes")}[where]
        monkeypatch.setattr(target, name, boom())


@pytest.mark.parametrize("where, part, js_kept", [
    (0, "javascript/express", True), (1, "javascript/express", True), (2, "javascript/express", True),
    ("rule", "javascript/all frameworks", True), ("login rule", "javascript/express", True),
    ("prepare", "javascript/all frameworks", False), ("results", "javascript/express", False),
    ("extra", "javascript/all frameworks", True), ("analyzer", "javascript/express", False),
])
def test_a_crash_in_the_javascript_analyzers(with_js, tmp_path, monkeypatch, capsys, where, part, js_kept):
    _crash_in_js(monkeypatch, where)
    code, std, text = scan(with_js, tmp_path, monkeypatch, capsys, "--allow-degraded")
    results = check_failed(code, std, text, part)
    assert {("python", "flask"), ("python", "fastapi"), ("infra", "terraform")} <= others(results)
    assert (("javascript", "express") in others(results)) == js_kept
    if where == 1:
        (login,) = [f for r in results for f in r["findings"] if f["check_id"] == "JS-AUTHZ-001"]
        assert login["confidence"] == "REVIEW"


def test_a_missing_node_still_stops_the_scan(with_js, monkeypatch, capsys):
    from checks.jsengine import helper
    monkeypatch.setattr(helper, "find_node", lambda: None)
    monkeypatch.setattr(sys, "argv", ["main.py", str(with_js)])
    assert main.main() == 2
    assert "--allow-degraded" in capsys.readouterr().err
