"""LANG-COV-001: a language that is present but that no analyzer covers is reported, so an
empty result is never mistaken for a clean one."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from core.html_report import render_html
from core.sarif_report import build_sarif
from enumerator import enumerate_target

ROOT = Path(__file__).resolve().parents[1]
GO_MAIN = 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("x") }\n'


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _cov(results):
    return [(r, f) for r in results for f in r.findings if f.check_id == "LANG-COV-001"]


@pytest.mark.parametrize("language, files, location", [
    ("ruby", {"Gemfile": "source 'https://rubygems.org'\n", "lib/a.rb": "puts 1\n"}, "Gemfile"),
    ("ruby", {"cmd/b.rb": "puts 2\n", "cmd/a.rb": "puts 1\n"}, "cmd/a.rb"),
    ("javascript", {"package.json": '{"dependencies": {"left-pad": "1"}}', "a.js": "let a = 1\n"}, "package.json"),
    ("ruby", {"lib/a.rb": "puts 1\n"}, "lib/a.rb"),
])
def test_language_without_a_known_framework_is_reported(tmp_path, language, files, location):
    for rel, text in files.items():
        _write(tmp_path, rel, text)
    ((result, finding),) = _cov(enumerate_target(tmp_path))
    assert (result.language, result.framework) == (language, "unsupported")
    assert (finding.severity, finding.confidence) == ("medium", "REVIEW")
    assert Path(finding.file).as_posix() == location
    assert finding.line == 1
    assert finding.owasp


def test_a_koa_project_is_analysed(tmp_path):
    _write(tmp_path, "package.json", '{"dependencies": {"koa": "2"}}')
    _write(tmp_path, "a.js", "let a = 1\n")
    results = enumerate_target(tmp_path, allow_degraded=True)
    assert _cov(results) == []
    assert ("javascript", "koa") in {(r.language, r.framework) for r in results}


def test_java_without_a_known_framework_runs_the_fallback_analyzer(tmp_path):
    _write(tmp_path, "pom.xml", "<project/>")
    _write(tmp_path, "src/App.java", "class App {}\n")
    results = enumerate_target(tmp_path)
    assert _cov(results) == []
    (result,) = [r for r in results if r.language == "java"]
    assert result.framework == "java"
    assert [(f.check_id, f.confidence) for f in result.findings] == [("JAVA-FW-001", "REVIEW")]
    assert any("Spring projects only" in n for n in result.notes)


def test_plain_python_runs_the_generic_analyzer_and_is_not_reported(tmp_path):
    # A lone script has no web framework, but the generic Python analyzer covers it
    # (code rules, taint, project findings), so there is no coverage gap to report.
    _write(tmp_path, "tool.py", "print(1)\n")
    results = enumerate_target(tmp_path)
    assert _cov(results) == []
    assert ("python", "generic") in {(r.language, r.framework) for r in results}


def test_covered_language_is_not_reported_but_an_uncovered_one_beside_it_is(tmp_path):
    _write(tmp_path, "requirements.txt", "flask\n")
    _write(tmp_path, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    assert _cov(enumerate_target(tmp_path)) == []
    _write(tmp_path, "worker/job.rb", "puts 1\n")
    assert [r.language for r, _ in _cov(enumerate_target(tmp_path))] == ["ruby"]


def test_number_of_source_files_is_stated(tmp_path):
    _write(tmp_path, "a.rb", "puts 1\n")
    _write(tmp_path, "b.rb", "puts 2\n")
    ((_, finding),) = _cov(enumerate_target(tmp_path))
    assert "2 source files" in finding.description


def test_forced_language_and_unknown_forced_framework_are_reported(tmp_path):
    _write(tmp_path, "a.rb", "puts 1\n")
    assert len(_cov(enumerate_target(tmp_path, force_language="ruby"))) == 1
    ((_, finding),) = _cov(enumerate_target(tmp_path, force_language="ruby", force_framework="hanami"))
    assert "hanami" in finding.description


def test_forced_language_with_no_files_is_reported(tmp_path):
    _write(tmp_path, "notes.txt", "x\n")
    ((_, finding),) = _cov(enumerate_target(tmp_path, force_language="ruby"))
    assert finding.file == "."


def test_every_output_says_so_and_fail_on_medium_fails(tmp_path):
    app = tmp_path / "app"
    _write(app, "Gemfile", "source 'https://rubygems.org'\n")
    _write(app, "main.rb", "puts 1\n")
    out = {kind: tmp_path / f"out.{kind}" for kind in ("json", "html", "sarif")}
    run = subprocess.run(
        [sys.executable, "main.py", str(app), "--fail-on", "medium"]
        + [arg for kind, path in out.items() for arg in (f"--{kind}", str(path))],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert run.returncode == 1, run.stderr
    assert "LANG-COV-001" in run.stdout
    assert json.loads(out["json"].read_text(encoding="utf-8"))[0]["findings"][0]["check_id"] == "LANG-COV-001"
    html = out["html"].read_text(encoding="utf-8")
    assert "ruby / unsupported" in html and "LANG-COV-001" in html
    sarif = json.loads(out["sarif"].read_text(encoding="utf-8"))["runs"][0]
    assert sarif["results"][0]["ruleId"] == "LANG-COV-001"
    assert "not analysed" in sarif["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_route_tab_does_not_read_as_an_empty_clean_result(tmp_path):
    _write(tmp_path, "a.rb", "puts 1\n")
    results = enumerate_target(tmp_path)
    html = render_html(results, tmp_path)
    assert results[0].notes[0] in html
    assert build_sarif(results)["runs"][0]["invocations"]


def test_go_module_without_a_web_framework_gets_the_config_result_and_no_coverage_finding(tmp_path):
    from languages.go import helper, model
    _write(tmp_path, "go.mod", "module example.test/w\n\ngo 1.22\n")
    _write(tmp_path, "main.go", GO_MAIN)
    model.clear_cache()
    mp = pytest.MonkeyPatch()
    mp.setattr(helper, "find_go", lambda: None)
    try:
        results = enumerate_target(tmp_path, allow_degraded=True)
    finally:
        mp.undo()
        model.clear_cache()
    assert [(r.language, r.framework) for r in results if r.language == "go"] == [("go", "config")]
    assert _cov(results) == []
    ((go,),) = [[r for r in results if r.language == "go"]]
    assert go.routes == [] and go.degraded
