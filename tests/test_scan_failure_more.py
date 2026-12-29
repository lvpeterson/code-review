"""Follow-ups to the safety net: the failures that could still look clean."""
import io
import json
import sys

import pytest

import main
from checks import sca
from checks.py import merge
from core import failures
from enumerator import enumerate_target
from languages.sql import adapter
from test_py_rule_runner import crashing_rule, inject
from test_scan_failure import boom, catching, check_failed, others, project, scan  # noqa: F401  (fixtures)


def failed_of(text):
    return [r for r in json.loads(text["json"]) if r.get("failed")]


# -- 1: Python steps that catch their own errors ------------------------------------------------


@pytest.mark.parametrize("reraise", [False, True])   # the switch is for part() only
def test_failed_python_rules_are_one_failed_part(project, tmp_path, monkeypatch, capsys, reraise):
    monkeypatch.setattr(failures, "RERAISE", reraise)
    inject(monkeypatch, code=(crashing_rule("bad_code"),), framework=(crashing_rule("bad_framework"),))
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "python/all frameworks", kind="")
    r, = failed_of(text)
    assert "bad_code" in r["failed"] and "bad_framework" in r["failed"]
    assert any(n.startswith("Python rule(s) failed") for x in results for n in x["notes"])
    assert {("python", "flask"), ("python", "fastapi")} <= others(results)


@pytest.mark.parametrize("step, named", [("_one_per_place", "_one_per_place"), ("_flow_note", "_flow_note"),
                                         ("_owner_notes", "merging the taint findings")])
def test_failed_merge_step_is_a_failed_part(project, tmp_path, monkeypatch, capsys, step, named):
    broken = boom()
    broken.__name__ = step   # the step is named from the function
    monkeypatch.setattr(merge, step, broken)
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, named)
    assert "Traceback" in std.err
    assert any("failed; " in n for x in results if not x.get("failed") for n in x["notes"])


# -- 2: --sca without osv-scanner ---------------------------------------------------------------


def test_sca_without_osv_scanner_is_a_failed_part(project, tmp_path, monkeypatch, capsys):
    # Through the real sca.run: main.py reads its answer, so a change there must break this test.
    monkeypatch.setattr(sca, "_find", lambda root: None)
    code, std, text = scan(project, tmp_path, monkeypatch, capsys, "--sca")
    assert code == 3 and std.err.strip().splitlines()[-1].startswith("SCAN INCOMPLETE: ")
    r, = failed_of(text)
    assert (r["language"], r["framework"]) == ("infra", "dependencies")
    assert any("isn't on PATH" in n for n in r["notes"])
    assert [f["check_id"] for f in r["findings"]] == ["SCAN-FAIL-001"]


def test_sca_without_json_output_stays_a_note(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sca, "_find", lambda root: "osv-scanner")
    monkeypatch.setattr(sca, "_run", lambda *a: None)
    code, _std, text = scan(project, tmp_path, monkeypatch, capsys, "--sca")
    assert code == 0 and not failed_of(text)


def test_a_project_path_cannot_pose_as_a_missing_osv_scanner(project, tmp_path, monkeypatch, capsys):
    # The note that lists the project's osv-scanner.toml files quotes folder names.
    folder = project / "x isn't on PATH"
    folder.mkdir()
    (folder / "osv-scanner.toml").write_text("", encoding="utf-8")
    data = {"results": [{"source": {"path": str(project / "requirements.txt")}, "packages": [
        {"package": {"name": "flask", "version": "0.1", "ecosystem": "PyPI"},
         "vulnerabilities": [{"id": "GHSA-test"}]}]}]}
    monkeypatch.setattr(sca, "_find", lambda root: "osv-scanner")
    monkeypatch.setattr(sca, "_run", lambda *a: data)
    code, _std, text = scan(project, tmp_path, monkeypatch, capsys, "--sca")
    assert code == 0 and not failed_of(text)
    dependencies, = [r for r in json.loads(text["json"]) if r["framework"] == "dependencies"]
    assert [f["check_id"] for f in dependencies["findings"]] == ["SCA-001"]
    assert any("x isn't on PATH" in n for n in dependencies["notes"])


# -- 3: a report that cannot be written ---------------------------------------------------------


@pytest.mark.parametrize("writer, name", [("print_console", "console"), ("write_json", "JSON"),
                                          ("write_html", "HTML"), ("write_sarif", "SARIF")])
def test_one_report_that_fails_keeps_the_others(project, tmp_path, monkeypatch, capsys, writer, name):
    out = {k: tmp_path / f"out.{k}" for k in ("json", "html", "sarif")}
    monkeypatch.setattr(main, writer, boom(OSError))
    monkeypatch.setattr(sys, "argv", ["main.py", str(project), "--fail-on", "low"]
                        + [x for k, p in out.items() for x in (f"--{k}", str(p))])
    assert main.main() == 3
    std = capsys.readouterr()
    line, = [x for x in std.err.splitlines() if x.startswith("REPORT FAILED: ")]
    assert name in line and "Traceback" in std.err
    for kind, path in out.items():
        assert path.exists() == (kind != name.lower())
        if kind == name.lower():
            assert str(path) in line and "missing or incomplete" in line and "earlier run" in line


@pytest.mark.parametrize("error", [MemoryError, KeyboardInterrupt])
def test_report_errors_that_pass_through(project, tmp_path, monkeypatch, error):
    monkeypatch.setattr(main, "write_json", boom(error))
    monkeypatch.setattr(sys, "argv", ["main.py", str(project), "--json", str(tmp_path / "o.json")])
    with pytest.raises(error):
        main.main()


def test_a_path_the_console_cannot_show_is_not_a_failed_report(project, tmp_path, monkeypatch):
    out = tmp_path / "\u4e2d.json"
    console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    errors = io.StringIO()
    monkeypatch.setattr(sys, "stdout", console)
    monkeypatch.setattr(sys, "stderr", errors)
    monkeypatch.setattr(sys, "argv", ["main.py", str(project), "--json", str(out)])
    assert main.main() == 0
    assert out.exists() and "REPORT FAILED" not in errors.getvalue()
    console.flush()
    assert b"wrote JSON report to" in console.buffer.getvalue()


# -- 4: a mistyped --framework ------------------------------------------------------------------


@pytest.mark.parametrize("extra", [["--language", "python", "--framework", "flsk"],
                                   ["--language", "python", "--framework", "express"],
                                   ["--framework", "flsk"]])
def test_unknown_framework_exits_2_before_the_scan(project, monkeypatch, capsys, extra):
    monkeypatch.setattr(main, "enumerate_target", boom())
    monkeypatch.setattr(sys, "argv", ["main.py", str(project)] + extra)
    assert main.main() == 2
    line, = capsys.readouterr().err.strip().splitlines()
    assert "unknown --framework" in line and "flask" in line


@pytest.mark.parametrize("extra", [["--language", "python", "--framework", "flask"], ["--framework", "express"]])
def test_known_framework_is_accepted(project, monkeypatch, extra):
    monkeypatch.setattr(sys, "argv", ["main.py", str(project)] + extra)
    assert main.main() == 0


# -- 5: a failed SQL dialect --------------------------------------------------------------------


def grant_hits(results):
    return [(r.framework, f.check_id, f.line) for r in results for f in r.findings
            if f.check_id.startswith(("PLSQL-", "TSQL-")) and f.line == 1]


@pytest.fixture
def both_dialects(tmp_path):
    (tmp_path / "shared.sql").write_text("GRANT ALL ON t TO PUBLIC;\n", encoding="utf-8")
    (tmp_path / "a.pks").write_text("CREATE OR REPLACE PACKAGE p AS END;\n/\n", encoding="utf-8")
    (tmp_path / "b.sql").write_text("SET NOCOUNT ON\nGO\n", encoding="utf-8")
    return tmp_path


GRANT_HITS = ["AUTHZ-002", "AUTHZ-003"]   # the two rules that fire on the line, in each dialect


def without_dialect(hits):
    return sorted(check_id.split("-", 1)[1] for _, check_id, _ in hits)


def test_the_shared_grant_is_reported_once_when_nothing_fails(both_dialects):
    assert without_dialect(grant_hits(enumerate_target(both_dialects))) == GRANT_HITS


@pytest.mark.parametrize("broken, survivor", [("plsql", "tsql"), ("tsql", "plsql")])
@pytest.mark.parametrize("where", ["analyzer", "scan"])
def test_a_failed_dialect_keeps_the_hit_folded_into_it(both_dialects, monkeypatch, broken, survivor, where):
    alone = grant_hits(enumerate_target(both_dialects, force_language="sql", force_framework=survivor))
    assert alone and all(check_id.startswith(survivor.upper()) for _, check_id, _ in alone)
    if where == "analyzer":
        from core.registry import get_analyzer
        monkeypatch.setattr(get_analyzer("sql", broken), "analyze", boom())
    else:
        module, name = (adapter.engine, "scan_files") if broken == "plsql" else (adapter.tsql_rules, "scan_paths")
        monkeypatch.setattr(module, name, boom())
    results = enumerate_target(both_dialects)
    assert [r.framework for r in results if r.failed] == [broken]
    assert grant_hits(results) == alone   # nothing folded away, nothing listed twice
