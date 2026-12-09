"""Branch fix wave, part A: forced framework (C1), dedup tie-break (I5), tags of the
also-matched rule (I8) and prefixed procedure names for SC-004 (I4)."""
from __future__ import annotations

import pytest

from checks.sqlcode import dialect
from enumerator import enumerate_target
from tsql_cases import proc

ORA = ("CREATE OR REPLACE PROCEDURE p1 IS\nBEGIN\n  NULL;\nEND;\n")
PUBLIC = "GRANT SELECT ON users TO PUBLIC;\nGRANT SELECT ON users TO public;\n"


@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()


def w(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def run(root, **kw):
    dialect.classify_project.cache_clear()
    return [f for r in enumerate_target(root, **kw) if r.language == "sql" for f in r.findings]


def ids(fs, name):
    return sorted((f.line, f.check_id) for f in fs if f.file.replace("\\", "/") == name)


# -- C1 -------------------------------------------------------------------------------------------
def shared_repo(tmp_path):
    w(tmp_path, "shared.sql", PUBLIC)
    w(tmp_path, "ora/p.pkb", ORA)
    w(tmp_path, "ms/proc.sql", proc("  EXEC('SELECT * FROM t WHERE n = ''' + @p + '''');\n"))
    return tmp_path


@pytest.mark.parametrize("fw", ["tsql", "plsql"])
def test_forced_framework_keeps_a_finding_on_every_shared_line(tmp_path, fw):
    root = shared_repo(tmp_path)
    got = ids(run(root, force_language="sql", force_framework=fw), "shared.sql")
    assert [ln for ln, _ in got] == [1, 2]
    assert all(cid.lower().startswith(fw) for _, cid in got)


def test_unforced_run_still_reports_each_shared_line_once(tmp_path):
    root = shared_repo(tmp_path)
    got = ids(run(root), "shared.sql")
    assert [ln for ln, _ in got] == [1, 2]


def test_merge_only_when_the_other_analyzer_reports(tmp_path, monkeypatch):
    from checks.sqlcode import engine
    from checks.sqlcode.dialect import classify_project
    from languages.sql import adapter
    root = shared_repo(tmp_path)
    c = classify_project(root)
    calls = []
    real = engine.merge_by_family
    monkeypatch.setattr(engine, "merge_by_family", lambda a, b: calls.append(1) or real(a, b))
    with adapter.scan_run():
        adapter.set_reporting(["plsql"])
        adapter.findings_for(root, c, "plsql", adapter.scan_dialect(c, "plsql", root))
        assert not calls                       # tsql does not report: nothing may be merged away
        adapter.set_reporting(["plsql", "tsql"])
        adapter.findings_for(root, c, "plsql", adapter.scan_dialect(c, "plsql", root))
        assert calls
    calls.clear()
    with adapter.scan_run():                   # no set_reporting: both assumed
        adapter.findings_for(root, c, "tsql", adapter.scan_dialect(c, "tsql", root))
        assert calls
