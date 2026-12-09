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


# -- I5 -------------------------------------------------------------------------------------------
def one(root, text):
    w(root, "a.sql", text)
    return [f for f in run(root) if f.file == "a.sql"]


def primary(fs, line=None):
    (f,) = [f for f in fs if line is None or f.line == line]
    return f


CATCH = ("CREATE PROCEDURE dbo.p AS\nBEGIN\n  BEGIN TRY SELECT 1/0; END TRY "
         "BEGIN CATCH PRINT ERROR_MESSAGE(); END CATCH\nEND\n")
OA = ("CREATE PROCEDURE dbo.q AS\nBEGIN\n  DECLARE @password nvarchar(10) = 'abcdefgh'; "
      "EXEC sp_OACreate 'WScript.Shell', @o OUT;\nEND\n")


def test_confirm_hit_is_primary_over_review_on_one_line_catch(tmp_path):
    f = primary(one(tmp_path, CATCH), 3)
    assert f.confidence == "CONFIRM"
    assert "TSQL-EXC-002" in f.title or f.check_id == "TSQL-EXC-003"
    assert f.check_id == "TSQL-EXC-003" and "TSQL-EXC-002" in f.title


def test_confirm_hit_is_primary_over_review_at_equal_severity(tmp_path):
    f = primary(one(tmp_path, OA), 3)
    assert (f.check_id, f.confidence) == ("TSQL-CRED-002", "CONFIRM")
    assert "TSQL-CMD-002" in f.title


def test_dedup_prefer_confirm_flag_and_default():
    from checks.sqlcode import engine, tsql_rules
    from tsql_cases import rule_by_id
    hi_review = engine.SqlHit(rule_by_id("TSQL-EXC-002"), "f", 1, "x", "REVIEW")
    med_confirm = engine.SqlHit(rule_by_id("TSQL-EXC-003"), "f", 1, "x", "CONFIRM")
    assert hi_review.rule.severity != med_confirm.rule.severity
    (a,) = engine.dedup([hi_review, med_confirm])
    assert a.rule.id == "TSQL-EXC-002"                     # default (Oracle): severity only
    (b,) = engine.dedup([hi_review, med_confirm], prefer_confirm=True)
    assert b.rule.id == "TSQL-EXC-003" and b.also_matched == ["TSQL-EXC-002"]


# -- I8 -------------------------------------------------------------------------------------------
REST1 = ("CREATE PROCEDURE dbo.r @url nvarchar(200) AS\nBEGIN\n  DECLARE @resp nvarchar(max), @rc int;\n"
         "  EXEC @rc = sp_invoke_external_rest_endpoint @url = @url, @method = 'GET', "
         "@response = @resp OUTPUT;\n  INSERT INTO t (j) VALUES (@resp);\nEND\n")
REST2 = REST1.replace("@url = @url, @method", "@url = @url,\n    @method").replace(
    "@resp OUTPUT;\n  INSERT", "@resp OUTPUT;\n  INSERT")


def test_one_line_rest_call_keeps_the_ssrf_tags_on_a_finding(tmp_path):
    fs = one(tmp_path, REST1)
    by = {f.check_id: f for f in fs if f.line == 4}
    assert {"TSQL-NET-001", "TSQL-CONSUME-001"} <= set(by)
    assert by["TSQL-NET-001"].owasp["2021"].startswith("A10")
    assert by["TSQL-NET-001"].owasp["api2023"].startswith("API7")
    assert by["TSQL-CONSUME-001"].owasp["api2023"].startswith("API10")


def test_same_tags_still_fold_into_one_finding(tmp_path):
    f = primary(one(tmp_path, CATCH), 3)
    assert f.check_id == "TSQL-EXC-003" and "TSQL-EXC-002" in f.title


# -- I4 -------------------------------------------------------------------------------------------
def sc4(tmp_path, call, head="EXEC "):
    text = f"CREATE PROCEDURE dbo.s AS\nBEGIN\n  {head}{call} 'a', 'b';\nEND\n"
    return [(f.confidence, f.title) for f in one(tmp_path, text) if f.check_id == "TSQL-SC-004" and f.line == 3]


CONFIRMED = ["sp_addlogin", "sys.sp_addlogin", "master.sp_addlogin", "master..sp_addlogin",
             "master.dbo.sp_addlogin", "master.sys.sp_addlogin", "dbo.sp_addlogin",
             "[dbo].[sp_addlogin]", "[sys].sp_addlogin", "DBO.SP_ADDLOGIN", "[sp_addlogin]",
             "sp_password", "dbo.sp_password", "sp_change_users_login"]
REVIEWED = ["myschema.sp_addlogin", "mydb.dbo.sp_addlogin", "[myschema].[sp_addlogin]",
            "myschema.sp_password", "other..sp_addlogin", "srv.mydb.dbo.sp_addlogin",
            "[my db].dbo.sp_addlogin", "myschema . sp_addlogin"]


@pytest.mark.parametrize("call", CONFIRMED)
def test_sc4_confirm_for_system_prefixes(tmp_path, call):
    got = sc4(tmp_path, call)
    assert got and got[0][0] == "CONFIRM", got


@pytest.mark.parametrize("call", REVIEWED)
def test_sc4_review_for_other_prefixes(tmp_path, call):
    got = sc4(tmp_path, call)
    assert got and got[0][0] == "REVIEW", got


@pytest.mark.parametrize("call,conf", [("sp_addlogin", "CONFIRM"), ("master.dbo.sp_addlogin", "CONFIRM"),
                                       ("myschema.sp_addlogin", "REVIEW"), ("db1.dbo.sp_addlogin", "REVIEW")])
def test_sc4_prefix_in_executed_text(tmp_path, call, conf):
    text = ("CREATE PROCEDURE dbo.s AS\nBEGIN\n  EXEC sp_executesql N'EXEC " + call + " ''a'';';\nEND\n")
    got = [f.confidence for f in one(tmp_path, text) if f.check_id == "TSQL-SC-004"]
    assert got == [conf]


@pytest.mark.parametrize("call", ["myschema.xp_cmdshell", "mydb.dbo.xp_cmdshell"])
def test_other_name_rules_keep_their_confidence(tmp_path, call):
    text = f"CREATE PROCEDURE dbo.s AS\nBEGIN\n  EXEC {call} 'dir';\nEND\n"
    got = [f.confidence for f in one(tmp_path, text) if f.check_id == "TSQL-CMD-001"]
    assert got == ["CONFIRM"]
