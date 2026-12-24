"""Branch fix wave, part B: INT-002 after a drop (I1) and across databases (I2), DATA-001 select list (I3),
INJ-003 with QUOTENAME in parentheses or COLLATE (I6), runners outside the list (I7)."""
from __future__ import annotations

import pytest

from checks.sqlcode import tsql_rules
from tsql_cases import hits, ids, proc

CREATE = "CREATE ASSEMBLY a FROM 0x4D5A WITH PERMISSION_SET = SAFE;\nGO\n"
SIG = "ADD SIGNATURE TO ASSEMBLY::a BY CERTIFICATE c;\nGO\n"
KEYED = "CREATE CERTIFICATE k FROM ASSEMBLY a;\nGO\nCREATE LOGIN l FROM CERTIFICATE k;\nGO\n"


def scan(tmp_path, **files):
    paths = []
    for stem, t in files.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    return tsql_rules.scan_paths(paths).hits


def int_002(tmp_path, **files):
    return any("TSQL-INT-002" in (h.rule.id, *h.also_matched) for h in scan(tmp_path, **files)
               if h.file.endswith("a.sql"))


# -- I1 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("sign,drop", [
    (SIG, "DROP SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c;\nGO\n"),
    (SIG, "drop signature from assembly :: [A] by certificate c\nGO\n"),
    (SIG, "DROP COUNTER SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c;\nGO\n"),
    (SIG, "DROP CERTIFICATE c;\nGO\n"),
    (SIG.replace("CERTIFICATE c", "ASYMMETRIC KEY c"), "DROP ASYMMETRIC KEY [c];\nGO\n"),
    (KEYED, "DROP CERTIFICATE k;\nGO\n"),
    (KEYED, "DROP CERTIFICATE IF EXISTS k;\nGO\n"),
    (KEYED, "DROP LOGIN l;\nGO\n"),
    (KEYED, "DROP LOGIN [L];\nGO\n"),
    (KEYED.replace("CERTIFICATE k FROM ASSEMBLY", "ASYMMETRIC KEY k FROM ASSEMBLY").replace("FROM CERTIFICATE k", "FROM ASYMMETRIC KEY k"),
     "DROP ASYMMETRIC KEY k;\nGO\n"),
    (SIG, "EXEC('DROP SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c');\nGO\n"),
    (KEYED, "EXEC sp_executesql N'DROP LOGIN l';\nGO\n"),
    (SIG, "CREATE PROC p @s nvarchar(100) AS EXEC(@s);\nGO\n"),
])
def test_int_002_returns_after_a_drop_anywhere_in_the_project(tmp_path, sign, drop):
    assert not int_002(tmp_path, a=CREATE + sign)
    assert int_002(tmp_path, a=CREATE + sign + drop)
    assert int_002(tmp_path, a=CREATE + sign, b=drop)
    assert int_002(tmp_path, a=CREATE, b=sign, c=drop)


@pytest.mark.parametrize("drop", [
    "-- DROP CERTIFICATE k\nGO\n",
    "/* DROP LOGIN l */\nGO\n",
    "PRINT 'DROP SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c';\nGO\n",
    "DROP CERTIFICATE other;\nGO\n",
    "DROP LOGIN other;\nGO\n",
    "DROP SIGNATURE FROM ASSEMBLY::other BY CERTIFICATE c;\nGO\n",
])
def test_int_002_stays_hidden_when_the_drop_is_not_run_or_not_ours(tmp_path, drop):
    assert not int_002(tmp_path, a=CREATE + KEYED + SIG + drop)


def test_the_facts_list_drops(tmp_path):
    p = tmp_path / "a.sql"
    p.write_text(CREATE + SIG + "DROP SIGNATURE FROM ASSEMBLY::a BY CERTIFICATE c;\nGO\n", encoding="utf-8")
    assert tsql_rules.build_facts([p]).values["signed_assemblies"] == set()


# -- I2 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("a,b", [
    ("USE db1;\nGO\n" + CREATE, "USE db2;\nGO\n" + SIG),
    ("USE db1;\nGO\n" + CREATE, SIG),
    (CREATE, "USE db2;\nGO\n" + SIG),
    ("USE [db1];\nGO\n" + CREATE, "USE [DB2];\nGO\n" + SIG),
    ("USE db1;\nGO\n" + CREATE, "USE @x;\nGO\n" + SIG),
    (CREATE + "USE db2;\nGO\n" + CREATE, SIG),
    (CREATE, CREATE.replace("a FROM", "A FROM") + SIG),
    ("USE db1;\nGO\n" + CREATE + KEYED.replace("k FROM", "k2 FROM").replace("CERTIFICATE k;", "CERTIFICATE k2;"), "USE db2;\nGO\n" + CREATE),
])
def test_a_signature_for_another_database_or_a_repeated_assembly_does_not_hide_int_002(tmp_path, a, b):
    assert int_002(tmp_path, a=a, b=b)


@pytest.mark.parametrize("a,b", [
    (CREATE, SIG),
    ("USE db1;\nGO\n" + CREATE, "USE db1;\nGO\n" + SIG),
    ("USE [db1];\nGO\n" + CREATE, "use DB1\nGO\n" + SIG),
    ("USE db1;\nGO\n" + CREATE + SIG, "SELECT 1\nGO\n"),
    ("USE db0;\nGO\nUSE db1;\nGO\n" + CREATE, "USE db1;\nGO\n" + SIG),
])
def test_a_signature_in_the_same_database_still_hides_int_002(tmp_path, a, b):
    assert not int_002(tmp_path, a=a, b=b)


# -- I3 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("sel", [
    "SELECT a, * FROM t;",
    "SELECT a, b.* FROM t b JOIN u ON 1 = 1;",
    "SELECT TOP 5 a, * FROM t;",
    "SELECT a, b, c.*, d FROM t;",
    "SELECT DISTINCT a, [t].[u].* FROM t;",
    "SELECT COUNT(*), * FROM t;",
    "SELECT f(a, b), t.* FROM t;",
    "SELECT a /* c */ , /* c */ * FROM t;",
    "SELECT a,\n   *\n FROM t;",
    "SELECT TOP (3) WITH TIES a, dbo.t.* FROM t ORDER BY a;",
    "SELECT a, * INTO #x FROM t;",
    "SELECT (SELECT 1), * FROM t;",
    "SELECT a AS x, b AS y, * FROM t;",
])
def test_data_001_finds_a_wildcard_anywhere_in_the_select_list(tmp_path, sel):
    assert "TSQL-DATA-001" in ids(tmp_path, proc("  " + sel + "\n"))


@pytest.mark.parametrize("sel", [
    "SELECT a * 2 FROM t;",
    "SELECT a, b * 2, COUNT(*) FROM t;",
    "SELECT a, b FROM t WHERE c * 2 > 1;",
    "SELECT a, SUM(b * c) FROM t;",
    "SELECT a, b FROM t WHERE EXISTS (SELECT * FROM u);",
    "SELECT a, b FROM t, u WHERE t.a = u.a;",
    "SELECT a, 2 * 3 AS c FROM t;",
    "SELECT a, (SELECT COUNT(*) FROM u) FROM t;",
    "SELECT a, b FROM t; SELECT 1 * 2;",
    "SELECT a, 'x, *' FROM t;",
    "SELECT a, b -- , *\n FROM t;",
])
def test_data_001_stays_quiet_on_multiplication_and_counts(tmp_path, sel):
    assert "TSQL-DATA-001" not in ids(tmp_path, proc("  " + sel + "\n"))


# -- I6 -----------------------------------------------------------------------------------------
def inj(tmp_path, operand, direct=False):
    if direct:
        body = "  EXEC (N'SELECT 1 FROM ' + " + operand + ");\n"
    else:
        body = "  DECLARE @s nvarchar(max);\n  SET @s = N'SELECT 1 FROM ' + " + operand + ";\n  EXEC (@s);\n"
    text = proc(body, params="@t sysname, @u nvarchar(50)")
    return {(h.rule.id, h.confidence) for h in hits(tmp_path, text) if h.rule.id.startswith("TSQL-INJ")}


@pytest.mark.parametrize("operand", [
    "QUOTENAME(@t)",
    "(QUOTENAME(@t))",
    "((QUOTENAME(@t)))",
    "QUOTENAME(@t) COLLATE Latin1_General_CI_AS",
    "(QUOTENAME(@t)) COLLATE Latin1_General_CI_AS",
    "(QUOTENAME(@t) COLLATE Latin1_General_CI_AS)",
    "QUOTENAME(@t) COLLATE [Latin1_General_CI_AS]",
    "quotename ( @t )",
])
@pytest.mark.parametrize("direct", [False, True])
def test_quotename_in_parentheses_or_with_collate_is_not_a_confirmed_injection(tmp_path, operand, direct):
    got = inj(tmp_path, operand, direct)
    assert ("TSQL-INJ-003", "CONFIRM") not in got and ("TSQL-INJ-001", "CONFIRM") not in got, got
    assert {c for _r, c in got} <= {"REVIEW"}, got
    assert direct or got, got                # through a variable the text is still reported, as REVIEW


@pytest.mark.parametrize("operand", [
    "(@t)",
    "(@t) COLLATE Latin1_General_CI_AS",
    "@t COLLATE Latin1_General_CI_AS",
    "dbo.QUOTENAME(@t)",
    "(QUOTENAME(@t) + @u)",
    "QUOTENAME(@t) + @u",
    "QUOTENAME(@t) COLLATE Latin1_General_CI_AS + @u",
    "(@u) COLLATE Latin1_General_CI_AS",
])
def test_the_unquoted_forms_stay_confirmed(tmp_path, operand):
    got = inj(tmp_path, operand)
    assert ("TSQL-INJ-003", "CONFIRM") in got, got


# -- I7 -----------------------------------------------------------------------------------------
USE_CTX = "CREATE PROC u1 AS\nBEGIN\n  IF SESSION_CONTEXT(N'role') = N'admin' SELECT 1;\nEND\nGO\n"
RO = "EXEC sp_set_session_context @key = N'role', @value = N'user', @read_only = 1;\nGO\n"
CALLS = {
    "sp_sqlexec": "EXEC sp_sqlexec {x};",
    "sp_cursoropen": "EXEC sp_cursoropen @c OUTPUT, {x};",
    "sp_cursorprepare": "EXEC sp_cursorprepare @h OUTPUT, N'', {x};",
    "sp_cursorprepexec": "EXEC sp_cursorprepexec @h OUTPUT, @c OUTPUT, N'', {x};",
}


def authz4(tmp_path, **files):
    return any(h.rule.id == "TSQL-AUTHZ-004" for h in scan(tmp_path, **files))


@pytest.mark.parametrize("name", sorted(CALLS))
def test_the_runner_withdraws_the_read_only_fact_from_other_files(tmp_path, name):
    call = CALLS[name].format(x="@s")
    c = "CREATE PROC z @s nvarchar(100) AS\nBEGIN\n  " + call + "\nEND\nGO\n"
    assert not authz4(tmp_path, use=USE_CTX, ro=RO)                 # the fact holds without the runner
    assert authz4(tmp_path, use=USE_CTX, ro=RO, c=c)


@pytest.mark.parametrize("name", sorted(CALLS))
def test_the_runner_text_is_read_by_the_injection_rules(tmp_path, name):
    call = CALLS[name]
    plain = proc("  " + call.format(x="@u") + "\n", params="@u nvarchar(50)")
    assert any(h.rule.id == "TSQL-INJ-004" for h in hits(tmp_path, plain)), name
    tainted = proc("  DECLARE @s nvarchar(max) = N'SELECT 1 WHERE a = ''' + @u + '''';\n  " + call.format(x="@s") + "\n",
                   params="@u nvarchar(50)")
    assert any(h.rule.id == "TSQL-INJ-003" and h.confidence == "CONFIRM" for h in hits(tmp_path, tainted)), name
    ok = proc("  " + call.format(x="N'SELECT 1'") + "\n")
    assert not any(h.rule.id.startswith("TSQL-INJ") for h in hits(tmp_path, ok)), name


@pytest.mark.parametrize("call", [
    "EXEC sys.sp_sqlexec @s;",
    "EXEC master.sys.sp_cursoropen @c OUTPUT, @s;",
    "EXEC [sp_cursorprepare] @h OUTPUT, N'', @s;",
    "EXEC dbo.SP_CURSORPREPEXEC @h OUTPUT, @c OUTPUT, N'', @s;",
    "EXEC sp_cursoropen @cursor = @c OUTPUT, @stmt = @s;",
    "EXEC sp_sqlexec @sql = @s;",
])
def test_prefixed_bracketed_and_named_forms_withdraw_the_fact(tmp_path, call):
    c = "CREATE PROC z @s nvarchar(100) AS\nBEGIN\n  " + call + "\nEND\nGO\n"
    assert authz4(tmp_path, use=USE_CTX, ro=RO, c=c)


def test_a_runner_name_in_a_comment_or_string_changes_nothing(tmp_path):
    c = "-- EXEC sp_sqlexec @s\nPRINT 'sp_cursoropen @c OUTPUT, @s';\nGO\n"
    assert not authz4(tmp_path, use=USE_CTX, ro=RO, c=c)
