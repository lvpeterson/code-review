"""T-SQL injection rules (TSQL-INJ-001..005): one table of cases per rule, the named
tests, and growth tests for every rule."""
from __future__ import annotations

import re
import tempfile
import time
from pathlib import Path

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from core.owasp_web import RULES as OWASP
from sql_growth import assert_growth


def proc(body, params="@p NVARCHAR(200)", opts=""):
    """A clean module (NOCOUNT, XACT_ABORT) around `body`."""
    return (f"CREATE OR ALTER PROCEDURE dbo.p {params}{opts}\nAS\nBEGIN\n"
            f"  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n{body}END\nGO\n")


def hits(tmp_path, text, **others):
    """Scan x.sql; `others` maps an extra file's stem to its text, for project facts."""
    paths = []
    for stem, t in {"x": text, **others}.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    return [h for h in tsql_rules.scan_paths(paths).hits if h.file.endswith("x.sql")]


def ids(tmp_path, text, **others):
    return {i for h in hits(tmp_path, text, **others) for i in (h.rule.id, *h.also_matched)}


SPEC: dict[str, tuple[str, str, tuple]] = {
    "TSQL-INJ-001": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-002": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-003": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-004": ("MEDIUM", "REVIEW", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-005": ("HIGH", "REVIEW", ("A05", "A03", "API8", "api_surface")),
}

CASES: list[tuple[str, str, bool]] = [
    ("TSQL-INJ-001", proc("  EXEC('SELECT * FROM t WHERE n = ''' + @p + '''');\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('a' + 'b'); EXEC('a' + @p);\n"), True),
    ("TSQL-INJ-001", proc("  EXECUTE (N'SELECT 1 ' +\n    @p) AT srv;\n"), True),
    ("TSQL-INJ-001", proc("  EXEC(CONCAT('SELECT ', @p));\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('TRUNCATE ' + 'TABLE ' + 'staging');\n"), False),
    ("TSQL-INJ-001", proc("  EXEC('SELECT * FROM ' + QUOTENAME(@p));\n"), False),
    ("TSQL-INJ-001", proc("  PRINT 'EXEC(''a'' + @p)'; -- EXEC('a' + @p)\n"), False),
    ("TSQL-INJ-001", proc("  EXEC('SELECT ' + QUOTENAME(@p) + @p);\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('SELECT ' + QUOTENAME(@p) COLLATE x);\n"), True),
    ("TSQL-INJ-002", proc("  EXEC sp_executesql N'SELECT ' + @p;\n"), True),
    ("TSQL-INJ-002", proc("  EXEC [sys].[sp_executesql] @stmt = N'SELECT @x', @params = N'@x INT', @x = 1;\n"), False),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX)\n  SET @sql = N'SELECT ' + @p\n  EXEC(@sql)\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT 1';\n  SET @sql += @p;\n  EXEC sp_executesql @sql;\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @n INT, @sql NVARCHAR(MAX);\n  SELECT @n = 1, @sql = N'SELECT ' + @p FROM t;\n  EXEC sys.sp_executesql @stmt = @sql;\n"), True),
    ("TSQL-INJ-003", "DECLARE @sql NVARCHAR(MAX) = N'DROP TABLE ' + @t\nEXEC(@sql)\nGO\n", True),
    ("TSQL-INJ-003", "DECLARE @sql NVARCHAR(MAX) = N'SELECT ' + @t\nGO\nDECLARE @sql NVARCHAR(MAX) = N'SELECT 1'\nEXEC(@sql)\nGO\n", False),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT * FROM ' + QUOTENAME(@p);\n  SET @sql = @sql + N' WHERE 1 = 1';\n  EXEC sp_executesql @sql;\n"), False),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT @x';\n  EXEC sp_executesql @sql, N'@x NVARCHAR(200)', @x = @p;\n"), False),
    ("TSQL-INJ-004", proc("  EXEC(@p);\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT ' + @p;\n  EXEC((((((((((CAST(@sql AS NVARCHAR(MAX))))))))))));\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT ' + @p;\n  EXEC((((@sql);\n"), True),   # truncated: never closed
    ("TSQL-INJ-001", proc("  EXEC(COALESCE(N'a' + QUOTENAME(@p), @p));\n"), True),
    ("TSQL-INJ-001", proc("  EXEC(ISNULL(N'a' + QUOTENAME(@p), N''));\n"), False),
    ("TSQL-INJ-003", proc("  DECLARE @s NVARCHAR(MAX) = ISNULL(N'SELECT ' + QUOTENAME(@p), @p);\n  EXEC(@s);\n"), True),
    ("TSQL-INJ-002", proc("  SELECT CASE WHEN 1 = 1 THEN 'x'\n  EXEC sp_executesql N'SELECT ' + @p\n"), True),
    ("TSQL-INJ-003", "DECLARE @s NVARCHAR(MAX) = N'SELECT ' + @p;\nEXECUTE (CASE WHEN\nEXEC(@s)\nGO\n", True),
    ("TSQL-INJ-004", "SELECT CASE WHEN 1 = 1 THEN 'x'\nGRANT EXECUTE ON sp_executesql TO u1;\nGO\n", False),
    ("TSQL-INJ-004", "SET @s = CAST(\nEXEC sp_pre\nsp_add_jobstep N'j', 1, N's', N'TSQL', @p;\nGO\n", True),
    ("TSQL-INJ-002", proc("  EXEC((((N'x'\n  EXEC sp_executesql N'SELECT ' + @p\n"), True),
    ("TSQL-INJ-001", proc("  EXEC((((N'x'\n  EXEC('b' + @p)\n"), True),
    ("TSQL-INJ-001", proc("  EXEC(CAST('SELECT ' + @p AS NVARCHAR(MAX)));\n"), True),
    ("TSQL-INJ-001", proc("  DECLARE @i INT = 1;\n  EXEC(CAST(@i + 1 AS NVARCHAR(10)));\n"), False),
    ("TSQL-INJ-002", proc("  EXEC((((N'x'\n  EXEC sp_executesql N'SELECT ' + @p\n"), True),
    ("TSQL-INJ-002", "EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', N'SELECT ' + @p;\nGO\n", True),
    ("TSQL-INJ-003", "DECLARE @c NVARCHAR(MAX) = N'SELECT ' + @p;\nEXEC msdb.dbo.sp_update_jobstep NULL, N'j', 1, N's', N'TSQL', @c;\nGO\n", True),
    ("TSQL-INJ-003", proc("  DECLARE @s NVARCHAR(MAX) = ISNULL(CONVERT(NVARCHAR(MAX), N'SELECT ' + @p), N'');\n  EXEC(@s);\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @sql NVARCHAR(MAX) = N'SELECT ' + @p\n  EXEC((((@sql)\n  EXEC('b')\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @n INT = 1, @m INT = 2, @s NVARCHAR(MAX);\n  SET @s = @n + @m;\n  SET @s = N'a' + @p + (@q;\n  EXEC(@s);\n"), True),
    ("TSQL-INJ-004", proc("  DECLARE @h INT;\n  EXEC sp_prepare @h OUTPUT, N'@x INT', N'SELECT @x';\n"), False),
    ("TSQL-INJ-004", proc("  DECLARE @h INT;\n  EXEC sp_prepexec @h OUTPUT, N'@x INT', N'SELECT @x';\n"), False),
    ("TSQL-INJ-003", proc("  DECLARE @h INT, @sql NVARCHAR(MAX) = N'SELECT ' + @p;\n  EXEC sp_prepexec @h OUTPUT, N'', @sql;\n"), True),
    ("TSQL-INJ-003", proc("  DECLARE @h INT, @sql NVARCHAR(MAX) = N'SELECT ' + @p;\n  EXEC sp_prepare @h OUTPUT, N'', @sql;\n"), True),
    ("TSQL-INJ-003", "DECLARE @c NVARCHAR(MAX) = N'SELECT ' + @p;\nEXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @c;\nGO\n", True),
    ("TSQL-INJ-004", proc("  EXEC(REPLACE(@p, '{x}', 'y'));\n"), True),
    ("TSQL-INJ-004", proc("  EXEC(dbo.build_sql(@p));\n"), True),
    ("TSQL-INJ-004", proc("  EXEC(CASE WHEN 1 = 1 THEN @p ELSE 'b' END);\n"), True),
    ("TSQL-INJ-004", proc("  EXEC(QUOTENAME(@p));\n"), True),
    ("TSQL-INJ-004", proc("  EXEC sp_executesql @statement = @p;\n"), True),
    ("TSQL-INJ-004", proc("  EXEC sp_MSforeachdb @p;\n"), True),
    ("TSQL-INJ-004", proc("  EXEC('SELECT * FROM ' + QUOTENAME(@p));\n  EXEC('SELECT 1');\n  EXEC sp_MSforeachdb 'SELECT 1';\n"), False),
    ("TSQL-INJ-004", proc("  EXEC @p;\n"), True),
    ("TSQL-INJ-004", proc("  DECLARE @rc INT;\n  EXEC @rc = dbo.other;\n"), False),
    ("TSQL-INJ-004", proc("  EXEC sp_executesql N'SELECT 1';\n"), False),
    ("TSQL-INJ-005", proc("  SET @p = N'SELECT * FROM dbo.' + @p;\n"), True),
    ("TSQL-INJ-005", proc("  SET @p = N'SELECT * FROM ' + QUOTENAME(@p);\n"), False),
    ("TSQL-INJ-005", proc("  PRINT 'QUOTENAME';\n  SET @p = N'SELECT * FROM [' + @p + N']';\n"), True),
]


def _rule(rid):
    (r,) = [r for r in tsql_rules.RULES if r.id == rid]
    return r


def test_spec_matches_rules():
    assert {r.id for r in tsql_rules.RULES} == set(SPEC)
    for r in tsql_rules.RULES:
        sev, conf, owasp = SPEC[r.id]
        assert (r.severity, r.confidence, OWASP[r.id]) == (sev, conf, owasp), r.id
        assert r.category == "SQL Injection"
        assert r.post_check in engine.POST_CHECKS and r.post_check.startswith("tsql_")


@pytest.mark.parametrize("rid,text,fires", CASES)
def test_rule_case(tmp_path, rid, text, fires):
    assert (rid in ids(tmp_path, text)) is fires


def test_every_rule_has_a_positive_and_a_near_miss():
    for rid in SPEC:
        assert any(r == rid and f for r, _t, f in CASES), rid
        assert any(r == rid and not f for r, _t, f in CASES), rid


def test_patterns_have_no_unbounded_spans():
    for r in tsql_rules.RULES:
        for bad in ("[^;]*", "[^;]+", ".*", ".+"):
            assert bad not in r.pattern, (r.id, bad)


# -- Named tests ----------------------------------------------------------------
def one(tmp_path, text, rid):
    (h,) = [h for h in hits(tmp_path, text) if h.rule.id == rid]
    return h


def test_ambiguous_chain_is_review_with_the_note(tmp_path):
    h = one(tmp_path, proc("  EXEC(@a + @b);\n"), "TSQL-INJ-001")
    assert h.confidence == "REVIEW" and tsql_rules.UNRESOLVED_NOTE in h.block_note
    assert tsql_rules.UNRESOLVED_NOTE == ("The concatenation could not be fully resolved; "
                                          "confirm what reaches this string.")


def test_declared_string_chain_is_confirm(tmp_path):
    h = one(tmp_path, proc("  DECLARE @a NVARCHAR(10), @b NVARCHAR(10);\n  EXEC(@a + @b);\n"), "TSQL-INJ-001")
    assert h.confidence == "CONFIRM" and tsql_rules.UNRESOLVED_NOTE not in (h.block_note or "")


def test_numeric_chain_is_dropped(tmp_path):
    assert "TSQL-INJ-001" not in ids(tmp_path, proc("  DECLARE @a INT, @b INT;\n  EXEC(@a + @b);\n"))
    assert "TSQL-INJ-003" not in ids(
        tmp_path, proc("  DECLARE @a INT, @sql NVARCHAR(MAX);\n  SET @sql = @a + @a;\n  EXEC(@sql);\n"))


def test_5000_char_literal_chain_is_inj_003_review(tmp_path):
    lits = " + ".join(["N'" + "x" * 48 + "'"] * 80)
    assert len(lits) > 4000
    text = proc(f"  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = {lits};\n  EXEC(@sql);\n")
    h = one(tmp_path, text, "TSQL-INJ-003")
    assert h.confidence == "REVIEW" and tsql_rules.UNRESOLVED_NOTE in h.block_note


def test_inj_004_is_listed_under_also_matched_when_003_fires(tmp_path):
    (h,) = [h for h in hits(tmp_path, proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC(@sql);\n"))
            if h.rule.id == "TSQL-INJ-003"]
    assert "TSQL-INJ-004" in h.also_matched


def test_unit_not_ok_makes_the_hit_review(tmp_path):
    text = ("CREATE PROC p @p NVARCHAR(10) AS\nBEGIN\n DECLARE @sql NVARCHAR(MAX) = N'a' + @p\n"
            " EXEC(@sql)\nGO\n")
    h = one(tmp_path, text, "TSQL-INJ-003")
    assert h.confidence == "REVIEW"


# -- Growth ---------------------------------------------------------------------
def _scan_only(rid):
    rule = _rule(rid)

    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], [rule], TSQL, tsql_rules.build_facts)
    return run


def _first_positive(rid):
    return next(t for r, t, f in CASES if r == rid and f)


@pytest.mark.parametrize("rid", sorted(SPEC))
@pytest.mark.parametrize("go", ["with GO", "no GO"])
def test_each_rule_grows_linearly(rid, go):
    text = _first_positive(rid)
    if go == "no GO":
        text = re.sub(r"(?m)^GO\r?\n", "", text)
    assert_growth(lambda n: text * n, _scan_only(rid), small=1000, big=4000, slack=0.1)


@pytest.mark.parametrize("rid", sorted(SPEC))
def test_long_line_is_fast(rid):
    line = _first_positive(rid).replace("\n", " ")
    text = line * (19000 // len(line))
    assert len(text) <= 19000
    t0 = time.process_time()
    _scan_only(rid)(text)
    assert time.process_time() - t0 < 1


def test_all_rules_together_grow_linearly():
    block = "".join(t for r, t, f in CASES if f)

    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], tsql_rules.RULES, TSQL, tsql_rules.build_facts)
    assert_growth(lambda n: block * n, run, small=100, big=400, slack=0.25, ceiling=20)


# -- Realistic dynamic-SQL snippets (safe and unsafe) ------------------------------
# (label, text, rule ids that must fire among TSQL-INJ-*; INJ-004 is left out when INJ-003 is there)
SNIPPETS: list[tuple[str, str, set]] = [
    ("search-optional-filter-concat", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'SELECT * FROM dbo.C WHERE 1 = 1';\n"
        "  IF @p IS NOT NULL\n    SET @sql = @sql + N' AND Name LIKE ''%' + @p + N'%''';\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("search-optional-filter-params", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'SELECT * FROM dbo.C WHERE 1 = 1';\n"
        "  IF @p IS NOT NULL\n    SET @sql += N' AND Name LIKE @p';\n"
        "  EXEC sp_executesql @sql, N'@p NVARCHAR(200)', @p = @p;\n"),
     {"TSQL-INJ-004"}),
    ("order-by-unquoted", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT * FROM t ORDER BY ' + @p;\n  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-003"}),
    ("order-by-quotename", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT * FROM t ORDER BY ' + QUOTENAME(@p);\n  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-004"}),
    ("quotename-then-raw-value", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n"
        "  SET @sql = N'SELECT * FROM ' + QUOTENAME(@p) + N' WHERE x = ''' + @p + N'''';\n  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-003"}),
    ("exec-at-linked-server", proc("  EXEC ('SELECT * FROM t WHERE n = ''' + @p + '''') AT LinkedSrv;\n"),
     {"TSQL-INJ-001"}),
    ("exec-at-literal", proc("  EXEC ('SELECT 1') AT LinkedSrv;\n"), set()),
    ("pivot-unsafe-filter", proc(
        "  DECLARE @cols NVARCHAR(MAX), @sql NVARCHAR(MAX);\n"
        "  SELECT @cols = STUFF((SELECT ',' + QUOTENAME(name) FROM sys.columns FOR XML PATH('')), 1, 1, '');\n"
        "  SET @sql = N'SELECT * FROM (SELECT a, b FROM t) s PIVOT (MAX(b) FOR a IN (' + @cols + N')) p WHERE n = ''' + @p + N'''';\n"
        "  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("string-agg-quotename-is-review", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n"
        "  SELECT @sql = STRING_AGG(N'DROP TABLE ' + QUOTENAME(name), N';') FROM sys.tables;\n  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-003"}),
    ("loop-builds-sql", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'', @i INT = 0;\n  WHILE @i < 3\n  BEGIN\n"
        "    SET @sql = @sql + N'SELECT ' + CAST(@i AS NVARCHAR(10)) + N';';\n    SET @i += 1;\n  END\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("int-counter-only", proc(
        "  DECLARE @i INT = 0, @j INT;\n  WHILE @i < 3\n  BEGIN\n    SET @i += 1;\n    SET @j = @i + 1;\n  END\n  EXEC('SELECT 1');\n"),
     set()),
    ("cursor-quotename", proc(
        "  DECLARE @t SYSNAME, @sql NVARCHAR(MAX);\n  DECLARE c CURSOR FOR SELECT name FROM sys.tables;\n"
        "  OPEN c; FETCH NEXT FROM c INTO @t;\n  WHILE @@FETCH_STATUS = 0\n  BEGIN\n"
        "    SET @sql = N'TRUNCATE TABLE ' + QUOTENAME(@t);\n    EXEC sp_executesql @sql;\n    FETCH NEXT FROM c INTO @t;\n  END\n"),
     {"TSQL-INJ-004"}),
    ("cursor-unquoted", proc(
        "  DECLARE @t SYSNAME, @sql NVARCHAR(MAX);\n  DECLARE c CURSOR FOR SELECT name FROM sys.tables;\n"
        "  OPEN c; FETCH NEXT FROM c INTO @t;\n  WHILE @@FETCH_STATUS = 0\n  BEGIN\n"
        "    SET @sql = N'TRUNCATE TABLE ' + @t;\n    EXEC (@sql);\n    FETCH NEXT FROM c INTO @t;\n  END\n"),
     {"TSQL-INJ-003", "TSQL-INJ-005"}),
    ("multi-line-build", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT a, b '\n           + N'FROM dbo.t '\n"
        "           + N'WHERE c = ''' + @p + N''' '\n           + N'ORDER BY a';\n  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-003"}),
    ("multi-line-literals-only", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT a, b '\n           + N'FROM dbo.t '\n           + N'ORDER BY a';\n"
        "  EXEC sp_executesql @sql;\n"),
     {"TSQL-INJ-004"}),
    ("concat-in-declare", proc(
        "  DECLARE @sql NVARCHAR(MAX) = CONCAT(N'SELECT * FROM t WHERE n = ''', @p, N'''');\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("concat-ws-in-exec", proc("  EXEC(CONCAT_WS(' ', 'SELECT * FROM t WHERE', @p));\n"), {"TSQL-INJ-001"}),
    ("replace-template-is-004-only", proc(
        "  DECLARE @sql NVARCHAR(MAX) = REPLACE(N'SELECT * FROM {t}', N'{t}', @p);\n  EXEC(@sql);\n"),
     {"TSQL-INJ-004"}),
    ("set-from-subquery-is-004-only", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = (SELECT TOP 1 q FROM dbo.queries WHERE id = @p);\n  EXEC(@sql);\n"),
     {"TSQL-INJ-004"}),
    ("subquery-with-concat", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = (SELECT N'SELECT ' + @p);\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("case-holding-concat", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = CASE WHEN @p = 'a' THEN N'SELECT ' + @p ELSE N'SELECT 1' END;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("case-operand-in-chain", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n"
        "  SET @sql = N'SELECT * FROM t ORDER BY a ' + CASE WHEN @p = 'd' THEN N'DESC' ELSE N'ASC' END;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("return-code-and-named-args", proc(
        "  DECLARE @rc INT;\n  EXEC @rc = dbo.other @p;\n  EXEC @rc = dbo.other @a = @p, @b = 'x';\n"), set()),
    ("dynamic-proc-name", proc("  EXEC @p @x = 1;\n"), {"TSQL-INJ-004"}),
    ("bound-parameters", proc(
        "  EXEC sp_executesql N'SELECT * FROM t WHERE a = @a AND b = @b', N'@a INT, @b NVARCHAR(10)', @a = 1, @b = @p;\n"),
     set()),
    ("insert-exec", proc("  CREATE TABLE #r (a INT);\n  INSERT INTO #r EXEC('SELECT ' + @p);\n"), {"TSQL-INJ-001"}),
    ("exec-after-if", proc("  IF @p IS NULL PRINT 'x';\n  ELSE EXEC('SELECT ' + @p);\n"), {"TSQL-INJ-001"}),
    ("safe-exec-then-unsafe-exec", proc("  EXEC('SELECT 1') EXEC('SELECT ' + @p)\n"), {"TSQL-INJ-001"}),
    ("execute-as-is-not-dynamic", proc("  EXECUTE AS USER = 'x';\n  REVERT;\n"), set()),
    ("select-list-assignment", proc(
        "  DECLARE @a INT, @sql NVARCHAR(MAX);\n  SELECT @a = COUNT(*), @sql = N'DROP ' + @p FROM sys.tables;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("where-clause-comparison-is-not-assignment", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'x';\n  SELECT * FROM t WHERE @sql = N'a' + @p;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-004"}),
    ("update-set-variable", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'';\n  UPDATE t SET @sql = @sql + N'DROP ' + name FROM sys.tables;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("no-semicolons", proc(
        "  DECLARE @sql NVARCHAR(MAX)\n  SET @sql = N'a'\n  SET @sql = @sql + @p\n  EXEC(@sql)\n"),
     {"TSQL-INJ-003"}),
    ("declare-list-initializers", proc(
        "  DECLARE @a NVARCHAR(10) = N'x', @sql NVARCHAR(MAX) = N'SELECT ' + @p\n  EXEC(@sql)\n"),
     {"TSQL-INJ-003"}),
    ("named-argument-is-not-assignment", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'SELECT 1';\n  EXEC dbo.helper @sql = N'a' + @p;\n  EXEC(@sql);\n"),
     {"TSQL-INJ-004"}),
    ("calls-named-in-strings-and-comments", proc(
        "  PRINT 'sp_executesql @x';\n  PRINT 'EXEC(@x)';\n  -- EXEC('a' + @p)\n  /* EXEC sp_executesql N'x' + @p */\n"),
     set()),
    ("update-identifier", proc(
        "  DECLARE @sql NVARCHAR(MAX) = N'UPDATE ' + @p + N' SET a = 1';\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003", "TSQL-INJ-005"}),
    ("lookalike-quotename", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT ' + dbo.QUOTENAME(@p);\n  EXEC(@sql);\n"),
     {"TSQL-INJ-003"}),
    ("char-literals-only", proc(
        "  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'SELECT 1' + NCHAR(13) + CHAR(10) + N'FROM t';\n  EXEC(@sql);\n"),
     {"TSQL-INJ-004"}),
    ("exec-wrapped-over-lines", proc("  EXEC\n  (\n    'SELECT ' + @p\n  )\n"), {"TSQL-INJ-001"}),
    ("sp_executesql-multi-line-literal", proc(
        "  EXEC sp_executesql\n      @stmt = N'SELECT * FROM t WHERE a = @a',\n      @params = N'@a NVARCHAR(10)',\n      @a = @p;\n"),
     set()),
    ("two-modules-same-variable-name", proc("  DECLARE @sql NVARCHAR(MAX) = N'a' + @p;\n  PRINT 1;\n")
     + proc("  DECLARE @sql NVARCHAR(MAX) = N'b';\n  EXEC(@sql);\n"), {"TSQL-INJ-004"}),
    ("inline-module-without-begin", "CREATE PROC dbo.r @t SYSNAME AS EXEC('SELECT * FROM ' + @t)\nGO\n",
     {"TSQL-INJ-001", "TSQL-INJ-005"}),
    ("parenthesised-expression", proc("  EXEC((((('SELECT ' + @p)))));\n"), {"TSQL-INJ-001"}),
    ("quotename-with-quote-char", proc("  EXEC('SELECT * FROM ' + QUOTENAME(@p, '[') + QUOTENAME(@p, ''''));\n"), set()),
]


@pytest.mark.parametrize("label,text,want", SNIPPETS, ids=[s[0] for s in SNIPPETS])
def test_realistic_snippet(tmp_path, label, text, want):
    got = {i for i in ids(tmp_path, text) if i.startswith("TSQL-INJ")}
    if "TSQL-INJ-003" in got:
        got.discard("TSQL-INJ-004")
    assert got == want


def test_exec_the_index_cannot_place_is_kept_as_review(tmp_path):
    text = proc("  PRINT (EXEC('a' + @p));\n")
    h = one(tmp_path, text, "TSQL-INJ-001")
    assert h.confidence == "REVIEW" and tsql_rules.UNRESOLVED_NOTE in h.block_note


# -- Numeric conversions (Chain.numeric_only) --------------------------------------
NUM_NOTE = ("Only numeric or uniqueidentifier conversions are concatenated, which cannot carry a quote; "
            "confirm the declared types.")


def _conf(tmp_path, text, rid):
    (h,) = [h for h in hits(tmp_path, text) if h.rule.id == rid]
    return h.confidence, (h.block_note or "")


def _exec_form(decl, expr):
    return proc(f"{decl}  EXEC('x' + {expr});\n"), "TSQL-INJ-001"


def _var_form(decl, expr):
    return proc(f"{decl}  DECLARE @sql NVARCHAR(MAX);\n  SET @sql = N'x' + {expr};\n  EXEC(@sql);\n"), "TSQL-INJ-003"


@pytest.mark.parametrize("form", [_exec_form, _var_form])
@pytest.mark.parametrize("decl,expr", [
    ("  DECLARE @id INT;\n", "CAST(@id AS NVARCHAR(10))"),
    ("  DECLARE @id BIGINT;\n", "TRY_CAST(@id AS VARCHAR(20))"),
    ("  DECLARE @id DECIMAL(10, 2);\n", "CONVERT(NVARCHAR(10), @id)"),
    ("  DECLARE @id UNIQUEIDENTIFIER;\n", "TRY_CONVERT(NVARCHAR(40), @id, 1)"),
    ("  DECLARE @id BIT, @j MONEY;\n", "CAST(@j AS NVARCHAR(10))"),
])
def test_numeric_conversion_is_review_with_the_note(tmp_path, form, decl, expr):
    text, rid = form(decl, expr)
    conf, note = _conf(tmp_path, text, rid)
    assert conf == "REVIEW" and NUM_NOTE in note


@pytest.mark.parametrize("form", [_exec_form, _var_form])
@pytest.mark.parametrize("decl,expr", [
    ("", "CAST(@id AS NVARCHAR(10))"),                                  # undeclared
    ("  DECLARE @id DATETIME;\n", "CAST(@id AS NVARCHAR(10))"),
    ("  DECLARE @id dbo.MyAlias;\n", "CAST(@id AS NVARCHAR(10))"),
    ("  DECLARE @id SQL_VARIANT;\n", "CAST(@id AS NVARCHAR(10))"),
    ("  DECLARE @id INT;\n  DECLARE @id NVARCHAR(10);\n", "CAST(@id AS NVARCHAR(10))"),
    ("  DECLARE @id INT, @b INT;\n", "CAST(@id AS NVARCHAR(10)) + @b"),
    ("  DECLARE @id INT;\n", "CAST(@id AS NVARCHAR(10)) COLLATE Latin1_General_CI_AS"),
    ("  DECLARE @id INT;\n", "CAST(@id + 1 AS NVARCHAR(10))"),
    ("  DECLARE @id INT;\n", "CAST(@id AS NVARCHAR(10)) + @p"),
    ("  DECLARE @id INT;\n", "CAST(@id AS NVARCHAR(10)) + CAST(@p AS NVARCHAR(10))"),
])
def test_other_conversions_stay_confirm(tmp_path, form, decl, expr):
    text, rid = form(decl, expr)
    conf, note = _conf(tmp_path, text, rid)
    assert conf == "CONFIRM" and NUM_NOTE not in note


def test_numeric_conversion_with_another_tainted_assignment_stays_confirm(tmp_path):
    text = proc("  DECLARE @id INT, @sql NVARCHAR(MAX);\n  SET @sql = N'x' + CAST(@id AS NVARCHAR(10));\n"
                "  SET @sql += @p;\n  EXEC(@sql);\n")
    assert _conf(tmp_path, text, "TSQL-INJ-003")[0] == "CONFIRM"


def test_numeric_conversion_is_not_dropped_even_when_declared_late_in_the_unit(tmp_path):
    text = proc("  DECLARE @id INT, @sql NVARCHAR(MAX);\n  SET @sql = N'x' + CAST(@id AS NVARCHAR(10));\n"
                "  EXEC(@sql);\n  DECLARE @id NVARCHAR(10);\n")
    assert _conf(tmp_path, text, "TSQL-INJ-003")[0] == "CONFIRM"


def test_positional_sp_executesql_parameter_value_is_not_executed(tmp_path):
    text = proc("  DECLARE @a NVARCHAR(MAX) = N'SELECT @x', @b NVARCHAR(MAX) = N'k' + @p;\n"
                "  EXEC sp_executesql @a, N'@x NVARCHAR(10)', @b;\n")
    assert "TSQL-INJ-003" not in ids(tmp_path, text)


def test_cte_select_assignment_is_followed(tmp_path):
    text = proc("  DECLARE @s NVARCHAR(MAX);\n  WITH c AS (SELECT name x FROM sys.tables)\n"
                "  SELECT @s = 'a' + x FROM c;\n  EXEC(@s);\n")
    assert "TSQL-INJ-003" in ids(tmp_path, text)


# -- Invariant: every executed text is either reported or made only of safe operands --
import random

_RUNNER_FORMS = [
    "EXEC({e});",
    "EXEC sp_executesql {e};",
    "EXEC sp_executesql @stmt = {e};",
    "EXEC sp_executesql @statement = {e};",
    "EXEC sp_prepare @h OUTPUT, N'', {e};",
    "EXEC sp_prepexec @h OUTPUT, N'', {e};",
    "EXEC sp_MSforeachdb {e};",
    "EXEC sp_MSforeachtable @command1 = {e};",
    "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {e};",
    "EXEC msdb.dbo.sp_update_jobstep @job_name = N'j', @command = {e};",
]


def _operand(rng, depth):
    """(text, safe): safe means a literal or one QUOTENAME(...) call."""
    r = rng.random()
    if depth <= 0 or r < 0.35:
        return rng.choice([("N'SELECT 1 '", True), ("'x'", True), ("42", True), ("NULL", True),
                           ("CHAR(39)", True), ("QUOTENAME(@p)", True), ("@p", False), ("@q", False),
                           ("@@SERVERNAME", False), ("[col]", False)])
    kind = rng.choice(["func", "cast", "convert", "isnull", "case", "paren", "collate", "dbo", "concat", "subq"])
    inner = _expr(rng, depth - 1)[0]
    if kind == "func":
        return f"REPLACE({inner}, 'a', 'b')", False
    if kind == "cast":
        return f"CAST({inner} AS NVARCHAR(MAX))", False
    if kind == "convert":
        return f"CONVERT(NVARCHAR(MAX), {inner})", False
    if kind == "isnull":
        return f"ISNULL({inner}, N'')", False
    if kind == "case":
        return f"CASE WHEN @p = 'a' THEN {inner} ELSE N'b' END", False
    if kind == "paren":
        return f"({inner})", False
    if kind == "collate":
        return f"{inner} COLLATE Latin1_General_CI_AS", False
    if kind == "dbo":
        return f"dbo.f({inner})", False
    if kind == "concat":
        return f"CONCAT({inner}, N'x')", False
    return f"(SELECT TOP 1 {inner} FROM t)", False


def _expr(rng, depth):
    ops = [_operand(rng, depth) for _ in range(rng.choice([1, 1, 2, 3]))]
    text = " + ".join(o[0] for o in ops)
    safe = all(o[1] for o in ops)
    if rng.random() < 0.3:
        text, safe = f"({text})", safe        # a whole-expression parenthesis is removed
    return text, safe


def test_every_executed_text_is_reported_or_only_safe_operands(tmp_path):
    rng = random.Random(20260630)
    checked = 0
    for n in range(70):
        expr, safe = _expr(rng, 3)
        for form in _RUNNER_FORMS:
            text = proc("  DECLARE @h INT;\n  " + form.format(e=expr) + "\n")
            got = {i for i in ids(tmp_path, text) if i.startswith("TSQL-INJ-00") and i != "TSQL-INJ-005"}
            assert got or safe, (form, expr)
            checked += 1
    assert checked == 70 * len(_RUNNER_FORMS)


def test_a_variable_holding_any_expression_is_reported_when_run(tmp_path):
    rng = random.Random(7)
    for n in range(40):
        expr, safe = _expr(rng, 3)
        text = proc(f"  DECLARE @s NVARCHAR(MAX);\n  SET @s = {expr};\n  EXEC(@s);\n  EXEC sp_executesql @s;\n")
        assert ids(tmp_path, text) & {"TSQL-INJ-003", "TSQL-INJ-004"}, expr


# -- Growth of the new lookups -----------------------------------------------------
_ASSIGN = "  DECLARE @s NVARCHAR(MAX) = N'a' + @p;\n"
_NEW_SHAPES = {
    "wrapper depth": lambda n: _ASSIGN + "  EXEC(" + "CAST(\n" * n + "@s" + " AS NVARCHAR(MAX))\n" * n + ");\n",
    "paren depth": lambda n: _ASSIGN + "  EXEC(" + "(\n" * n + "@s" + ")\n" * n + ");\n",
    "coalesce args": lambda n: _ASSIGN + "  EXEC(COALESCE(" + ",\n".join(f"@a{i}" for i in range(n)) + ",@s));\n",
    "isnull chain": lambda n: _ASSIGN + "  EXEC(" + "ISNULL(\n" * n + "@s" + ", N'')\n" * n + ");\n",
    "declarations and conversions": lambda n: (
        "  DECLARE @v INT;\n  DECLARE @s NVARCHAR(MAX);\n"
        + "  SET @s = N'a' + CAST(@v AS NVARCHAR(10));\n  DECLARE @v INT;\n" * n + "  EXEC(@s);\n"),
    "many conversions in assignments": lambda n: (
        "  DECLARE @v INT, @s NVARCHAR(MAX);\n"
        + "  SET @s = N'a' + CONVERT(NVARCHAR(10), @v);\n  EXEC(@s);\n" * n),
}


@pytest.mark.parametrize("rid", ["TSQL-INJ-003", "TSQL-INJ-004"])
@pytest.mark.parametrize("shape", sorted(_NEW_SHAPES))
def test_new_lookups_grow_linearly(rid, shape):
    make = _NEW_SHAPES[shape]
    assert_growth(lambda n: proc(make(n)), _scan_only(rid), small=4000, big=16000, slack=0.1)


# -- Unsafe snippets from the review probes: each must get at least one TSQL-INJ finding --
PROBE_UNSAFE: list[str] = [
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql = N'SELECT ' + @p;\n  EXEC(@sql);\nEND\nGO\n",
    'CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  UPDATE t SET @sql = @sql + @p;\n  EXEC(@sql);\nEND\nGO\n',
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  BEGIN TRY SET @sql = N'a' + @p; EXEC(@sql); END TRY BEGIN CATCH END CATCH\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC(CONCAT_WS(' ', 'SELECT', @p));\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + ((@p)));\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + CHAR(39) + @p + CHAR(39));\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' +\n  @p\n  );\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + @p) AT srv;\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql = N'a' + @p;\n  EXEC [sys].[sp_executesql] @sql;\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC sp_executesql @statement = N'a' + @p;\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql\xe9 NVARCHAR(MAX);\n  SET @sql\xe9 = N'a' + @p;\n  EXEC(@sql\xe9);\nEND\nGO\n",
    "CREATE PROC p AS BEGIN SELECT 1 END\nGO\nDECLARE @s NVARCHAR(MAX) = 'a' + @t\nEXEC(@s)\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql = N'a' + @p\n  EXEC(@sql)\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SELECT @sql = N'a' + @p WHERE 1=1;\n  EXEC(@sql);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql=N'a'+@p;\n  EXEC('' + @sql);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + UPPER(QUOTENAME(@p)));\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + NULL + @p);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + NCHAR(1000) + @p);\nEND\nGO\n",
    'CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql = @SQL + @p;\n  EXEC(@sql);\nEND\nGO\n',
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @sql NVARCHAR(MAX), @a NVARCHAR(50), @b NVARCHAR(50);\n  SET @sql = @a + 'x';\n  EXEC(@sql);\nEND\nGO\n",
    "SET @s = 'a' + @p;\nEXEC(@s",
    "DECLARE @s NVARCHAR(MAX);\nSET @s = 'a' + @p;\nEXEC((@s));",
    "DECLARE @s NVARCHAR(MAX);\nSET @s = 'a' + @p;\nEXEC (CAST(@s AS NVARCHAR(MAX)));",
    "DECLARE @s NVARCHAR(MAX);\nSET @s = 'a' + @p;\nEXEC sp_executesql @s, N'@x int', @x = 1;",
    "DECLARE @s NVARCHAR(MAX);\nSELECT @s = 'a' + @p\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX);\nSELECT TOP (1) PERCENT @s = 'a' + c FROM t\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX), @a NVARCHAR(10);\nSELECT @a = (SELECT 1 FROM t), @s = 'a' + c FROM t\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX);\nSELECT COUNT(*), @s = 'a' + c FROM t\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX);\nSET @s='a'+@p;\nIF 1=1 EXEC sp_executesql @s;",
    "DECLARE @s NVARCHAR(MAX);\nWHILE 1=1 SET @s='a'+@p\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX);\nWITH c AS (SELECT 1 AS x) SELECT @s = 'a' + CAST(x AS NVARCHAR(10)) FROM c;\nEXEC(@s);",
    "DECLARE @s NVARCHAR(MAX);\nSET @s = 'a' + [ x ] ;\nEXEC(@s);",
    'DECLARE @s NVARCHAR(MAX);\nSET @s = CONCAT(@p);\nEXEC(@s);',
    "DECLARE @s NVARCHAR(MAX);\nSET @s = N'x' + @p;\nEXEC(@s);",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + QUOTENAME(@p).z);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + @p);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC('a' + CHAR(1 + 1));\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  EXEC(N'it''s' + @p);\nEND\nGO\n",
    "DECLARE @s NVARCHAR(MAX), @t NVARCHAR(MAX);\nSET @s = 'a'; SET @s = @s COLLATE x + 'b'; EXEC(@s);",
    "DECLARE @s NVARCHAR(MAX) = ''; SELECT @s = @s + name FROM sys.tables; EXEC(@s);",
    "CREATE PROC b @p NVARCHAR(10) AS\nDECLARE @s NVARCHAR(MAX)\nSET @s = 'a' + @p\nEXEC(@s)\n",
    "DECLARE @s NVARCHAR(MAX) = N'a' + @t, @u INT = 1;\nEXEC(@s)",
    "DECLARE @s NVARCHAR(MAX)\nSET @s = N'a'\n+ @t\nEXEC(@s)",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  IF @p = 'x' EXEC('a' + @p);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  WHILE 1=1 EXEC('a' + @p);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  SELECT CASE WHEN 1=1 THEN 1 END; EXEC('a' + @p);\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  RETURN\n  EXEC('a' + @p)\n\nEND\nGO\n",
    "CREATE OR ALTER PROCEDURE dbo.p @p NVARCHAR(200)\nAS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n  DECLARE @rc INT; EXEC @rc = sp_executesql @stmt = N'a' + @p;\nEND\nGO\n",
]


@pytest.mark.parametrize("text", PROBE_UNSAFE, ids=[f"probe{i}" for i in range(len(PROBE_UNSAFE))])
def test_probe_unsafe_snippet_gets_a_finding(tmp_path, text):
    assert {i for i in ids(tmp_path, text) if i.startswith("TSQL-INJ")}


# -- An unclosed EXEC( ends at its own statement ---------------------------------------
def test_unclosed_exec_never_takes_a_variable_from_a_closed_statement_before_or_after(tmp_path):
    # a closed EXEC(@a); then code using @sql: @sql is not run text
    text = proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p, @a NVARCHAR(10) = N'y';\n  EXEC(@a);\n  PRINT @sql;\n")
    assert "TSQL-INJ-003" not in ids(tmp_path, text)


def test_unclosed_exec_swallows_later_statements_but_stays_review(tmp_path):
    text = proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC('SELECT 1'\n  PRINT @sql;\n")
    got = ids(tmp_path, text)           # the splitter now ends the unclosed EXEC( at its statement
    assert "TSQL-INJ-003" not in got
    assert all(h.confidence == "REVIEW" for h in hits(tmp_path, text))


def test_unclosed_exec_before_an_unsafe_exec_still_reports_the_second(tmp_path):
    text = proc("  EXEC('SELECT 1'\n  EXEC('a' + @p);\n")
    assert "TSQL-INJ-001" in ids(tmp_path, text)         # one hit per statement, on the first EXEC(
    text = proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC((((\n  EXEC(@sql);\n")
    assert {"TSQL-INJ-003", "TSQL-INJ-004"} <= ids(tmp_path, text)
    text = proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC('SELECT 1'\n  EXEC(@sql);\n")
    assert {"TSQL-INJ-003", "TSQL-INJ-004"} <= ids(tmp_path, text)


def test_truncated_exec_variable_is_still_reported_and_later_hits_survive(tmp_path):
    text = proc("  DECLARE @sql NVARCHAR(MAX) = N'x' + @p;\n  EXEC((((@sql;\n  EXEC('b' + @p);\n")
    got = {(i, h.line_no) for h in hits(tmp_path, text) for i in (h.rule.id, *h.also_matched)}
    assert ("TSQL-INJ-003", 7) in got and ("TSQL-INJ-001", 8) in got


def test_runner_name_inside_truncated_code_is_kept_as_review(tmp_path):
    text = proc("  EXEC((((\n  EXEC sp_executesql @x;\n")
    assert "TSQL-INJ-004" in ids(tmp_path, text)


# -- Fix round 2: wrapped concatenations, positional job steps, truncated statements ----------
_FORMS2 = _RUNNER_FORMS + [
    "EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', {e};",
    "EXEC msdb.dbo.sp_update_jobstep NULL, N'j', 1, N's', N'TSQL', {e};",
]


def _operand2(rng, depth):
    """(text, safe, is_string, safe_alone): is_string marks a string literal, QUOTENAME or a
    declared string variable; safe_alone is the answer when the operand is the whole chain
    (a parenthesised safe chain loses its parentheses)."""
    r = rng.random()
    if depth <= 0 or r < 0.35:
        return rng.choice([("N'SELECT 1 '", True, True, True), ("'x'", True, True, True),
                           ("42", True, False, True), ("NULL", True, False, True),
                           ("CHAR(39)", True, False, True), ("QUOTENAME(@p)", True, True, True),
                           ("@p", False, True, False), ("@q", False, True, False)])
    kind = rng.choice(["func", "cast", "convert", "isnull", "coalesce", "case", "paren", "collate",
                       "dbo", "castcat", "isnullcat"])
    inner, inner_safe, _n, _s = _expr2(rng, depth - 1)
    if kind == "castcat":
        return f"CAST(N'a' + {inner} AS NVARCHAR(MAX))", False, False, False
    if kind == "isnullcat":
        return f"ISNULL(CONVERT(NVARCHAR(MAX), {inner} + N'b'), N'')", False, False, False
    if kind == "coalesce":
        return f"COALESCE({inner}, N'')", False, False, False
    if kind == "paren":
        return f"({inner})", False, False, inner_safe
    return {
        "func": f"REPLACE({inner}, 'a', 'b')", "cast": f"CAST({inner} AS NVARCHAR(MAX))",
        "convert": f"CONVERT(NVARCHAR(MAX), {inner})", "isnull": f"ISNULL({inner}, N'')",
        "case": f"CASE WHEN 1 = 1 THEN {inner} ELSE N'b' END",
        "collate": f"{inner} COLLATE Latin1_General_CI_AS", "dbo": f"dbo.f({inner})",
    }[kind], False, False, False


def _flows(expr):
    """A variable reaches the text outside QUOTENAME(...): it must get a finding."""
    rest = expr.replace("QUOTENAME(@p)", "")
    return "@p" in rest or "@q" in rest


def _expr2(rng, depth):
    """(text, safe, top-level operand count, a top-level operand is a string)"""
    ops = [_operand2(rng, depth) for _ in range(rng.choice([1, 1, 2, 3]))]
    text = " + ".join(o[0] for o in ops)
    safe = ops[0][3] if len(ops) == 1 else all(o[1] for o in ops)
    if rng.random() < 0.3:
        text = f"({text})"
    return text, safe, len(ops), any(o[2] for o in ops)


def test_wrapped_concatenations_and_job_steps_are_reported_and_confirmed(tmp_path):
    rng = random.Random(20261201)
    checked = confirmed = 0
    for _ in range(80):
        expr, safe, nops, has_str = _expr2(rng, 3)
        for form in _FORMS2:
            text = proc("  DECLARE @h INT;\n  " + form.format(e=expr) + "\n", params="@p NVARCHAR(200), @q NVARCHAR(10)")
            hs = hits(tmp_path, text)
            got = {i for h in hs for i in (h.rule.id, *h.also_matched) if i != "TSQL-INJ-005"}
            assert got or not _flows(expr), (form, expr)
            checked += 1
            # a complete, string-shaped chain with an unsafe operand is CONFIRM
            positional = "jobstep N'" in form or "jobstep NULL" in form      # always REVIEW
            if _flows(expr) and nops >= 2 and has_str and not positional:
                assert any(h.rule.id in ("TSQL-INJ-001", "TSQL-INJ-002") and h.confidence == "CONFIRM"
                           for h in hs), (form, expr, [(h.rule.id, h.confidence) for h in hs])
                confirmed += 1
    assert checked == 80 * len(_FORMS2) and confirmed > 100


_TRUNCATED = ["EXEC((((N'x'", "EXEC('a'", "SET @t = (1 +", "SELECT ((", "EXEC(CAST(@q AS", "IF (@p = N'a'"]


def test_unsafe_text_after_a_truncated_statement_with_no_semicolons_is_reported(tmp_path):
    rng = random.Random(99)
    for n in range(60):
        lines, want = [], {}
        for k in range(rng.randint(3, 7)):
            if rng.random() < 0.35:
                lines.append("  " + rng.choice(_TRUNCATED))
                continue
            expr, safe, nops, has_str = _expr2(rng, 2)
            lines.append("  " + rng.choice(["EXEC({e})", "EXEC sp_executesql {e}", "EXEC sp_prepare @h OUTPUT, N'', {e}"]).format(e=expr))
            if _flows(expr):
                want[len(lines)] = (nops >= 2 and has_str)
        text = proc("  DECLARE @h INT\n" + "\n".join(lines) + "\n", params="@p NVARCHAR(200), @q NVARCHAR(10)")
        first = text.split("\n").index("  DECLARE @h INT") + 2           # line number of lines[0]
        hs = hits(tmp_path, text)
        for idx, confirm in want.items():
            on_line = [h for h in hs if h.line_no == first + idx - 1]
            assert on_line, (text, idx)
            if confirm:
                assert any(h.confidence == "CONFIRM" for h in on_line), (text, idx)


def test_job_step_positions_fire_for_chains_and_variables(tmp_path):
    for form in ("EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', {e};",
                 "EXEC msdb.dbo.sp_update_jobstep NULL, N'j', 1, N's', N'TSQL', {e};"):
        assert "TSQL-INJ-002" in ids(tmp_path, proc("  " + form.format(e="N'SELECT ' + @p") + "\n"))
        text = proc("  DECLARE @c NVARCHAR(MAX) = N'SELECT ' + @p;\n  " + form.format(e="@c") + "\n")
        assert "TSQL-INJ-003" in ids(tmp_path, text)


# -- Fix round 3: ISNULL / COALESCE alternatives, positional job steps, runner names ------------
def _conf_of(tmp_path, text, rids=("TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003")):
    got = [h for h in hits(tmp_path, text) if h.rule.id in rids]
    return {h.confidence for h in got}, got


_ALT_CASES = [
    # (expression, expected confidence of the chain finding)
    ("ISNULL('x' + 'y', @b)", "REVIEW"),
    ("ISNULL(@b, 'x' + 'y')", "REVIEW"),
    ("COALESCE(QUOTENAME(@a) + 'x', @b, 'z')", "REVIEW"),
    ("COALESCE(@b, QUOTENAME(@a) + 'x', 'z')", "REVIEW"),
    ("COALESCE('z', @b, QUOTENAME(@a) + 'x')", "REVIEW"),
    ("ISNULL(ISNULL(N'a' + QUOTENAME(@p), @b), '')", "REVIEW"),
    ("ISNULL(@b, ISNULL(N'a' + QUOTENAME(@p), ''))", "REVIEW"),
    ("ISNULL('', ISNULL(@b, N'a' + QUOTENAME(@p)))", "REVIEW"),
    ("ISNULL(N'a' + QUOTENAME(@p), CAST(@b AS NVARCHAR(10)))", "REVIEW"),
    ("ISNULL(CAST(@b AS NVARCHAR(10)), N'a' + QUOTENAME(@p))", "REVIEW"),
    ("COALESCE(N'a' + QUOTENAME(@p), @p)", "REVIEW"),
    ("COALESCE(@p, N'a' + QUOTENAME(@p))", "REVIEW"),
    # an unsafe operand inside the concatenation stays conclusive
    ("ISNULL(N'a' + @p, @b)", "CONFIRM"),
    ("ISNULL(@b, N'a' + @p)", "CONFIRM"),
    ("COALESCE(@b, N'a' + @p, N'')", "CONFIRM"),
]


@pytest.mark.parametrize("b_type", ["NVARCHAR(10)", "INT"])
@pytest.mark.parametrize("expr,conf", _ALT_CASES)
def test_isnull_and_coalesce_alternatives_are_kept(tmp_path, expr, conf, b_type):
    decl = f"  DECLARE @a NVARCHAR(10), @b {b_type};\n"
    direct = proc(decl + f"  EXEC({expr});\n")
    got, hs = _conf_of(tmp_path, direct, ("TSQL-INJ-001",))
    assert got, (expr, "no INJ-001")
    if conf == "REVIEW":
        assert got == {"REVIEW"}, (expr, b_type)
    else:
        assert got == {"CONFIRM"}, (expr, b_type)
    var = proc(decl + f"  DECLARE @s NVARCHAR(MAX) = {expr};\n  EXEC(@s);\n")
    got, hs = _conf_of(tmp_path, var, ("TSQL-INJ-003",))
    assert got == ({"REVIEW"} if conf == "REVIEW" else {"CONFIRM"}), (expr, b_type)


def test_cast_of_a_concatenation_to_a_number_is_only_inj_004(tmp_path):
    got = ids(tmp_path, proc("  EXEC(CAST(N'a' + @p AS INT));\n"))
    assert got & {"TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003"} == set() and "TSQL-INJ-004" in got
    got = ids(tmp_path, proc("  EXEC(CONVERT(INT, N'a' + @p, 1));\n"))
    assert got & {"TSQL-INJ-001", "TSQL-INJ-003"} == set() and "TSQL-INJ-004" in got


def test_safe_alternatives_do_not_fire(tmp_path):
    assert "TSQL-INJ-001" not in ids(tmp_path, proc("  EXEC(ISNULL(N'a' + QUOTENAME(@p), N''));\n"))
    assert "TSQL-INJ-001" not in ids(tmp_path, proc("  EXEC(COALESCE(N'a' + QUOTENAME(@p), N'b', N'c'));\n"))
    assert "TSQL-INJ-001" not in ids(tmp_path, proc("  EXEC(CAST(N'a' + QUOTENAME(@p) AS NVARCHAR(MAX)));\n"))


_JOB_NOTE = "This job step is passed by position; confirm which argument is @command."
_POS_FORMS = [
    "EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', {e};",
    "EXEC msdb.dbo.sp_update_jobstep NULL, N'j', 1, N's', N'TSQL', {e};",
]


@pytest.mark.parametrize("form", _POS_FORMS)
def test_positional_job_step_findings_are_review_with_the_note(tmp_path, form):
    for rid, body in [
        ("TSQL-INJ-002", form.format(e="N'SELECT ' + @p")),
        ("TSQL-INJ-003", "DECLARE @c NVARCHAR(MAX) = N'SELECT ' + @p;\n  " + form.format(e="@c")),
        ("TSQL-INJ-004", form.format(e="@p")),
    ]:
        (h,) = [h for h in hits(tmp_path, proc("  " + body + "\n")) if h.rule.id == rid or rid in h.also_matched
                if h.rule.id != "TSQL-INJ-005"][:1]
        assert h.confidence == "REVIEW" and _JOB_NOTE in (h.block_note or ""), (rid, h.rule.id)


def test_named_job_step_command_can_be_confirm_and_each_line_has_its_own_result(tmp_path):
    text = proc("  DECLARE @c NVARCHAR(MAX) = N'SELECT ' + @p;\n"
                "  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @c;\n"
                "  EXEC msdb.dbo.sp_add_jobstep N'j', 1, N's', N'TSQL', @c;\n")
    by_line = {h.line_no: h for h in hits(tmp_path, text) if h.rule.id == "TSQL-INJ-003"}
    assert by_line[7].confidence == "CONFIRM" and _JOB_NOTE not in (by_line[7].block_note or "")
    assert by_line[8].confidence == "REVIEW" and _JOB_NOTE in by_line[8].block_note


# -- A runner name the index has no call for is kept as REVIEW ---------------------------------
_RUNNER_NAMES = ["sp_executesql", "sp_prepare", "sp_prepexec", "sp_MSforeachdb", "sp_MSforeachtable",
                 "sp_add_jobstep", "sp_update_jobstep"]


@pytest.mark.parametrize("name", _RUNNER_NAMES)
def test_bare_runner_name_after_an_unclosed_case_is_kept_as_review(tmp_path, name):
    # a bare name is not a statement start, so it stays in the CASE statement: no call
    text = proc(f"  SELECT CASE WHEN 1 = 1 THEN 'x'\n  {name} N'SELECT ' + @p\n")
    got = {h.rule.id: h.confidence for h in hits(tmp_path, text)}
    assert "TSQL-INJ-004" in ids(tmp_path, text), (name, got)


@pytest.mark.parametrize("name,args", [
    ("sp_executesql", "N'SELECT ' + @p"),
    ("sp_prepare", "@h OUTPUT, N'', N'SELECT ' + @p"),
    ("sp_prepexec", "@h OUTPUT, N'', N'SELECT ' + @p"),
    ("sp_MSforeachdb", "N'SELECT ' + @p"),
    ("sp_MSforeachtable", "N'SELECT ' + @p"),
    ("sp_add_jobstep", "@job_name = N'j', @command = N'SELECT ' + @p"),
    ("sp_update_jobstep", "@job_name = N'j', @command = N'SELECT ' + @p"),
])
def test_exec_runner_after_an_unclosed_case_is_found_with_its_own_confirm(tmp_path, name, args):
    text = proc(f"  SELECT CASE WHEN 1 = 1 THEN 'x'\n  EXEC {name} {args}\n")
    got = {(h.rule.id, h.confidence, h.line_no) for h in hits(tmp_path, text)}
    assert ("TSQL-INJ-002", "CONFIRM", 7) in got, (name, got)


@pytest.mark.parametrize("stmt", [
    "GRANT EXECUTE ON sp_executesql TO public",
    "DENY EXECUTE ON sp_MSforeachdb TO public",
    "REVOKE EXECUTE ON sp_add_jobstep FROM public",
    "PRINT 'sp_executesql'",
    "-- sp_executesql",
    "/* sp_prepare */",
])
def test_runner_name_in_a_grant_a_string_or_a_comment_does_not_fire(tmp_path, stmt):
    assert not ids(tmp_path, proc(f"  {stmt}\n")) & {"TSQL-INJ-002", "TSQL-INJ-003", "TSQL-INJ-004"}


# -- Strong seeded invariant: the expected result comes from how the text was built ----------
# Nodes: ("lit", t) ("quote",) ("var", name) ("opaque", text, has_plus) ("paren", chain)
#        ("conv", kind, chain) ("alt", fn, [chains]);  a chain is a list of nodes joined by +.
def _g_chain(rng, depth):
    ops = [_g_op(rng, depth) for _ in range(rng.choice([1, 1, 2, 2, 3]))]
    if len(ops) >= 2 and not any(o[0] in ("lit", "quote", "var", "ccast") for o in ops):
        ops[0] = ("lit", "N'a '")
    return ops


def _g_op(rng, depth):
    r = rng.random()
    if depth <= 0 or r < 0.4:
        # ccast: a character CAST of an undeclared variable (with or without COLLATE) is a string
        # anchor on its own; uvar (undeclared) and ncast (a non-character CAST) are unsafe leaves
        return rng.choice([("lit", "N'SELECT 1 '"), ("lit", "'x'"), ("quote",), ("var", "@p"), ("var", "@q"),
                           ("ccast", False), ("ccast", True), ("uvar",), ("ncast", "INT"), ("ncast", "DATE")])
    kind = rng.choice(["opaque", "conv", "conv", "alt", "alt", "alt", "paren"])
    if kind == "opaque":
        inner = _g_chain(rng, depth - 1)
        wrap = rng.choice(["REPLACE({}, 'a', 'b')", "dbo.f({})", "CASE WHEN 1 = 1 THEN {} ELSE N'b' END"])
        text = wrap.format(_g_text(inner))
        return ("opaque", text, "+" in text)
    if kind == "conv":
        return ("conv", rng.choice(["cast", "convert"]), _g_chain(rng, depth - 1), rng.random() < 0.4)
    if kind == "alt":
        fn = rng.choice(["ISNULL", "COALESCE"])
        values = [_g_chain(rng, depth - 1) for _ in range(2 if fn == "ISNULL" else rng.choice([2, 3]))]
        return ("alt", fn, values)
    return ("paren", _g_chain(rng, depth - 1))


def _g_alt_top(rng):
    """ISNULL / COALESCE with one concatenation among the values, in any position, plus
    plain alternatives (safe or not), possibly nested and inside a CAST."""
    fn = rng.choice(["ISNULL", "COALESCE"])
    n = 2 if fn == "ISNULL" else rng.choice([2, 3])
    pos = rng.randrange(n)
    values = []
    for i in range(n):
        if i == pos:
            values.append([("lit", "N'a '"), rng.choice([("quote",), ("lit", "'x'"), ("var", "@p")])])
        else:
            values.append([rng.choice([("lit", "N''"), ("var", "@q"), ("quote",), ("opaque", "dbo.f(@q)", False)])])
    node = ("alt", fn, values)
    if rng.random() < 0.4:
        node = ("alt", rng.choice(["ISNULL", "COALESCE"]),
                [[node], [rng.choice([("lit", "N''"), ("var", "@q")])]])
        if rng.random() < 0.5:
            node = ("alt", "COALESCE", [[("var", "@q")], [node], [("lit", "N''")]])
    if rng.random() < 0.3:
        node = ("conv", rng.choice(["cast", "convert"]), [node], rng.random() < 0.5)
    return [node]


def _g_text(chain):
    return " + ".join(_g_op_text(o) for o in chain)


def _g_op_text(o):
    k = o[0]
    if k == "lit":
        return o[1]
    if k == "quote":
        return "QUOTENAME(@p)"
    if k == "var":
        return o[1]
    if k == "opaque":
        return o[1]
    if k == "ccast":
        return "CAST(@u AS NVARCHAR(MAX))" + (" COLLATE Latin1_General_CI_AS" if o[1] else "")
    if k == "uvar":
        return "@v"
    if k == "ncast":
        return f"CAST(@q AS {o[1]})"
    if k == "paren":
        return "(" + _g_text(o[1]) + ")"
    if k == "conv":
        t = _g_text(o[2])
        text = f"CAST({t} AS NVARCHAR(MAX))" if o[1] == "cast" else f"CONVERT(NVARCHAR(MAX), {t})"
        return text + (" COLLATE [Latin1_General_CI_AS]" if len(o) > 3 and o[3] else "")
    return o[1] + "(" + ", ".join(_g_text(v) for v in o[2]) + ")"


_SAFE_LEAF = (False, False)          # (unsafe, alternative)


def _g_strip(chain):
    """Outer parentheses around a whole value are removed."""
    while len(chain) == 1 and chain[0][0] == "paren":
        chain = chain[0][1]
    return chain


def _g_raw_leaf(o):
    """A concatenation operand taken as it is (never unpacked further)."""
    return _SAFE_LEAF if o[0] in ("lit", "quote") else (True, False)


def _g_leaves(o):
    """(leaves, found) of one operand: leaves are (unsafe, alt); found = a string
    concatenation was unpacked somewhere inside the wrapper."""
    k = o[0]
    if k in ("lit", "quote"):
        return [_SAFE_LEAF], False
    if k in ("var", "opaque", "paren", "ccast", "uvar", "ncast"):
        return [(True, False)], False
    if k == "conv":
        chain = _g_strip(o[2])
        if len(chain) >= 2:
            return [_g_raw_leaf(x) for x in chain], True
        return (_g_leaves(chain[0]) if chain[0][0] in ("conv", "alt") else ([(True, False)], False))
    out, found = [], False
    plain = []
    for chain in map(_g_strip, o[2]):
        if len(chain) >= 2:
            out.extend(_g_raw_leaf(x) for x in chain)
            found = True
        elif chain[0][0] in ("conv", "alt"):
            lv, f = _g_leaves(chain[0])
            if f:
                out.extend(lv)
                found = True
            else:
                plain.append(chain[0])
        else:
            plain.append(chain[0])
    if not found:
        return [(True, False)], False
    for x in plain:                                   # kept as alternatives
        out.append((False, True) if x[0] in ("lit", "quote") else (True, True))
    return out, True


def _g_expect(chain):
    """("none" | "review" | "confirm") for the INJ-001/002/003 finding, from the construction."""
    chain = _g_strip(chain)
    leaves = []
    for o in chain:
        lv, _f = _g_leaves(o)
        leaves.extend(lv)
    if len(chain) == 1 and len(leaves) == 1:
        o = chain[0]
        return "review" if (o[0] == "opaque" and o[2]) else "none"
    if not any(unsafe for unsafe, _alt in leaves):
        return "none"
    return "confirm" if any(unsafe and not alt for unsafe, alt in leaves) else "review"


_G_FORMS = [("TSQL-INJ-001", "EXEC({e});"), ("TSQL-INJ-002", "EXEC sp_executesql {e};"),
            ("TSQL-INJ-002", "EXEC sp_executesql @stmt = {e};"),
            ("TSQL-INJ-002", "EXEC sp_prepare @h OUTPUT, N'', {e};"),
            ("TSQL-INJ-002", "EXEC sp_MSforeachdb {e};"),
            ("TSQL-INJ-002", "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = {e};"),
            ("TSQL-INJ-003", "DECLARE @s NVARCHAR(MAX) = {e};\n  EXEC(@s);")]


def test_strong_invariant_rule_and_confidence_follow_the_construction(tmp_path):
    rng = random.Random(31337)
    counts = {"none": 0, "review": 0, "confirm": 0}
    for n in range(180):
        chain = _g_chain(rng, 3) if n % 3 == 0 else _g_alt_top(rng)
        want = _g_expect(chain)
        counts[want] += 1
        expr = _g_text(chain)
        for rid, form in _G_FORMS:
            text = proc("  DECLARE @h INT;\n  " + form.format(e=expr) + "\n", params="@p NVARCHAR(200), @q NVARCHAR(10)")
            hs = [h for h in hits(tmp_path, text) if h.rule.id in ("TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003")
                  or {"TSQL-INJ-001", "TSQL-INJ-002", "TSQL-INJ-003"} & set(h.also_matched)]
            if want == "none":
                assert not hs, (form, expr, [(h.rule.id, h.confidence) for h in hs])
            elif want == "review":
                assert hs and all(h.confidence == "REVIEW" for h in hs), (form, expr)
            else:
                assert any(h.confidence == "CONFIRM" for h in hs), (form, expr, [(h.rule.id, h.confidence) for h in hs])
    assert min(counts.values()) >= 15, counts


# -- Fix round 4 -----------------------------------------------------------------------------
@pytest.mark.parametrize("coll", ["COLLATE Latin1_General_CI_AS", "COLLATE [Latin1_General_CI_AS]"])
@pytest.mark.parametrize("expr", [
    "CAST('x' AS NVARCHAR(MAX)) {c} + @z",
    "@z + CONVERT(NVARCHAR(MAX), 'x') {c}",
    "CAST(@z AS VARCHAR(10)) {c} + @y",
    "QUOTENAME(@z) {c} + @y",
])
def test_collate_after_a_character_conversion_keeps_the_string_shape(tmp_path, coll, expr):
    e = expr.format(c=coll)
    for text in (proc(f"  EXEC({e});\n", params=""),
                 proc(f"  DECLARE @s NVARCHAR(MAX) = {e};\n  EXEC(@s);\n", params="")):
        got = {(h.rule.id, h.confidence) for h in hits(tmp_path, text) if h.rule.id in ("TSQL-INJ-001", "TSQL-INJ-003")}
        assert got and {c for _r, c in got} == {"CONFIRM"}, (e, got)


def test_collate_does_not_make_an_operand_safe_or_numeric_only(tmp_path):
    for e in ("'a' + QUOTENAME(@p) COLLATE x", "'a' + @p COLLATE x", "'a' + CAST(@p AS NVARCHAR(10)) COLLATE x",
              "'a' + CAST(@id AS NVARCHAR(10)) COLLATE [x]", "'a' + CAST(@id AS NVARCHAR(10)) COLLATE x + 'b'"):
        text = proc(f"  DECLARE @id INT;\n  EXEC({e});\n")
        conf, note = _conf(tmp_path, text, "TSQL-INJ-001")
        assert conf == "CONFIRM" and NUM_NOTE not in note and tsql_rules.UNRESOLVED_NOTE not in note, e


def test_a_non_character_cast_with_collate_is_not_a_string(tmp_path):
    got = ids(tmp_path, proc("  EXEC(CAST(@p AS INT) COLLATE x);\n"))
    assert "TSQL-INJ-001" not in got and "TSQL-INJ-004" in got


_LATER = [
    # (text, line -> rule that must be CONFIRM on that line)
    ("DECLARE @s NVARCHAR(MAX) = N'SELECT ' + @p;\nEXECUTE (CASE WHEN\nEXEC(@s)\nGO\n", {3: "TSQL-INJ-003"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nEXEC sp_executesql N'SELECT ' + @p\nGO\n", {2: "TSQL-INJ-002"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN\nDECLARE @s NVARCHAR(MAX) = N'a' + @p;\nEXEC(@s)\nGO\n", {3: "TSQL-INJ-003"}),
    ("SELECT CASE WHEN @a = 1 THEN CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nIF 1 = 1 EXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nIF 1 = 1\nEXEC('SELECT ' + @p)\nGO\n", {3: "TSQL-INJ-001"}),
    ("SELECT a FROM t ORDER BY CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("SET @x = CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("UPDATE t SET a = CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nGO\n", {2: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nSET @n = 1\nEXEC('SELECT ' + @p)\nGO\n", {3: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nSELECT CASE WHEN 1 = 1 THEN 'y'\nEXEC('SELECT ' + @p)\nGO\n", {3: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nWHILE 1 = 1\nEXEC('SELECT ' + @p)\nGO\n", {3: "TSQL-INJ-001"}),
    ("SELECT CASE WHEN 1 = 1 THEN 'x'\nEXEC('SELECT ' + @p)\nEXEC('SELECT ' + @q)\nGO\n",
     {2: "TSQL-INJ-001", 3: "TSQL-INJ-001"}),
]


@pytest.mark.parametrize("text,want", _LATER)
def test_every_line_after_an_unclosed_case_has_its_own_confirm(tmp_path, text, want):
    got = {}
    for h in hits(tmp_path, text):
        if h.confidence == "CONFIRM":
            got.setdefault(h.line_no, set()).update({h.rule.id, *h.also_matched})
    for line, rid in want.items():
        assert rid in got.get(line, set()), (line, rid, got)


@pytest.mark.parametrize("verb,tail", [("GRANT", "TO u1"), ("DENY", "TO u1"), ("REVOKE", "FROM u1")])
@pytest.mark.parametrize("name", _RUNNER_NAMES)
@pytest.mark.parametrize("pre", ["", "SELECT CASE WHEN 1 = 1 THEN 'x'\n"])
def test_grant_deny_revoke_never_fire_the_runner_fallback(tmp_path, verb, tail, name, pre):
    got = ids(tmp_path, f"{pre}{verb} EXECUTE ON {name} {tail};\nGO\n")
    assert "TSQL-INJ-004" not in got, (verb, name, pre)
    got = ids(tmp_path, f"{pre}{verb} EXECUTE ON [sys].[{name}] {tail}\nGO\n")
    assert "TSQL-INJ-004" not in got, (verb, name, pre)


def test_the_fallback_fires_for_a_runner_after_a_call_with_another_name(tmp_path):
    for name in _RUNNER_NAMES:
        text = f"SET @s = CAST(\nEXEC sp_pre\n{name} N'j', 1, N's', N'TSQL', @p;\nGO\n"
        assert "TSQL-INJ-004" in ids(tmp_path, text), name


def test_the_fallback_is_skipped_when_the_index_has_the_call_at_that_name(tmp_path):
    text = proc("  EXEC [sys].[sp_executesql] N'SELECT 1';\n  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = N'SELECT 1';\n")
    assert "TSQL-INJ-004" not in ids(tmp_path, text)
