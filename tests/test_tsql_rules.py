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
