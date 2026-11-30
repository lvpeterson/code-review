"""Shared helpers and the table of cases for the T-SQL rule tests.

Every task adds its SPEC rows and CASES here; the named tests of a task go in their own
tests/test_tsql_<topic>.py. Helpers: proc (a clean module around a body), hits and ids
(scan one file), one (the single hit of a rule), rule_by_id, scan_only (a scan of one rule
over a text, for growth tests) and first_positive (the first positive case of a rule).
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL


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


def rule_by_id(rid):
    (r,) = [r for r in tsql_rules.RULES if r.id == rid]
    return r


def one(tmp_path, text, rid):
    (h,) = [h for h in hits(tmp_path, text) if h.rule.id == rid]
    return h


def scan_only(rid):
    rule = rule_by_id(rid)

    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], [rule], TSQL, tsql_rules.build_facts)
    return run


def first_positive(rid):
    return next(t for r, t, f in CASES if r == rid and f)
