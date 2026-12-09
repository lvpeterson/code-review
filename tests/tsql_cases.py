"""Shared helpers and the table of cases for the T-SQL rule tests.

Every task adds its SPEC rows and CASES here; the named tests of a task go in their own
tests/test_tsql_<topic>.py. Helpers: proc (a clean module around a body), hits and ids
(scan one file), one (the single hit of a rule), rule_by_id, scan_only (a scan of one rule
over a text, for growth tests) and first_positive (the first positive case of a rule).
"""
from __future__ import annotations

import re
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


def catch(body):
    """A module whose TRY runs SELECT 1 and whose CATCH holds `body` (lines of code, each ending in a newline)."""
    return ("CREATE OR ALTER PROCEDURE dbo.p AS\nBEGIN\n  SET NOCOUNT ON;\n  SET XACT_ABORT ON;\n"
            "  BEGIN TRY\n    SELECT 1;\n  END TRY\n  BEGIN CATCH\n" + body + "  END CATCH\nEND\nGO\n")


SPEC: dict[str, tuple[str, str, tuple]] = {
    "TSQL-INJ-001": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-002": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-003": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-004": ("MEDIUM", "REVIEW", ("A05", "A03", "API8", "api_surface")),
    "TSQL-INJ-005": ("HIGH", "REVIEW", ("A05", "A03", "API8", "api_surface")),
    "TSQL-CMD-001": ("HIGH", "CONFIRM", ("A05", "A03", "API8", "api_surface")),
    "TSQL-CMD-002": ("HIGH", "REVIEW", ("A05", "A03", None, "api_surface")),
    "TSQL-PRIV-001": ("HIGH", "CONFIRM", ("A05", "A03", None, "api_surface")),
    "TSQL-PRIV-002": ("HIGH", "CONFIRM", ("A05", "A03", None, "api_surface")),
    "TSQL-INT-004": ("HIGH", "CONFIRM", ("A08", "A08", None, "api_surface")),
    "TSQL-EXC-001": ("HIGH", "CONFIRM", ("A10", "A04", None, "api_surface")),
    "TSQL-EXC-002": ("HIGH", "REVIEW", ("A10", "A04", None, "api_surface")),
    "TSQL-EXC-003": ("MEDIUM", "CONFIRM", ("A10", "A05", "API8", "api_surface")),
    "TSQL-EXC-004": ("MEDIUM", "REVIEW", ("A10", "A04", None, "api_surface")),
    "TSQL-LOG-003": ("MEDIUM", "CONFIRM", ("A09", "A09", None, "api_surface")),
    "TSQL-AUTHZ-001": ("MEDIUM", "REVIEW", ("A01", "A01", "API5", "api_surface")),
    "TSQL-AUTHZ-002": ("HIGH", "CONFIRM", ("A01", "A01", "API5", "api_surface")),
    "TSQL-AUTHZ-003": ("HIGH", "CONFIRM", ("A01", "A01", "API5", "api_surface")),
    "TSQL-AUTHZ-004": ("HIGH", "REVIEW", ("A01", "A01", "API5", "api_surface")),
    "TSQL-AUTHZ-005": ("MEDIUM", "REVIEW", ("A01", "A01", "API5", "api_surface")),
    "TSQL-CRED-001": ("HIGH", "CONFIRM", ("A07", "A07", "API2", "api_surface")),
    "TSQL-CRED-002": ("HIGH", "CONFIRM", ("A07", "A07", "API2", "api_surface")),
    "TSQL-CRED-003": ("MEDIUM", "CONFIRM", ("A07", "A07", "API2", "api_surface")),
    "TSQL-CFG-001": ("HIGH", "CONFIRM", ("A02", "A05", "API8", "api_surface")),
    "TSQL-CFG-002": ("HIGH", "CONFIRM", ("A02", "A05", "API8", "api_surface")),
    "TSQL-CFG-003": ("HIGH", "CONFIRM", ("A02", "A05", "API8", "api_surface")),
    "TSQL-LOG-001": ("HIGH", "CONFIRM", ("A09", "A09", None, "api_surface")),
    "TSQL-LOG-002": ("HIGH", "CONFIRM", ("A09", "A09", None, "api_surface")),
    "TSQL-CRYPTO-001": ("HIGH", "CONFIRM", ("A04", "A02", None, "api_surface")),
    "TSQL-CRYPTO-002": ("HIGH", "CONFIRM", ("A04", "A02", None, "api_surface")),
    "TSQL-CRYPTO-003": ("MEDIUM", "CONFIRM", ("A04", "A02", None, "api_surface")),
    "TSQL-CRYPTO-004": ("MEDIUM", "CONFIRM", ("A04", "A02", None, "api_surface")),
    "TSQL-SC-001": ("HIGH", "CONFIRM", ("A03", "A08", None, "api_surface")),
    "TSQL-SC-002": ("MEDIUM", "REVIEW", ("A03", "A08", None, "api_surface")),
    "TSQL-SC-003": ("MEDIUM", "REVIEW", ("A03", "A08", None, "api_surface")),
    "TSQL-SC-004": ("MEDIUM", "CONFIRM", ("A03", "A06", "API9", "always")),
    "TSQL-SC-005": ("HIGH", "CONFIRM", ("A03", "A08", None, "api_surface")),
    "TSQL-INT-001": ("MEDIUM", "REVIEW", ("A08", "A08", None, "api_surface")),
    "TSQL-INT-002": ("MEDIUM", "REVIEW", ("A08", "A08", None, "api_surface")),
    "TSQL-INT-003": ("MEDIUM", "REVIEW", ("A08", "A08", None, "api_surface")),
    "TSQL-NET-001": ("MEDIUM", "REVIEW", ("A01", "A10", "API7", "always")),
    "TSQL-NET-002": ("MEDIUM", "REVIEW", ("A01", "A10", "API7", "always")),
    "TSQL-NET-003": ("MEDIUM", "REVIEW", ("A01", "A01", None, "api_surface")),
    "TSQL-XSS-001": ("MEDIUM", "REVIEW", ("A05", "A03", None, "api_surface")),
    "TSQL-DATA-001": ("LOW", "REVIEW", ("A06", "A04", "API3", "api_surface")),
    "TSQL-DATA-002": ("MEDIUM", "REVIEW", ("A04", "A02", None, "api_surface")),
    "TSQL-CONSUME-001": ("MEDIUM", "REVIEW", ("A08", "A08", "API10", "always")),
}

# the category of each rule family (the part of the id between the dialect and the number)
CATEGORIES = {"INJ": "SQL Injection", "CMD": "Command Execution", "PRIV": "Privilege Escalation",
              "INT": "Code Integrity", "EXC": "Exception Handling", "LOG": "Audit & Logging",
              "CFG": "Security Misconfiguration", "CRYPTO": "Cryptography", "SC": "Supply Chain",
              "NET": "File & Network Access", "XSS": "Web Output", "DATA": "Data Exposure",
              "CONSUME": "Untrusted API Consumption"}
# the rules whose category is not the one of their family (Task 7: the families AUTHZ and CRED hold
# several categories)
CATEGORY_BY_ID = {"TSQL-AUTHZ-001": "Execution Context", "TSQL-AUTHZ-002": "Grants", "TSQL-AUTHZ-003": "Grants",
                  "TSQL-AUTHZ-004": "Client-Controlled Identity", "TSQL-AUTHZ-005": "Execution Context",
                  "TSQL-CRED-001": "Hardcoded Credentials", "TSQL-CRED-002": "Hardcoded Credentials",
                  "TSQL-CRED-003": "Password Policy"}

# the call of sp_invoke_external_rest_endpoint that the rows of Task 10 build on
REST = ("  DECLARE @r NVARCHAR(MAX);\n  EXEC sp_invoke_external_rest_endpoint\n    @url = N'https://api.example.com/x',\n"
        "    @response = @r OUTPUT;\n")

CASES: list[tuple[str, str, bool]] = [
    ("TSQL-INJ-001", proc("  EXEC('SELECT * FROM t WHERE n = ''' + @p + '''');\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('a' + 'b'); EXEC('a' + @p);\n"), True),
    ("TSQL-INJ-001", proc("  EXECUTE (N'SELECT 1 ' +\n    @p) AT srv;\n"), True),
    ("TSQL-INJ-001", proc("  EXEC(CONCAT('SELECT ', @p));\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('TRUNCATE ' + 'TABLE ' + 'staging');\n"), False),
    ("TSQL-INJ-001", proc("  EXEC('SELECT * FROM ' + QUOTENAME(@p));\n"), False),
    ("TSQL-INJ-001", proc("  PRINT 'EXEC(''a'' + @p)'; -- EXEC('a' + @p)\n"), False),
    ("TSQL-INJ-001", proc("  EXEC('SELECT ' + QUOTENAME(@p) + @p);\n"), True),
    ("TSQL-INJ-001", proc("  EXEC('SELECT ' + QUOTENAME(@p) COLLATE x);\n"), False),   # COLLATE does not undo QUOTENAME (branch fix wave B)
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
    # -- Task 5: command execution, dynamic privileges and dynamic code -----------------
    ("TSQL-CMD-001", proc("  EXEC [master]..[xp_cmdshell] @p;\n"), True),
    ("TSQL-CMD-001", "xp_cmdshell 'dir'\nGO\n", True),
    ("TSQL-CMD-001", proc("  DECLARE @c NVARCHAR(200) = N'xp_cmdshell ''dir''';\n  EXEC(@c);\n"), True),
    ("TSQL-CMD-001", "EXEC sp_configure 'xp_cmdshell', 0;\nGO\n", False),
    ("TSQL-CMD-001", proc("  PRINT 'xp_cmdshell is disabled';\n"), False),
    ("TSQL-CMD-001", "DENY EXECUTE ON xp_cmdshell TO app;\nGO\n", False),
    ("TSQL-CMD-002", proc("  EXEC sp_OACreate 'WScript.Shell', @o OUT;\n"), True),
    ("TSQL-CMD-002", "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j',\n  @subsystem = N'PowerShell',\n  @command = N'x';\nGO\n", True),
    ("TSQL-CMD-002", "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = N'TSQL', @command = N'SELECT 1';\nGO\n", False),
    ("TSQL-PRIV-001", proc("  EXEC('GRANT CONTROL TO ' + @p);\n"), True),
    ("TSQL-PRIV-001", proc("  DECLARE @s NVARCHAR(200);\n  SET @s = N'ALTER ROLE db_owner ADD MEMBER ' + @p;\n  EXEC sp_executesql @s;\n"), True),
    ("TSQL-PRIV-001", proc("  PRINT 'GRANT failed';\n"), False),
    ("TSQL-PRIV-001", "GRANT SELECT ON t TO app;\nGO\n", False),
    ("TSQL-PRIV-002", proc("  EXEC('DROP TABLE ' + @p);\n"), True),
    ("TSQL-PRIV-002", "EXEC sp_MSforeachtable 'TRUNCATE TABLE ?';\nGO\n", True),
    ("TSQL-PRIV-002", proc("  DROP TABLE #t;\n  RAISERROR('DROP TABLE failed', 16, 1);\n"), False),
    ("TSQL-INT-004", proc("  EXEC('CREATE PROCEDURE ' + @p + ' AS SELECT 1');\n"), True),
    ("TSQL-INT-004", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE OR ALTER FUNCTION ' + @p;\n  EXEC sp_executesql @s;\n"), True),
    ("TSQL-INT-004", proc("  EXEC('CREATE PROCEDURE fixed AS SELECT 1');\n"), False),
    ("TSQL-INT-004", proc("  EXEC('CREATE TABLE ' + @p);\n"), False),
    ("TSQL-CMD-001", proc("  EXEC('EXEC sp_configure ''show advanced options''\nRECONFIGURE\nEXEC xp_cmdshell ''dir''');\n"), True),
    ("TSQL-CMD-001", proc("  DECLARE @s NVARCHAR(100) = N'master..xp_cmdshell';\n  EXEC @s 'dir';\n"), True),
    ("TSQL-CMD-001", proc("  EXEC('EXEC my_xp_cmdshell ''dir''');\n"), False),
    ("TSQL-CMD-002", proc("  DECLARE @sub NVARCHAR(40) = N'TSQL';\n  FETCH c INTO @sub;\n  EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @subsystem = @sub, @command = N'SELECT 1';\n"), True),
    ("TSQL-CMD-002", proc("  EXEC(CONCAT(N'EXEC sp_OA', N'Create ''x'', @o OUT'));\n"), True),
    ("TSQL-PRIV-001", proc("  DECLARE @s NVARCHAR(MAX) = N'ALTER ';\n  SET @s += N'ROLE r ADD MEMBER ' + @p;\n  EXEC(@s);\n"), True),
    ("TSQL-PRIV-002", proc("  DECLARE @s NVARCHAR(MAX) = N'DROP ';\n  SET @s += N'TABLE ' + @p;\n  EXEC(@s);\n"), True),
    ("TSQL-PRIV-002", proc("  DECLARE @a NVARCHAR(20) = N'DROP ', @b NVARCHAR(20) = N'TABLE t';\n  EXEC(@a + @b);\n"), True),
    ("TSQL-PRIV-002", proc("  EXEC(CONCAT(N'DROP ', N'TABLE ', @p));\n"), True),
    ("TSQL-PRIV-002", proc("  EXEC('SELECT 1 AS DROPPED');\n  PRINT 'DROP ' + @p;\n"), False),
    ("TSQL-INT-004", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE ';\n  SET @s += N'PROC p AS ' + @p;\n  EXEC(@s);\n"), True),
    # -- Task 5 fix round 2: one run text per chain --------------------------------------
    ("TSQL-PRIV-002", proc("  EXEC(N'SELECT 1 AS x' + N'DROP TABLE t');\n"), False),
    ("TSQL-PRIV-002", proc("  DECLARE @a NVARCHAR(20) = N'DROP ';\n  EXEC(@a);\n  EXEC dbo.run N'DROP', N'TABLE t';\n"), False),
    ("TSQL-INT-004", proc("  EXEC(N'SELECT ''a -- b''; CREATE PROC q AS SELECT 1' + @p);\n"), True),
    ("TSQL-INT-004", proc("  EXEC(N'CREATE OR ' + @p + N' PROC q AS SELECT 1');\n"), True),
    # -- Task 6: error handling and secrets in output ---------------------------------------
    # (the first positive of each rule is a script of a few lines, so the shared growth test of every
    # rule, which repeats it 4,000 times, stays cheap)
    ("TSQL-EXC-001", "BEGIN TRY SELECT 1 END TRY BEGIN CATCH END CATCH\nGO\n", True),
    ("TSQL-EXC-002", "BEGIN TRY SELECT 1 END TRY BEGIN CATCH ROLLBACK END CATCH\nGO\n", True),
    ("TSQL-EXC-003", "BEGIN TRY SELECT 1 END TRY BEGIN CATCH PRINT ERROR_MESSAGE() END CATCH\nGO\n", True),
    ("TSQL-EXC-004", "BEGIN TRAN\nCOMMIT\nGO\n", True),
    ("TSQL-LOG-003", "PRINT @password\nGO\n", True),
    ("TSQL-EXC-001", catch("    -- ignore\n"), True),
    ("TSQL-EXC-001", catch("    SELECT NULL; RETURN 0;\n"), True),
    ("TSQL-EXC-001", catch("    THROW;\n"), False),
    ("TSQL-EXC-002", catch("    ROLLBACK;\n"), True),
    ("TSQL-EXC-002", catch("    RAISERROR('failed', 10, 1);\n"), True),
    ("TSQL-EXC-002", catch("    PRINT 'will not THROW';\n"), True),
    ("TSQL-EXC-002", catch("    EXEC dbo.catalog_sync;\n"), True),
    ("TSQL-EXC-002", catch("    BEGIN TRY SELECT 1 END TRY BEGIN CATCH THROW; END CATCH\n"), True),
    ("TSQL-EXC-002", catch("    RAISERROR('failed (a, b)', 16, 1);\n"), False),
    ("TSQL-EXC-002", catch("    EXEC dbo.usp_LogError;\n"), False),
    ("TSQL-EXC-002", catch("    INSERT INTO dbo.error_log (m) VALUES (ERROR_MESSAGE());\n"), False),
    ("TSQL-EXC-003", catch("    ROLLBACK\n    SELECT 1 AS ok,\n      ERROR_MESSAGE() AS err\n"), True),
    ("TSQL-EXC-003", catch("    PRINT ERROR_MESSAGE();\n"), True),
    ("TSQL-EXC-003", "CREATE PROC p @e NVARCHAR(4000) OUTPUT AS\nBEGIN TRY SELECT 1 END TRY\nBEGIN CATCH SET @e = ERROR_MESSAGE(); END CATCH\nGO\n", True),
    ("TSQL-EXC-003", catch("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = ERROR_MESSAGE();\n    THROW;\n"), False),
    ("TSQL-EXC-003", catch("    INSERT INTO dbo.error_log (m)\n    SELECT ERROR_MESSAGE();\n"), False),
    ("TSQL-EXC-004", "CREATE PROC p AS\nBEGIN\n  BEGIN TRAN;\n  UPDATE t SET a = 1;\n  COMMIT;\nEND\nGO\n", True),
    ("TSQL-EXC-004", "CREATE PROC p AS\nBEGIN\n  PRINT 'SET XACT_ABORT ON';\n  BEGIN TRANSACTION;\n  COMMIT;\nEND\nGO\n", True),
    ("TSQL-EXC-004", proc("  BEGIN TRAN;\n  COMMIT;\n"), False),
    ("TSQL-LOG-003", proc("  PRINT 'pw ' + @user_password;\n"), True),
    ("TSQL-LOG-003", proc("  INSERT INTO dbo.audit_trail (m)\n  SELECT @api_token;\n"), True),
    ("TSQL-LOG-003", proc("  RAISERROR('bad %s', 16, 1, @secret);\n"), True),
    ("TSQL-LOG-003", proc("  PRINT 'password reset sent';\n"), False),
    ("TSQL-LOG-003", proc("  INSERT INTO user_logins (t) VALUES (@token);\n"), False),
    ("TSQL-LOG-003", proc("  PRINT @password_hash;\n"), False),
    # -- Task 7: access control and credentials (the brief's rows, then more forms) --------------------
    ("TSQL-AUTHZ-001", proc("  SELECT 1;\n", opts="\nWITH RECOMPILE,\n  EXECUTE AS OWNER"), True),
    ("TSQL-AUTHZ-001", proc("  SELECT 1;\n", opts=" WITH EXECUTE AS N'svc'"), True),
    ("TSQL-AUTHZ-001", proc("  SELECT 1;\n", opts=" WITH EXECUTE AS CALLER"), False),
    ("TSQL-AUTHZ-001", "EXECUTE AS USER = 'x';\nREVERT;\nGO\n", False),
    ("TSQL-AUTHZ-002", "GRANT EXECUTE ON dbo.p\n  TO app, [public]\nGO\n", True),
    ("TSQL-AUTHZ-002", "GRANT CONNECT TO guest;\nGO\n", True),
    ("TSQL-AUTHZ-002", "GRANT SELECT ON dbo.[public] TO app;\nREVOKE SELECT ON t FROM public;\nDENY SELECT ON t TO public;\nGO\n", False),
    ("TSQL-AUTHZ-002", "GRANT SELECT ON t TO public_reader;\nGO\n", False),
    ("TSQL-AUTHZ-003", "ALTER SERVER ROLE [sysadmin]\n  ADD MEMBER [app];\nGO\n", True),
    ("TSQL-AUTHZ-003", "sp_addsrvrolemember @loginame = N'app', @rolename = N'sysadmin'\nGO\n", True),
    ("TSQL-AUTHZ-003", "EXEC sp_addrolemember 'db_owner', 'app';\nGO\n", True),
    ("TSQL-AUTHZ-003", "GRANT VIEW SERVER STATE, CONTROL SERVER TO app;\nGO\n", True),
    ("TSQL-AUTHZ-003", "ALTER ROLE db_owner DROP MEMBER app;\nDENY CONTROL SERVER TO app;\nALTER ROLE db_datareader ADD MEMBER app;\nGO\n", False),
    ("TSQL-AUTHZ-004", proc("  IF APP_NAME() = 'admin' SELECT 1;\n"), True),
    ("TSQL-AUTHZ-004", proc("  SELECT a FROM t\n  WHERE owner =\n    SESSION_CONTEXT(N'uid');\n"), True),
    ("TSQL-AUTHZ-004", proc("  DECLARE @h SYSNAME = HOST_NAME();\n  INSERT INTO t (h) VALUES (HOST_NAME());\n"), False),
    ("TSQL-AUTHZ-005", proc("  EXECUTE AS USER = 'svc';\n  SELECT 1;\n"), True),
    ("TSQL-AUTHZ-005", proc("  REVERT;\n  EXEC AS LOGIN = N'svc'\n"), True),
    ("TSQL-AUTHZ-005", proc("  EXECUTE AS USER = 'svc' WITH NO REVERT;\n  REVERT;\n"), True),
    ("TSQL-AUTHZ-005", proc("  EXECUTE AS USER = 'svc';\n  SELECT 1;\n  REVERT;\n"), False),
    ("TSQL-CRED-001", "CREATE LOGIN app\n  WITH PASSWORD = N'S3cret!', CHECK_POLICY = ON;\nGO\n", True),
    ("TSQL-CRED-001", "EXEC sp_addlinkedsrvlogin @rmtsrvname = 's',\n  @rmtpassword = 'x1';\nGO\n", True),
    ("TSQL-CRED-001", "CREATE DATABASE SCOPED CREDENTIAL c WITH IDENTITY = 'i', SECRET = 'abc';\nGO\n", True),
    ("TSQL-CRED-001", "CREATE LOGIN app WITH PASSWORD = '$(AppPassword)';\nGO\n", False),
    ("TSQL-CRED-001", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE LOGIN x WITH PASSWORD = ''' + @p + N'''';\n  EXEC(@s);\n"), False),
    ("TSQL-CRED-002", proc("  DECLARE @db_password NVARCHAR(50) = N'hunter2';\n"), True),
    ("TSQL-CRED-002", proc("  SELECT 1;\n", params="@api_key NVARCHAR(50) = 'abc123'"), True),
    ("TSQL-CRED-002", proc("  EXEC dbo.connect_to @server = 's', @password = N'x1';\n"), True),
    ("TSQL-CRED-002", proc("  IF @token = 'bearer' SELECT 1 FROM t WHERE @token = 'b';\n", params="@token NVARCHAR(50) = ''"), False),
    ("TSQL-CRED-003", "ALTER LOGIN app WITH\n  CHECK_EXPIRATION = OFF;\nGO\n", True),
    ("TSQL-CRED-003", "CREATE LOGIN app WITH PASSWORD = '$(P)', CHECK_POLICY = ON;\nGO\n", False),
    # -- Task 8: server settings, auditing and cryptography (the brief's rows) -------------------------------
    ("TSQL-CFG-001", "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1;\nGO\n", True),
    ("TSQL-CFG-001", "sp_configure @configvalue = 0,\n  @configname = N'clr strict security'\nGO\n", True),
    ("TSQL-CFG-001", proc("  EXEC('sp_configure ''clr enabled'', 1');\n"), True),
    ("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 0;\nEXEC sp_configure 'clr strict security', 1;\nPRINT 'sp_configure ''xp_cmdshell'', 1';\nGO\n", False),
    ("TSQL-CFG-002", "ALTER DATABASE CURRENT\n  SET RECOVERY SIMPLE, TRUSTWORTHY ON;\nGO\n", True),
    ("TSQL-CFG-002", "ALTER DATABASE d SET DB_CHAINING ON\nGO\n", True),
    ("TSQL-CFG-002", "ALTER DATABASE d SET TRUSTWORTHY OFF;\nGO\n", False),
    ("TSQL-CFG-003", "ALTER LOGIN [sa]\n  ENABLE;\nGO\n", True),
    ("TSQL-CFG-003", "ALTER LOGIN sa DISABLE;\nALTER LOGIN sales ENABLE;\nGO\n", False),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a\n  WITH (STATE = OFF);\nGO\n", True),
    ("TSQL-LOG-001", "DROP DATABASE AUDIT SPECIFICATION s\nGO\n", True),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = ON);\nGO\n", False),
    ("TSQL-LOG-002", "EXEC sp_trace_setstatus @traceid = 1, @status = 0;\nGO\n", True),
    ("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0;\nGO\n", True),
    ("TSQL-LOG-002", "EXEC sp_trace_setstatus 2, 1;\nEXEC sp_configure 'c2 audit mode', 1;\nGO\n", False),
    ("TSQL-CRYPTO-001", proc("  SELECT HASHBYTES(N'sha1', @p);\n"), True),
    ("TSQL-CRYPTO-001", proc("  SELECT HASHBYTES('SHA2_256', @p);\n"), False),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH\n  ALGORITHM = TRIPLE_DES\n  ENCRYPTION BY CERTIFICATE c;\nGO\n", True),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE c;\nGO\n", False),
    ("TSQL-CRYPTO-003", proc("  SELECT ENCRYPTBYPASSPHRASE(N'key1', @p);\n"), True),
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k\n  DECRYPTION BY PASSWORD = 'x1';\nGO\n", True),
    ("TSQL-CRYPTO-003", proc("  SELECT ENCRYPTBYPASSPHRASE(@k, 'plain');\n"), False),
    ("TSQL-CRYPTO-004", proc("  SELECT PWDENCRYPT(@p);\n"), True),
    ("TSQL-CRYPTO-004", proc("  SELECT 'PWDENCRYPT(x)' AS t;\n"), False),
    # -- Task 9: supply chain and integrity (the brief's rows) -----------------------------------------------
    ("TSQL-SC-001", "CREATE ASSEMBLY a FROM 'a.dll'\n  WITH PERMISSION_SET = UNSAFE;\nGO\n", True),
    ("TSQL-SC-001", "ALTER ASSEMBLY a WITH PERMISSION_SET = SAFE;\nGO\n", False),
    ("TSQL-SC-002", "EXEC sys.sp_add_trusted_assembly @hash = 0x01;\nGO\n", True),
    ("TSQL-SC-002", "EXEC sys.sp_drop_trusted_assembly @hash = 0x01;\nGO\n", False),
    ("TSQL-SC-003", proc("  EXEC sp_execute_external_script @language = N'R', @script = N'x <- 1';\n"), True),
    ("TSQL-SC-003", proc("  PRINT 'sp_execute_external_script';\n"), False),
    ("TSQL-SC-004", "EXEC sp_addlogin 'app', 'x';\nGO\n", True),
    ("TSQL-SC-004", proc("  RAISERROR 50001 'failed';\n"), True),
    ("TSQL-SC-004", "CREATE ENDPOINT e STATE = STARTED\n  AS HTTP (PATH = '/x')\n  FOR SOAP ();\nGO\n", True),
    ("TSQL-SC-004", proc("  RAISERROR('failed', 16, 1);\n  RAISERROR (50001, 16, 1);\n"), False),
    ("TSQL-SC-005", proc("  DECLARE @s NVARCHAR(MAX) = N'x <- ' + @p;\n  EXEC sp_execute_external_script\n    @language = N'R',\n    @script = @s;\n"), True),
    ("TSQL-SC-005", proc("  DECLARE @s NVARCHAR(MAX) = N'x <- 1';\n  EXEC sp_execute_external_script @language = N'R', @script = @s;\n"), False),
    ("TSQL-INT-001", proc("  SELECT 1;\n", opts="\nWITH RECOMPILE,\n  ENCRYPTION"), True),
    ("TSQL-INT-001", "BACKUP DATABASE d TO DISK = 'x' WITH ENCRYPTION (ALGORITHM = AES_256);\nALTER DATABASE d SET ENCRYPTION ON;\nGO\n", False),
    ("TSQL-INT-002", "CREATE ASSEMBLY [Lib]\n  FROM 0x4D5A;\nGO\n", True),
    ("TSQL-INT-002", "ALTER ASSEMBLY lib WITH PERMISSION_SET = SAFE;\nGO\n", False),
    ("TSQL-INT-003", "DISABLE TRIGGER trg\n  ON dbo.t;\nGO\n", True),
    ("TSQL-INT-003", "ALTER TABLE t NOCHECK CONSTRAINT ALL\nGO\n", True),
    ("TSQL-INT-003", "ENABLE TRIGGER trg ON dbo.t;\nALTER TABLE t WITH CHECK CHECK CONSTRAINT ALL;\nGO\n", False),
    # -- Task 10: network, mail, data exposure and external responses (the brief's rows) ------------------------
    ("TSQL-NET-001", proc(REST), True),
    ("TSQL-NET-001", proc("  EXEC sp_OACreate 'MSXML2.ServerXMLHTTP', @o OUT;\n  EXEC sp_OAMethod @o, 'send';\n"), True),
    ("TSQL-NET-001", proc("  EXEC sp_OACreate 'Scripting.FileSystemObject', @o OUT;\n  EXEC sp_OAMethod @o, 'open';\n"), False),
    ("TSQL-NET-002", proc("  SELECT a FROM OPENROWSET('MSOLEDBSQL', 'x', 'SELECT 1');\n"), True),
    ("TSQL-NET-002", proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT a FROM OPENQUERY(srv, ''' + @p + N''')';\n  EXEC(@s);\n"), True),
    ("TSQL-NET-002", proc("  SELECT a FROM OPENQUERY(srv, 'SELECT 1');\n  SELECT a FROM OPENROWSET(\n    BULK 'x', SINGLE_CLOB) AS b;\n"), False),
    ("TSQL-NET-003", "BULK INSERT dbo.t\n  FROM 'x.csv';\nGO\n", True),
    ("TSQL-NET-003", proc("  EXEC master.sys.xp_dirtree @p;\n"), True),
    ("TSQL-NET-003", proc("  INSERT INTO dbo.bulk_items (a) VALUES (1);\n"), False),
    ("TSQL-XSS-001", proc("  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  EXEC msdb.dbo.sp_send_dbmail @recipients = 'a@example.com',\n    @body = @h,\n    @body_format = 'HTML';\n"), True),
    ("TSQL-XSS-001", proc("  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = 'TEXT';\n"), False),
    ("TSQL-XSS-001", proc("  DECLARE @h NVARCHAR(MAX) = N'<p>ok</p>';\n  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = 'HTML';\n"), False),
    ("TSQL-DATA-001", proc("  SELECT DISTINCT TOP (10) * FROM t;\n"), True),
    ("TSQL-DATA-001", proc("  IF EXISTS (SELECT * FROM t) SELECT COUNT(*), a * 2 FROM t GROUP BY a;\n"), False),
    ("TSQL-DATA-002", proc("  SELECT SSN FROM t;\n"), True),
    ("TSQL-DATA-002", proc("  PRINT 'SSN';\n"), False),
    ("TSQL-CONSUME-001", proc(REST + "  INSERT INTO t (v)\n  SELECT v FROM OPENJSON(@r) WITH (v INT);\n"), True),
    ("TSQL-CONSUME-001", proc(REST + "  DECLARE @s NVARCHAR(MAX) = N'x' + @r\n  EXEC(@r)\n"), True),
    ("TSQL-CONSUME-001", proc(REST + "  IF ISJSON(@r) = 1\n    INSERT INTO t (v) VALUES (@r);\n"), False),
    ("TSQL-CONSUME-001", proc(REST + "  INSERT INTO t (v) VALUES (LEN(@other));\n"), False),
    ("TSQL-CONSUME-001", proc(REST + "  IF ISJSON(@other) = 1\n    INSERT INTO t (v) VALUES (@r);\n"), True),
]


LIMIT = 4000       # MAX_CHAIN_CHARS, as the tests know it: nothing here reads it from the scanner
_TOKEN = re.compile(r"N(?=')|'(?:[^']|'')*'|@\w+|\w+|[()+,;]")


def is_cut(expr):
    """The chain whose text is `expr` (from its first character) is cut at the limit when some token
    of it starts after the limit. A test-side tokenizer over the text as it was built."""
    return any(m.start() > LIMIT for m in _TOKEN.finditer(expr))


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


def view_of(text):
    """The engine's FileView of `text` (built as scan_file builds it)."""
    lines = text.splitlines()
    cm, cm_open = TSQL.mask(lines, False)
    fm, fm_open = TSQL.mask(lines, True)
    offsets, off = [], 0
    for ln in cm:
        offsets.append(off)
        off += len(ln) + 1
    return engine.FileView(fully_masked=fm, comment_masked=cm, joined_fm="\n".join(fm),
                           joined_cm="\n".join(cm), offsets=offsets, dialect=TSQL,
                           degraded=bool(cm_open or fm_open))


def context_of(text, needle, nth=0):
    """string_context at the `nth` occurrence of `needle` in the comments-masked text,
    with the unit range of its line (as the rules ask for it)."""
    from checks.sqlcode.common import unit_span
    from checks.sqlcode.tsql_index import index
    view = view_of(text)
    pos = -1
    for _ in range(nth + 1):
        pos = view.joined_cm.index(needle, pos + 1)
    line = max(0, view.joined_cm.count("\n", 0, pos))
    lo, hi = unit_span(view, line)
    return index(view).string_context(pos, lo, hi)
