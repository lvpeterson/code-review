"""Task 5: executed strings, command execution and dynamic DDL (TSQL-CMD-001/002,
TSQL-PRIV-001/002, TSQL-INT-004) and the string_context table behind them.

Named tests, realistic snippets (unsafe and safe), tests that nothing hides a later finding,
guards that must really apply, keywords split over literals, and seeded random tests whose
expected results come from how the text was built (test_tsql_exec_strings_random.py)."""
from __future__ import annotations

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from checks.sqlcode.tsql_index import index
from tsql_cases import context_of, hits, ids, one, proc, scan_only, view_of

MAYBE = tsql_rules.MAYBE_NOTE
NEW = {"TSQL-CMD-001", "TSQL-CMD-002", "TSQL-PRIV-001", "TSQL-PRIV-002", "TSQL-INT-004"}


def own(text, rid):
    """The hits of one rule alone (so dedup never folds it into another rule's hit)."""
    return scan_only(rid)(text).hits


def conf(text, rid):
    return sorted({h.confidence for h in own(text, rid)})


# -- Named tests (brief) ------------------------------------------------------------
def test_proc_that_may_execute_its_literal_is_priv_002_review_with_the_note(tmp_path):
    h = one(tmp_path, proc("  EXEC dbo.run_ddl N'DROP TABLE t';\n"), "TSQL-PRIV-002")
    assert h.confidence == "REVIEW" and MAYBE in h.block_note
    assert MAYBE == "The string is passed to a procedure that may execute it."


def test_variable_passed_to_a_proc_is_priv_002_review_with_the_note(tmp_path):
    text = proc("  DECLARE @s NVARCHAR(200) = N'DROP TABLE t';\n  EXEC dbo.run_ddl @s;\n")
    h = one(tmp_path, text, "TSQL-PRIV-002")
    assert h.confidence == "REVIEW" and MAYBE in h.block_note


def test_int_004_is_the_primary_hit_with_inj_001_also_matched(tmp_path):
    (h,) = hits(tmp_path, proc("  EXEC('CREATE PROCEDURE ' + @p);\n"))
    assert h.rule.id == "TSQL-INT-004" and h.confidence == "CONFIRM"
    assert "TSQL-INJ-001" in h.also_matched


def test_int_004_is_listed_before_inj_001():
    order = [r.id for r in tsql_rules.RULES]
    assert order.index("TSQL-INT-004") < order.index("TSQL-INJ-001")


SC_TEXT = proc(
    "  EXEC('KEY_EXEC ' + @p);\n"                               # executed
    "  EXEC dbo.other N'KEY_MAYBE';\n"                          # maybe
    "  PRINT 'KEY_INERT';\n"                                    # inert
    "  EXEC('SELECT 1;\n    KEY_SPAN');\n"                    # executed, on the second line of a string
    "  PRINT 'line one\n   KEY_SPAN_INERT';\n"                  # inert, on the second line
    "  EXEC dbo.other N'a\n   KEY_SPAN_MAYBE';\n")             # maybe, on the second line


@pytest.mark.parametrize("key,want", [
    ("EXEC dbo.other", "code"), ("KEY_EXEC", "executed"), ("KEY_MAYBE", "maybe"),
    ("KEY_INERT", "inert"), ("KEY_SPAN_INERT", "inert"), ("KEY_SPAN_MAYBE", "maybe"),
    ("KEY_SPAN", "executed"), ("SET NOCOUNT", "code")])
def test_string_context_gives_each_of_its_four_results(key, want):
    assert context_of(SC_TEXT, key) == want


def test_string_context_answers_for_the_quote_characters_like_in_string():
    from checks.sqlcode.common import in_string
    text = "PRINT 'abc'; PRINT N'it''s';\nGO\n"
    view = view_of(text)
    idx = index(view)
    for pos in range(len(view.joined_fm)):
        assert idx.in_string(pos) == in_string(view, pos), pos
        assert (idx.string_context(pos, 0, len(view.joined_fm)) != "code") == in_string(view, pos), pos


def test_generic_post_checks_keep_code_and_executed_or_executed_only():
    def run(post, text):
        rule = engine.Rule("T-X", "t", "HIGH", "d", r"\bKEYWORD\b", match_in_strings=True, match_statement=True,
                           post_check=post)
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return [(h.line_no, h.confidence, h.block_note) for h in
                    engine.scan_files([p], [rule], TSQL, tsql_rules.build_facts).hits]
    code = "SELECT KEYWORD FROM t;\n"
    executed = "EXEC('KEYWORD ' + @p);\n"
    maybe = "EXEC dbo.other N'KEYWORD';\n"
    inert = "PRINT 'KEYWORD';\n"
    assert run("tsql_live", code) == [(1, "CONFIRM", None)]
    assert run("tsql_live", executed) == [(1, "CONFIRM", None)]
    assert run("tsql_live", inert) == []
    (_l, c, note), = run("tsql_live", maybe)
    assert c == "REVIEW" and MAYBE in note
    assert run("tsql_executed_string", code) == []
    assert run("tsql_executed_string", executed) == [(1, "CONFIRM", None)]
    assert run("tsql_executed_string", inert) == []
    (_l, c, note), = run("tsql_executed_string", maybe)
    assert c == "REVIEW" and MAYBE in note


# -- Realistic snippets: unsafe ones must get their finding ---------------------------
JS = "EXEC msdb.dbo.sp_add_jobstep "
# (label, text, rule, confidence of that rule's hit)
UNSAFE = [
    ("cmd-bracket-name", proc("  EXEC [master]..[xp_cmdshell] @p;\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-three-part", proc("  EXEC master.dbo.xp_cmdshell 'dir';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-schema", proc("  EXEC sys.xp_cmdshell 'dir';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-return-code", proc("  DECLARE @rc INT;\n  EXEC @rc = xp_cmdshell 'dir';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-upper", proc("  EXECUTE XP_CMDSHELL 'dir'\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-quoted-name", proc("  EXEC \"xp_cmdshell\" 'dir';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-bare-batch-start", "xp_cmdshell 'dir'\nGO\n", "TSQL-CMD-001", "CONFIRM"),
    ("cmd-in-exec-string", proc("  EXEC('xp_cmdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-in-exec-string-concat", proc("  EXEC('EXEC xp_cmdshell ' + @p);\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-in-sp_executesql", proc("  EXEC sp_executesql N'EXEC master..xp_cmdshell ''dir''';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-in-string-after-semicolon", proc("  EXEC('SELECT 1; EXEC xp_cmdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-in-string-over-lines", proc("  EXEC('SELECT 1;\n   EXEC\n   xp_cmdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-bracket-name-in-string", proc("  EXEC('EXEC [master]..[xp_cmdshell] ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-quoted-name-in-string", proc("  EXEC('EXEC master.dbo.\"xp_cmdshell\" ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-comment-inside-string", proc("  EXEC('EXEC /* c */ xp_cmdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-through-variable", proc("  DECLARE @c NVARCHAR(200);\n  SET @c = N'xp_cmdshell ''dir''';\n  EXEC sp_executesql @c;\n"),
     "TSQL-CMD-001", "CONFIRM"),
    ("cmd-split-literals", proc("  EXEC('xp_' + 'cmdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-split-in-three", proc("  EXEC('x' + 'p_c' + 'mdshell ''dir''');\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-job-step-text", proc("  " + JS + "@job_name = N'j', @command = N'xp_cmdshell ''dir''';\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-after-unclosed-case", proc("  SELECT CASE WHEN 1 = 1 THEN 'x'\n  EXEC xp_cmdshell 'dir'\n"), "TSQL-CMD-001", "CONFIRM"),
    ("cmd-bare-after-statement-is-review", proc("  SELECT 1\n  xp_cmdshell 'dir'\n"), "TSQL-CMD-001", "REVIEW"),
    ("cmd-passed-to-a-proc-is-review", proc("  EXEC dbo.runner N'xp_cmdshell ''dir''';\n"), "TSQL-CMD-001", "REVIEW"),
    ("cmd-linked-server-argument-is-review", proc("  EXEC srv.db.dbo.p N'xp_cmdshell';\n"), "TSQL-CMD-001", "REVIEW"),
    ("cmd-in-a-function-in-exec-is-review", proc("  EXEC(dbo.f('xp_cmdshell'));\n"), "TSQL-CMD-001", "REVIEW"),
    ("cmd-positional-job-step-is-review", proc("  " + JS + "N'j', 1, N's', N'TSQL', N'xp_cmdshell ''dir''';\n"), "TSQL-CMD-001", "REVIEW"),
    ("cmd-in-a-where-of-exec-string-is-review", proc("  EXEC('SELECT * FROM t WHERE n = ''xp_cmdshell''');\n"), "TSQL-CMD-001", "REVIEW"),
    ("oa-create", proc("  EXEC sp_OACreate 'WScript.Shell', @o OUT;\n"), "TSQL-CMD-002", "REVIEW"),
    ("oa-create-return-code", proc("  DECLARE @o INT, @rc INT;\n  EXEC @rc = sp_OACreate 'WScript.Shell', @o OUT;\n"), "TSQL-CMD-002", "REVIEW"),
    ("oa-create-in-executed-text", proc("  EXEC('EXEC sp_OACreate ''WScript.Shell'', @o OUT');\n"), "TSQL-CMD-002", "REVIEW"),
    ("oa-create-through-variable", proc("  DECLARE @s NVARCHAR(100) = N'EXEC sp_OACreate ''a'', @o OUT';\n  EXEC(@s);\n"), "TSQL-CMD-002", "REVIEW"),
    ("oa-create-split", proc("  EXEC('sp_OA' + 'Create ''x''');\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-powershell", proc("  " + JS + "@job_name = N'j', @subsystem = N'PowerShell', @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-cmdexec-lower-no-n", proc("  " + JS + "@job_name = N'j', @subsystem = 'cmdexec', @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-activescripting", proc("  " + JS + "@job_name = N'j', @subsystem = N'ActiveScripting', @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-bare-word", proc("  " + JS + "@job_name = N'j', @subsystem = CmdExec, @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-position-4", proc("  " + JS + "N'j', 1, N's', N'CmdExec', N'dir';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-position-5", proc("  " + JS + "NULL, N'j', 1, N's', N'CmdExec', N'dir';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-variable", proc("  DECLARE @sub NVARCHAR(20) = N'CmdExec';\n  " + JS + "@job_name = N'j', @subsystem = @sub, @command = N'x';\n"),
     "TSQL-CMD-002", "REVIEW"),
    ("jobstep-variable-without-assignment", proc("  " + JS + "@job_name = N'j', @subsystem = @sub, @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-variable-from-input", proc("  DECLARE @sub NVARCHAR(20);\n  SET @sub = @p;\n  " + JS + "@job_name = N'j', @subsystem = @sub, @command = N'x';\n"),
     "TSQL-CMD-002", "REVIEW"),
    ("jobstep-update", proc("  EXEC msdb.dbo.sp_update_jobstep @job_name = N'j', @step_id = 1, @subsystem = N'PowerShell';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-in-executed-text", proc("  EXEC('EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'', @subsystem = N''PowerShell'', @command = N''x''');\n"),
     "TSQL-CMD-002", "REVIEW"),
    ("jobstep-computed-subsystem", proc("  " + JS + "@job_name = N'j', @subsystem = N'Power' + N'Shell', @command = N'x';\n"), "TSQL-CMD-002", "REVIEW"),
    ("jobstep-after-unclosed-case", proc("  SELECT CASE WHEN 1 = 1 THEN 'x'\n  " + JS + "@job_name = N'j', @subsystem = N'CmdExec', @command = N'x';\n"),
     "TSQL-CMD-002", "REVIEW"),
    ("priv1-lower-case", proc("  EXEC('grant control to ' + @p);\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-alter-role", proc("  EXEC('ALTER ROLE db_owner ADD MEMBER ' + @p);\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-alter-server-role", proc("  EXEC('ALTER SERVER ROLE sysadmin ADD MEMBER ' + @p);\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-role-over-lines", proc("  EXEC('ALTER\n   ROLE db_owner ADD MEMBER x');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-block-comment", proc("  EXEC('ALTER /* c */ ROLE db_owner ADD MEMBER x');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-line-comment", proc("  EXEC('ALTER -- c\n ROLE db_owner ADD MEMBER x');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-split-in-word", proc("  EXEC('GR' + 'ANT CONTROL TO x');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-split-between-words", proc("  EXEC('ALTER ' + 'ROLE db_owner ADD MEMBER x');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-variable", proc("  DECLARE @s NVARCHAR(100) = N'GRANT CONTROL TO u';\n  EXEC(@s);\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-job-step", proc("  " + JS + "@job_name = 'j', @command = N'GRANT CONTROL TO u';\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-doubled-quotes", proc("  EXEC('SELECT ''x''; GRANT CONTROL TO u');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv1-passed-to-proc", proc("  EXEC dbo.run N'GRANT CONTROL TO u';\n"), "TSQL-PRIV-001", "REVIEW"),
    ("priv1-in-a-where-is-review", proc("  EXEC('SELECT * FROM sys.database_permissions WHERE state_desc = ''GRANT''');\n"),
     "TSQL-PRIV-001", "REVIEW"),
    ("priv1-cursor-feeds-exec", proc("  DECLARE @c NVARCHAR(200);\n  DECLARE k CURSOR FOR SELECT 'GRANT CONTROL TO ' + name FROM sys.database_principals;\n"
                                     "  OPEN k; FETCH k INTO @c; EXEC(@c);\n"), "TSQL-PRIV-001", "REVIEW"),
    ("priv2-drop-view-if-exists", proc("  EXEC(N'DROP VIEW IF EXISTS dbo.v');\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-bracketed-object", proc("  EXEC('DROP TABLE [dbo].[t]');\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-keyword-in-brackets-is-not-a-statement", proc("  EXEC('SELECT [DROP TABLE] FROM t');\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv1-bracketed-role", proc("  EXEC('ALTER ROLE [db_owner] ADD MEMBER [u]');\n"), "TSQL-PRIV-001", "CONFIRM"),
    ("priv2-truncate", proc("  EXEC('TRUNCATE TABLE ' + @p);\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-split-in-word", proc("  EXEC('DR' + 'OP TABLE ' + @p);\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-split-in-type", proc("  EXEC('DROP TA' + 'BLE ' + @p);\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-split-between-words", proc("  EXEC('DROP' + ' TABLE ' + @p);\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-variable-runner", proc("  DECLARE @s NVARCHAR(100) = N'DROP TABLE t';\n  EXEC sp_executesql @s;\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-variable-appended", proc("  DECLARE @s NVARCHAR(100);\n  SET @s = N'DROP PROCEDURE p';\n  SET @s += N';';\n  EXEC(@s);\n"),
     "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-named-stmt", proc("  EXEC sp_executesql @stmt = N'DROP TABLE t';\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-foreachdb", proc("  EXEC sp_MSforeachdb N'DROP DATABASE ?';\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-crlf", proc("  EXEC('SELECT 1;\r\n DROP TABLE t');\n"), "TSQL-PRIV-002", "CONFIRM"),
    ("priv2-positional-job-step-is-review", proc("  " + JS + "N'j', 1, N's', N'TSQL', N'DROP TABLE t';\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv2-in-a-function-is-review", proc("  EXEC(REPLACE('DROP TABLE t', 'a', 'b'));\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv2-in-a-case-is-review", proc("  EXEC(CASE WHEN @p = 1 THEN 'DROP TABLE t' ELSE 'x' END);\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv2-in-a-subquery-is-review", proc("  EXEC((SELECT TOP 1 'DROP TABLE t'));\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv2-variable-through-a-function-is-review", proc("  DECLARE @s NVARCHAR(100) = REPLACE(N'DROP TABLE t', 'a', 'b');\n  EXEC(@s);\n"),
     "TSQL-PRIV-002", "REVIEW"),
    ("priv2-variable-copied-is-review", proc("  DECLARE @s NVARCHAR(100) = N'DROP TABLE t', @t NVARCHAR(100);\n  SET @t = @s;\n  EXEC(@t);\n"),
     "TSQL-PRIV-002", "REVIEW"),
    ("priv2-text-in-a-comment-in-the-string-is-review", proc("  EXEC('SELECT 1 -- DROP TABLE t');\n"), "TSQL-PRIV-002", "REVIEW"),
    ("priv2-unterminated-string-is-review", proc("  EXEC N'DROP TABLE t\n"), "TSQL-PRIV-002", "REVIEW"),
    ("int-alter-procedure", proc("  EXEC('ALTER PROCEDURE ' + @p + ' AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-create-or-alter-trigger", proc("  EXEC('CREATE OR ALTER TRIGGER ' + @p + ' ON t AFTER INSERT AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-create-assembly", proc("  EXEC('CREATE ASSEMBLY ' + @p + ' FROM 0x1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-line-break", proc("  EXEC('CREATE\n   PROC ' + @p + ' AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-block-comment", proc("  EXEC('CREATE /* x */ PROC ' + @p + ' AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-line-comment", proc("  EXEC('CREATE -- x\n PROC ' + @p + ' AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-comments-around-or-alter", proc("  EXEC('CREATE /* a */ OR /* b */ ALTER -- c\n  FUNCTION ' + @p + '() RETURNS INT AS BEGIN RETURN 1 END');\n"),
     "TSQL-INT-004", "CONFIRM"),
    ("int-split-literals", proc("  EXEC('CRE' + 'ATE PROC ' + @p + ' AS SELECT 1');\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-variable-in-sp_executesql", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE PROC ' + @p + N' AS SELECT 1';\n  EXEC sp_executesql @s;\n"),
     "TSQL-INT-004", "CONFIRM"),
    ("int-ddl-first-then-appended", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE PROC x AS ';\n  SET @s += @p;\n  EXEC(@s);\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-ddl-variable-plus-input", proc("  DECLARE @d NVARCHAR(MAX) = N'CREATE PROC x AS ';\n  EXEC(@d + @p);\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-msforeachdb", proc("  EXEC sp_MSforeachdb N'CREATE PROC ' + @p;\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-named-stmt", proc("  EXEC sp_executesql @stmt = N'CREATE PROC ' + @p;\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-named-job-step", proc("  " + JS + "@job_name = N'j', @command = N'CREATE PROC ' + @p;\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-positional-job-step-is-review", proc("  " + JS + "N'j', 1, N's', N'TSQL', N'CREATE PROC ' + @p;\n"), "TSQL-INT-004", "REVIEW"),
    ("int-cast-wrapper", proc("  EXEC(CAST('CREATE PROC ' + @p AS NVARCHAR(MAX)));\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-concat", proc("  EXEC(CONCAT('CREATE PROC ', @p));\n"), "TSQL-INT-004", "CONFIRM"),
    ("int-numeric-only-is-review", proc("  DECLARE @i INT;\n  EXEC('CREATE PROC p' + CAST(@i AS NVARCHAR(10)) + ' AS SELECT 1');\n"),
     "TSQL-INT-004", "REVIEW"),
]


@pytest.mark.parametrize("label,text,rid,want", UNSAFE, ids=[u[0] for u in UNSAFE])
def test_unsafe_snippet_gets_its_finding(label, text, rid, want):
    assert conf(text, rid) == [want], [(h.line_no, h.confidence, h.block_note) for h in own(text, rid)]


def test_there_are_enough_unsafe_snippets():
    assert len(UNSAFE) >= 30 and {u[2] for u in UNSAFE} == NEW


# -- Safe snippets: none of the new rules fires --------------------------------------------
SAFE = [
    ("sp_configure-quoted", "EXEC sp_configure 'xp_cmdshell', 0;\nGO\n"),
    ("sp_configure-bare-word", proc("  EXEC sp_configure xp_cmdshell, 1;\n")),
    ("sp_configure-named", proc("  EXEC sp_configure @configname = N'xp_cmdshell', @configvalue = 1;\n  RECONFIGURE;\n")),
    ("sp_configure-in-executed-text", proc("  EXEC('sp_configure ''xp_cmdshell'', 1');\n")),
    ("sp_configure-in-executed-variable", proc("  DECLARE @s NVARCHAR(100) = N'EXEC sp_configure ''xp_cmdshell'', 1';\n  EXEC(@s);\n")),
    ("deny", "DENY EXECUTE ON xp_cmdshell TO app;\nGO\n"),
    ("revoke-with-path", "REVOKE EXECUTE ON master..xp_cmdshell FROM u\nGO\n"),
    ("revoke-in-executed-text", proc("  EXEC('REVOKE EXECUTE ON xp_cmdshell FROM u');\n")),
    ("longer-name", proc("  EXEC my_xp_cmdshell 'x';\n")),
    ("variable-name", proc("  DECLARE @xp_cmdshell INT = 1;\n  SELECT @xp_cmdshell;\n")),
    ("name-with-suffix", proc("  EXEC xp_cmdshell2 'x';\n")),
    ("bracketed-other-name", proc("  SELECT [my xp_cmdshell] FROM t;\n")),
    ("print", proc("  PRINT 'xp_cmdshell is disabled';\n")),
    ("raiserror", proc("  RAISERROR('xp_cmdshell is off, DROP TABLE failed, GRANT failed', 16, 1);\n")),
    ("throw", proc("  THROW 50000, 'DROP TABLE failed', 1;\n")),
    ("where-comparison", proc("  SELECT * FROM sys.configurations WHERE name = 'xp_cmdshell';\n")),
    ("object-id-in-if", proc("  IF OBJECT_ID('master..xp_cmdshell') IS NOT NULL PRINT 1;\n")),
    ("value-never-run", proc("  DECLARE @s NVARCHAR(100) = N'xp_cmdshell DROP TABLE t GRANT x';\n  PRINT @s;\n")),
    ("send-mail-body", proc("  EXEC msdb.dbo.sp_send_dbmail @body = N'xp_cmdshell DROP TABLE t';\n")),
    ("parameter-value", proc("  EXEC sp_executesql N'SELECT @x', N'@x NVARCHAR(100)', @x = N'xp_cmdshell DROP TABLE t';\n")),
    ("insert-into-a-log", proc("  INSERT INTO log(msg) VALUES ('GRANT done DROP TABLE x');\n")),
    ("select-list-in-a-unit-that-runs-nothing", proc("  SELECT 'DROP TABLE x' AS c;\n  EXEC('SELECT 1');\n")),
    ("drop-and-grant-in-code", proc("  DROP TABLE #t;\n")),
    ("grant-in-code", "GRANT SELECT ON t TO app;\nGO\n"),
    ("alter-role-in-code", "ALTER ROLE r ADD MEMBER u;\nGO\n"),
    ("words-that-only-start-with-a-keyword", proc("  EXEC('SELECT grants, dropdown, truncated FROM t');\n")),
    ("alter-table-in-text", proc("  EXEC('ALTER TABLE t ADD c INT');\n")),
    ("job-step-tsql", proc("  " + JS + "@job_name = N'j', @subsystem = N'TSQL', @command = N'SELECT 1';\n")),
    ("job-step-default", proc("  " + JS + "@job_name = N'j', @command = N'SELECT 1';\n")),
    ("job-step-variable-tsql", proc("  DECLARE @sub NVARCHAR(20) = N'TSQL';\n  " + JS + "@job_name = N'j', @subsystem = @sub, @command = N'x';\n")),
    ("job-step-positional-tsql", proc("  " + JS + "N'j', 1, N's', N'TSQL', N'SELECT 1';\n")),
    ("job-step-tsql-in-text", proc("  EXEC('EXEC msdb.dbo.sp_add_jobstep @job_name = N''j'', @subsystem = N''TSQL'', @command = N''x''');\n")),
    ("job-step-grant", "GRANT EXECUTE ON msdb.dbo.sp_add_jobstep TO u;\nGO\n"),
    ("job-step-name-in-a-message", proc("  PRINT 'sp_add_jobstep PowerShell';\n")),
    ("oa-name-in-a-message", proc("  PRINT 'sp_OACreate';\n")),
    ("oa-grant", "GRANT EXECUTE ON sp_OACreate TO u\nGO\n"),
    ("other-oa-procedure", proc("  EXEC sp_OAMethod @o, 'Run', NULL, 'x';\n")),
    ("create-literal", proc("  EXEC('CREATE PROCEDURE fixed AS SELECT 1');\n")),
    ("create-table", proc("  EXEC('CREATE TABLE ' + @p);\n")),
    ("alter-table-input", proc("  EXEC('ALTER TABLE ' + @p + ' ADD c INT');\n")),
    ("create-index-input", proc("  EXEC('CREATE INDEX ix ON ' + @p + '(c)');\n")),
    ("quotename-only", proc("  EXEC('CREATE PROC ' + QUOTENAME(@p) + ' AS SELECT 1');\n")),
    ("create-and-proc-far-apart", proc("  EXEC('CREATE TABLE t(c INT); SELECT ' + @p + ' FROM sys.procedures');\n")),
    ("message-built-with-input", proc("  PRINT 'CREATE PROC ' + @p;\n")),
    ("variable-never-run", proc("  DECLARE @s NVARCHAR(MAX) = N'CREATE PROC ' + @p;\n  PRINT @s;\n")),
]


@pytest.mark.parametrize("label,text", SAFE, ids=[s[0] for s in SAFE])
def test_safe_snippet_gets_no_finding_from_the_new_rules(tmp_path, label, text):
    assert not ids(tmp_path, text) & NEW


def test_there_are_enough_safe_snippets():
    assert len(SAFE) >= 15


# -- Nothing hides a later finding --------------------------------------------------------
HIDERS = [
    ("a safe literal match", "EXEC('SELECT 1');\n"),
    ("a message with the keyword", "PRINT 'DROP TABLE xp_cmdshell GRANT CREATE PROC';\n"),
    ("a rejected match in the same string", "EXEC('SELECT ''dropdown'', grants, truncated');\n"),
    ("a sp_configure option", "EXEC sp_configure 'xp_cmdshell', 1;\n"),
    ("a grant of the name", "GRANT EXECUTE ON xp_cmdshell TO u;\n"),
    ("an unclosed case", "SELECT CASE WHEN 1 = 1 THEN 'x'\n"),
    ("an unclosed paren", "EXEC((((N'x'\n"),
    ("no semicolon before it", "SET @n = 1\n"),
    ("a truncated string statement", "PRINT 'abc'\n"),
    ("a runner with a literal", "EXEC sp_executesql N'SELECT 1'\n"),
]
LATER = [
    ("TSQL-CMD-001", "EXEC xp_cmdshell 'dir'\n", "CONFIRM"),
    ("TSQL-CMD-002", "EXEC sp_OACreate 'a', @o OUT\n", "REVIEW"),
    ("TSQL-PRIV-001", "EXEC('GRANT CONTROL TO ' + @p)\n", "CONFIRM"),
    ("TSQL-PRIV-002", "EXEC('DROP TABLE ' + @p)\n", "CONFIRM"),
    ("TSQL-INT-004", "EXEC('CREATE PROC ' + @p)\n", "CONFIRM"),
]


@pytest.mark.parametrize("rid,later,want", LATER, ids=[x[0] for x in LATER])
@pytest.mark.parametrize("label,before", HIDERS, ids=[h[0] for h in HIDERS])
def test_nothing_before_it_hides_the_finding(rid, later, want, label, before):
    text = proc("  " + before + "  " + later)
    line = text.split("\n").index("  " + later.rstrip("\n")) + 1
    got = [(h.line_no, h.confidence) for h in own(text, rid)]
    assert (line, want) in got, (got, line)


def test_a_rejected_match_in_the_same_statement_does_not_hide_the_real_one():
    for text, rid in [
        (proc("  EXEC('SELECT ''dropdown'' ' + 'DROP TABLE ' + @p);\n"), "TSQL-PRIV-002"),
        (proc("  EXEC('SELECT grants ' + 'GRANT CONTROL TO ' + @p);\n"), "TSQL-PRIV-001"),
        (proc("  EXEC('SELECT ''xp_cmdshell2'' ' + 'EXEC xp_cmdshell ''dir''');\n"), "TSQL-CMD-001"),
    ]:
        assert conf(text, rid), (rid, text)


def test_one_rejected_match_per_statement_is_not_all_that_is_tried():
    many = "'" + "dropdown " * 300 + " ' + 'DROP TABLE ' + @p"
    text = proc(f"  EXEC({many});\n")
    assert conf(text, "TSQL-PRIV-002")             # past the engine's candidate cap the next match is kept as REVIEW


# -- A guard counts only where it applies -------------------------------------------------
def test_a_grant_of_xp_cmdshell_in_executed_text_is_a_grant_not_a_call():
    text = proc("  EXEC('GRANT EXECUTE ON xp_cmdshell TO u');\n")
    assert conf(text, "TSQL-CMD-001") == [] and conf(text, "TSQL-PRIV-001") == ["CONFIRM"]


def test_grant_in_one_string_does_not_guard_xp_cmdshell_in_another():
    text = proc("  EXEC('GRANT EXECUTE ON t TO u');\n  EXEC('xp_cmdshell ''dir''');\n")
    assert conf(text, "TSQL-CMD-001") == ["CONFIRM"]


def test_grant_in_an_earlier_statement_without_semicolon_does_not_guard_the_code():
    text = "GRANT SELECT ON t TO u\nEXEC xp_cmdshell 'dir'\nGO\n"
    assert conf(text, "TSQL-CMD-001") == ["CONFIRM"]


def test_grant_in_a_comment_does_not_guard():
    text = proc("  -- GRANT EXECUTE ON x\n  EXEC xp_cmdshell 'dir';\n  /* DENY */ EXEC xp_cmdshell 'dir2';\n")
    assert conf(text, "TSQL-CMD-001") == ["CONFIRM"]


def test_sp_configure_guards_only_its_own_option():
    assert conf(proc("  EXEC sp_configure 'xp_cmdshell', 0;\n  EXEC xp_cmdshell 'dir';\n"), "TSQL-CMD-001") == ["CONFIRM"]
    assert conf(proc("  EXEC('sp_configure ''x'', 1; EXEC xp_cmdshell ''dir''');\n"), "TSQL-CMD-001") == ["CONFIRM"]


def test_sp_configure_on_a_linked_server_is_not_inert():
    assert conf(proc("  EXEC srv.master.dbo.sp_configure N'xp_cmdshell', 1;\n"), "TSQL-CMD-001") == ["REVIEW"]


def test_a_message_in_another_module_does_not_make_the_next_module_inert():
    text = proc("  PRINT 'DROP TABLE';\n") + proc("  EXEC('DROP TABLE ' + @p);\n")
    assert conf(text, "TSQL-PRIV-002") == ["CONFIRM"]


def test_a_variable_run_in_another_module_does_not_make_this_one_executed():
    one_mod = proc("  DECLARE @s NVARCHAR(100) = N'DROP TABLE t';\n  PRINT @s;\n")
    other = proc("  DECLARE @s NVARCHAR(100) = N'SELECT 1';\n  EXEC(@s);\n")
    assert conf(one_mod + other, "TSQL-PRIV-002") == []
    assert conf(other + one_mod, "TSQL-PRIV-002") == []


def test_run_before_it_is_assigned_in_another_batch_is_not_executed():
    text = "DECLARE @s NVARCHAR(100) = N'DROP TABLE t';\nPRINT @s;\nGO\nEXEC(@s);\nGO\n"
    assert conf(text, "TSQL-PRIV-002") == []


# -- Keywords split over literals ---------------------------------------------------------
def test_chain_joined_has_the_run_time_text_and_literals_keeps_its_space():
    view = view_of("SET @s = 'DR' + 'OP TABLE ' + @p + N'x';\n")
    (a,) = index(view).assignments
    assert a.chain.joined == "DROP TABLE  x" and a.chain.literals == "DR OP TABLE  x"


def test_a_split_keyword_is_found_when_the_pieces_follow_each_other_only():
    assert conf(proc("  EXEC('DR' + 'OP TABLE x');\n"), "TSQL-PRIV-002") == ["CONFIRM"]
    # a variable between the pieces makes a different word at run time
    assert conf(proc("  EXEC('DR' + @p + 'OP TABLE x');\n"), "TSQL-PRIV-002") == []
    # two words with nothing between them are not the keyword pair either
    assert conf(proc("  EXEC('CREATE' + 'PROC ' + @p);\n"), "TSQL-INT-004") == []
    assert conf(proc("  EXEC('CREATE ' + 'PROC ' + @p);\n"), "TSQL-INT-004") == ["CONFIRM"]
    # an unknown operand after the first part of a pair can stand for any text (fix round 2): REVIEW
    assert conf(proc("  EXEC('CREATE ' + @k + ' PROC ' + @p);\n"), "TSQL-INT-004") == ["REVIEW"]


def test_a_split_keyword_in_an_inert_string_is_still_inert():
    assert conf(proc("  PRINT 'DR' + 'OP TABLE x';\n"), "TSQL-PRIV-002") == []
