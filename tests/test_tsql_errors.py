"""Task 6: error handling (TSQL-EXC-001..004) and secrets in output (TSQL-LOG-003).

Every table below says what a rule must report from the way the text is written, never from
the scanner. A rule is run alone (`scan_only`), so dedup of a line's hits cannot hide it. The
random tests build files from fragments whose effect is known (CATCH bodies from statements
that re-raise, log or do nothing; output statements with a known operand and a known place for
it) and compare each line with what the fragments say."""
from __future__ import annotations

import pytest

from checks.sqlcode import common, tsql_rules
from tsql_cases import catch, hits, ids, proc, scan_only

OUT = "@e NVARCHAR(4000) OUTPUT"


def run(rid, text):
    return scan_only(rid)(text)


def fires(rid, text):
    return bool(run(rid, text).hits)


def lines_of(rid, text):
    return sorted(h.line_no for h in run(rid, text).hits)


def conf(rid, text):
    (h,) = run(rid, text).hits
    return h.confidence


def tproc(body, params=""):
    """A module with no XACT_ABORT and no TRY around `body`."""
    return f"CREATE PROC p {params}AS\nBEGIN\n{body}END\nGO\n"


# -- EXC-001 and EXC-002: what is in a CATCH body -----------------------------------------
# (body of the CATCH, EXC-001 fires, EXC-002 fires)
T, F = True, False
CATCH_BODIES = [
    # nothing (comments, `;`, SELECT NULL and RETURN [n] are taken away)
    ("", T, T),
    ("    -- ignore\n", T, T),
    ("    /* nothing\n       at all */\n", T, T),
    ("    ;\n", T, T),
    ("    ; ;\n", T, T),
    ("    SELECT NULL;\n", T, T),
    ("    SELECT NULL\n", T, T),
    ("    select null\n", T, T),
    ("    RETURN;\n", T, T),
    ("    RETURN\n", T, T),
    ("    RETURN 0;\n", T, T),
    ("    RETURN -1;\n", T, T),
    ("    RETURN (0);\n", T, T),
    ("    RETURN (-1)\n", T, T),
    ("    RETURN ((0));\n", T, T),
    ("    return 1\n", T, T),
    ("    SELECT NULL; RETURN 0;\n", T, T),
    ("    SELECT NULL;\n    RETURN\n", T, T),
    ("    -- c\n    SELECT NULL; -- c\n    /* c */ RETURN 0 -- c\n", T, T),
    # something that is not nothing
    ("    RETURN @rc;\n", F, T),
    ("    RETURN 1 + 2;\n", F, T),
    ("    SELECT NULL AS x;\n", F, T),
    ("    SELECT NULL, 1;\n", F, T),
    ("    SELECT NULL FROM t;\n", F, T),
    ("    SELECT 1;\n", F, T),
    ("    ROLLBACK;\n", F, T),
    ("    ROLLBACK TRAN\n", F, T),
    ("    SET @a = 1;\n", F, T),
    ("    UPDATE t SET a = 1;\n", F, T),
    ("    PRINT 'x';\n", F, T),
    ("    IF @@TRANCOUNT > 0 ROLLBACK;\n", F, T),
    ("    IF @@TRANCOUNT > 0\n      ROLLBACK;\n", F, T),
    ("    BEGIN\n    END\n", F, T),
    # THROW: with and without arguments, after a semicolon, conditional
    ("    THROW;\n", F, F),
    ("    ;THROW;\n", F, F),
    ("    THROW\n", F, F),
    ("    throw;\n", F, F),
    ("    THROW 50000, 'x', 1;\n", F, F),
    ("    THROW 50000, @m, 1;\n", F, F),
    ("    ROLLBACK;\n    THROW;\n", F, F),
    ("    IF @@TRANCOUNT > 0 ROLLBACK; THROW;\n", F, F),
    ("    IF @x = 1 THROW;\n", F, F),
    ("    IF @x = 1\n      THROW;\n", F, F),
    ("    IF @x = 1 BEGIN THROW; END\n", F, F),
    ("    IF @x = 1 PRINT 'a'; ELSE THROW;\n", F, F),
    ("    SELECT 1 AS throw;\n", F, T),
    ("    SELECT throw FROM t;\n", F, T),
    ("    SELECT a.throw FROM t a;\n", F, T),
    # RAISERROR: only a severity that is not a literal from 0 to 10 counts
    ("    RAISERROR('x', 16, 1);\n", F, F),
    ("    RAISERROR('x', 11, 1);\n", F, F),
    ("    RAISERROR('x', 25, 1);\n", F, F),
    ("    RAISERROR (N'x', 16, 1)\n", F, F),
    ("    raiserror('x', 16, 1)\n", F, F),
    ("    RAISERROR(\n      'x',\n      16,\n      1);\n", F, F),
    ("    RAISERROR(50001, 16, 1);\n", F, F),
    ("    RAISERROR('x %s %s', 16, 1, @a, @b);\n", F, F),
    ("    RAISERROR(@msg, @sev, @state);\n", F, F),
    ("    RAISERROR('x', @sev, 1);\n", F, F),
    ("    RAISERROR(@msg, ERROR_SEVERITY(), ERROR_STATE());\n", F, F),
    ("    RAISERROR('x', ((16)), 1);\n", F, F),
    ("    RAISERROR('x', CAST(16 AS INT), 1);\n", F, F),
    ("    RAISERROR('x', 10 + @s, 1);\n", F, F),
    ("    RAISERROR('x', 16, 1) WITH NOWAIT;\n", F, F),
    ("    RAISERROR('x', 16, 1) WITH SETERROR;\n", F, F),
    ("    RAISERROR('x', 10, 1);\n", F, T),
    ("    RAISERROR('x', 0, 1);\n", F, T),
    ("    RAISERROR('x', -1, 1);\n", F, T),
    ("    RAISERROR('x', -16, 1);\n", F, T),                 # below 0 is read as 0
    ("    RAISERROR('x', - -16, 1);\n", F, F),
    ("    RAISERROR('x', 0x10, 1);\n", F, F),
    ("    RAISERROR('x', 0x0A, 1);\n", F, T),
    ("    RAISERROR('x', 16.0, 1);\n", F, F),                # not a whole-number literal: read as effective
    ("    RAISERROR('x', (10), 1);\n", F, T),
    ("    RAISERROR('x', ((0)), 1);\n", F, T),
    ("    RAISERROR('x', CAST(10 AS INT), 1);\n", F, T),
    ("    RAISERROR('x', CONVERT(INT, 5), 1);\n", F, T),
    ("    RAISERROR('x', 10, 1, @a);\n", F, T),
    ("    RAISERROR('x', 10, 1) WITH NOWAIT;\n", F, T),
    ("    RAISERROR('x', 10, 1) WITH SETERROR;\n", F, T),
    ("    RAISERROR('x', 10, 1) WITH SETERROR, NOWAIT;\n", F, T),
    ("    RAISERROR('x');\n", F, T),                        # no severity: cannot be read
    ("    RAISERROR('x', 16\n", F, T),                      # never closed: cannot be read
    ("    RAISERROR @msg, 16, 1;\n", F, T),                 # the old form without parentheses
    ("    RAISERROR('failed (a, b)', 10, 1);\n", F, T),
    # RAISERROR ... WITH LOG is logging
    ("    RAISERROR('x', 10, 1) WITH LOG;\n", F, F),
    ("    RAISERROR('x', 10, 1) WITH NOWAIT, LOG;\n", F, F),
    ("    RAISERROR('x', 10, 1) WITH LOG, NOWAIT;\n", F, F),
    ("    raiserror('x', 0, 1) with log\n", F, F),
    ("    RAISERROR('x', 10, 1)\n      WITH LOG;\n", F, F),
    ("    RAISERROR('x', 10, 1) WITH log AS (SELECT 1 a) SELECT a FROM log;\n", F, T),   # a CTE named log
    ("    RAISERROR('x', 10, 1);\n    WITH LOG\n", F, T),
    # logging by a called procedure: the name has log, error, audit or trace as a whole word
    ("    EXEC dbo.usp_LogError;\n", F, F),
    ("    EXEC dbo.usp_LogError @n = 1, @m = 'x';\n", F, F),
    ("    EXECUTE dbo.usp_LogError\n", F, F),
    ("    exec dbo.usp_logerror_x;\n", F, T),
    ("    EXEC @rc = dbo.usp_LogError;\n", F, F),
    ("    EXEC [dbo].[usp_LogError];\n", F, F),
    ("    EXEC srv.db.dbo.usp_LogError;\n", F, F),
    ("    EXEC dbo.sp_ErrorLog;\n", F, F),
    ("    EXEC dbo.[Log Error];\n", F, F),
    ("    EXEC dbo.LogIt;\n", F, F),
    ("    EXEC dbo.usp_log;\n", F, F),
    ("    EXEC dbo.ErrorLog;\n", F, F),
    ("    EXEC dbo.usp_error_log;\n", F, F),
    ("    EXEC dbo.usp_HandleError;\n", F, F),
    ("    EXEC dbo.usp_AuditTrail;\n", F, F),
    ("    EXEC dbo.usp_TraceCall;\n", F, F),
    ("    EXEC dbo.LOGError;\n", F, F),
    ("    EXEC dbo.usp_Save @msg = ERROR_MESSAGE();\n", F, T),
    ("    EXEC xp_logevent 60000, 'x', 'ERROR';\n", F, F),
    ("    EXEC master..xp_logevent 60000, 'x', 'ERROR';\n", F, F),
    ("    EXEC sys.XP_LOGEVENT 60000, 'x';\n", F, F),
    ("    INSERT INTO t EXEC dbo.usp_LogError;\n", F, F),
    # names that are not logging
    ("    EXEC dbo.catalog_sync;\n", F, T),
    ("    EXEC dbo.login;\n", F, T),
    ("    EXEC dbo.dialog_insert;\n", F, T),
    ("    EXEC dbo.auditorium;\n", F, T),
    ("    EXEC dbo.backlog;\n", F, T),
    ("    EXEC dbo.LOGERROR;\n", F, T),
    ("    EXEC dbo.errorhandler;\n", F, T),
    ("    EXEC dbo.syslog;\n", F, T),
    ("    EXEC dbo.Logistics;\n", F, T),
    ("    EXEC dbo.usp_Log2;\n", F, T),
    ("    EXEC audit.DoIt;\n", F, T),                      # only the procedure's own name is read
    ("    EXEC @proc;\n", F, T),
    ("    EXEC(@sql);\n", F, T),
    ("    EXEC sp_executesql N'x';\n", F, T),
    ("    EXEC('INSERT INTO error_log VALUES (1)');\n", F, T),
    ("    EXEC dbo.p @n = 'EXEC dbo.usp_LogError';\n", F, T),
    ("    EXECUTE AS USER = 'u';\n", F, T),
    # INSERT into a log table
    ("    INSERT INTO dbo.error_log (m) VALUES (1);\n", F, F),
    ("    INSERT INTO error_log VALUES (1);\n", F, F),
    ("    INSERT dbo.audit_trail (m) VALUES (1);\n", F, F),
    ("    insert into dbo.trace_events (m) values (1)\n", F, F),
    ("    INSERT INTO [dbo].[Error Log] (m) VALUES (1);\n", F, F),
    ("    INSERT INTO srv.db.dbo.error_log (m) SELECT 1;\n", F, F),
    ("    INSERT INTO\n      dbo.error_log\n      (m)\n    VALUES (1);\n", F, F),
    ("    INSERT INTO dbo.app_logs (m) VALUES (1);\n", F, F),
    ("    INSERT INTO dbo.error_log (m) VALUES (ERROR_MESSAGE());\n", F, F),
    ("    INSERT INTO dbo.ErrorLog (m) VALUES (1);\n", F, F),             # CamelCase: Error, Log
    ("    INSERT INTO [dbo].[AuditTrail] VALUES (1);\n", F, F),
    ("    INSERT INTO dbo.TraceEvents (m) VALUES (1);\n", F, F),
    ("    INSERT INTO dbo.LOGEntries (m) VALUES (1);\n", F, F),
    ("    INSERT INTO dbo.UserLogins VALUES (1);\n", F, T),
    ("    INSERT INTO dbo.Catalog VALUES (1);\n", F, T),
    ("    INSERT INTO dbo.Blog VALUES (1);\n", F, T),
    ("    INSERT INTO dbo.LOGERROR VALUES (1);\n", F, T),
    ("    INSERT INTO user_logins (t) VALUES (1);\n", F, T),
    ("    INSERT INTO login VALUES (1);\n", F, T),
    ("    INSERT INTO dbo.catalog_items VALUES (1);\n", F, T),
    ("    INSERT INTO t (log) VALUES (1);\n", F, T),
    ("    INSERT INTO t SELECT 1 FROM error_log;\n", F, T),
    ("    INSERT INTO t SELECT ERROR_MESSAGE();\n", F, T),
    ("    INSERT INTO #log VALUES (1);\n", F, T),           # a temporary table or a table variable keeps nothing
    ("    INSERT INTO @log VALUES (1);\n", F, T),
    # words in strings and comments never count
    ("    PRINT 'will not THROW';\n", F, T),
    ("    PRINT 'THROW;';\n", F, T),
    ("    -- THROW;\n", T, T),
    ("    /* THROW; */\n", T, T),
    ("    -- EXEC dbo.usp_LogError;\n", T, T),
    ("    PRINT 'EXEC dbo.usp_LogError';\n", F, T),
    ("    SELECT 'RAISERROR(''x'', 16, 1)';\n", F, T),
    ("    PRINT 'INSERT INTO error_log VALUES (1)';\n", F, T),
    ("    RAISERROR('THROW; EXEC usp_LogError; WITH LOG', 10, 1);\n", F, T),
    ("    SELECT 1 AS [THROW];\n", F, T),
    # several statements on a line, no semicolons
    ("    ROLLBACK; PRINT 'a'; THROW;\n", F, F),
    ("    ROLLBACK\n    PRINT 'a'\n    THROW\n", F, F),
    ("    ROLLBACK PRINT 'a' RAISERROR('x', 16, 1)\n", F, F),
    ("    PRINT 'a' RAISERROR('x', 10, 1)\n", F, T),
    ("    SELECT 1 EXEC dbo.usp_LogError\n", F, F),
    ("    UPDATE t SET a = 1 INSERT INTO error_log VALUES (1)\n", F, F),
]


@pytest.mark.parametrize("body,e1,e2", CATCH_BODIES)
def test_catch_body(body, e1, e2):
    text = catch(body)
    assert fires("TSQL-EXC-001", text) is e1
    assert fires("TSQL-EXC-002", text) is e2


@pytest.mark.parametrize("body,e1,e2", CATCH_BODIES)
def test_catch_body_with_all_rules(tmp_path, body, e1, e2):
    got = ids(tmp_path, catch(body))
    assert ("TSQL-EXC-001" in got) is e1
    assert ("TSQL-EXC-002" in got) is e2


def test_confidence_of_the_hits():
    assert conf("TSQL-EXC-001", catch("    SELECT NULL; RETURN 0;\n")) == "CONFIRM"
    assert conf("TSQL-EXC-002", catch("    ROLLBACK;\n")) == "REVIEW"


def test_hit_is_on_the_line_of_catch():
    text = catch("    ROLLBACK;\n")
    assert lines_of("TSQL-EXC-002", text) == [8]
    assert lines_of("TSQL-EXC-001", catch("")) == [8]


def test_catch_and_begin_on_separate_lines_and_in_other_cases():
    text = "CREATE PROC p AS\nBEGIN TRY SELECT 1 END TRY\nBEGIN\n  CATCH\n  ROLLBACK;\nEND\n  CATCH\nGO\n"
    assert lines_of("TSQL-EXC-002", text) == [4]
    text = "create proc p as\nbegin try select 1 end try\nbegin catch rollback end catch\ngo\n"
    assert lines_of("TSQL-EXC-002", text) == [3]
    assert not fires("TSQL-EXC-001", text)


def test_catch_without_a_unit_header_is_read_too():
    text = "BEGIN TRY\n  SELECT 1;\nEND TRY\nBEGIN CATCH\n  ROLLBACK;\nEND CATCH\nGO\n"
    assert lines_of("TSQL-EXC-002", text) == [4]
    text = "BEGIN TRY\n  SELECT 1;\nEND TRY\nBEGIN CATCH\n  THROW;\nEND CATCH\nGO\n"
    assert not fires("TSQL-EXC-002", text)


def test_end_catch_is_not_a_catch():
    # the word CATCH of END CATCH, and of a name, is not the start of a handler
    text = catch("    THROW;\n") + "SELECT 1 AS catch;\nGO\n"
    assert not fires("TSQL-EXC-002", text)


# nested blocks: each CATCH is judged on its own
def nested(outer_tail, inner_body, inner_head="BEGIN TRY SELECT 1 END TRY"):
    return catch(f"    {inner_head}\n    BEGIN CATCH\n{inner_body}    END CATCH\n{outer_tail}")


def test_inner_throw_does_not_make_the_outer_catch_safe():
    text = nested("", "      THROW;\n")
    assert lines_of("TSQL-EXC-002", text) == [8]      # the outer one; the inner one rethrows


def test_outer_throw_does_not_make_the_inner_catch_safe():
    text = nested("    THROW;\n", "      ROLLBACK;\n")
    assert lines_of("TSQL-EXC-002", text) == [10]


def test_both_unsafe_both_hit_and_both_safe_none():
    assert lines_of("TSQL-EXC-002", nested("", "      ROLLBACK;\n")) == [8, 10]
    assert lines_of("TSQL-EXC-002", nested("    THROW;\n", "      THROW;\n")) == []


def test_inner_empty_outer_not():
    text = nested("    THROW;\n", "")
    assert lines_of("TSQL-EXC-001", text) == [10]
    assert lines_of("TSQL-EXC-002", text) == [10]


def test_outer_with_only_an_inner_block_is_not_empty():
    text = nested("", "      THROW;\n")
    assert not fires("TSQL-EXC-001", text)


def test_throw_inside_a_nested_try_is_caught_by_the_inner_catch():
    # THROW in the TRY of the inner block goes to the inner CATCH: it does not leave the outer one
    text = nested("", "      THROW;\n", inner_head="BEGIN TRY THROW; END TRY")
    assert lines_of("TSQL-EXC-002", text) == [8]
    text = nested("", "      THROW;\n", inner_head="BEGIN TRY RAISERROR('x', 16, 1); END TRY")
    assert lines_of("TSQL-EXC-002", text) == [8]
    # logging in the nested TRY is still logging
    text = nested("", "      THROW;\n", inner_head="BEGIN TRY EXEC dbo.usp_LogError; END TRY")
    assert lines_of("TSQL-EXC-002", text) == []


def test_deeply_nested_catch_blocks():
    n = 6
    body = "    THROW;\n"
    for _ in range(n):
        body = "    BEGIN TRY SELECT 1 END TRY\n    BEGIN CATCH\n" + body + "    END CATCH\n"
    text = catch(body)
    # only the outermost catch (line 8) has no THROW of its own; every inner one has, or holds one
    assert lines_of("TSQL-EXC-002", text) == [8 + 2 * i for i in range(n)]


# a THROW, RAISERROR or logging that cannot run does not count
@pytest.mark.parametrize("body,e2", [
    ("    RETURN;\n    THROW;\n", T),
    ("    RETURN 0;\n    THROW;\n", T),
    ("    ROLLBACK;\n    RETURN 1;\n    EXEC dbo.usp_LogError;\n", T),
    ("    ROLLBACK\n    RETURN\n    THROW\n", T),
    ("    RETURN\n    RAISERROR('x', 16, 1)\n", T),
    ("    IF @x = 1 BEGIN PRINT 'a'; END RETURN;\n    THROW;\n", T),
    ("    THROW;\n    RETURN;\n", F),
    ("    IF @x = 1 RETURN;\n    THROW;\n", F),
    ("    IF @x = 1\n      RETURN;\n    THROW;\n", F),
    ("    IF @x = 1 BEGIN RETURN; END\n    THROW;\n", F),
    ("    IF @x = 1 PRINT 'a'; ELSE RETURN;\n    THROW;\n", F),
    ("    IF @x = 1 PRINT 'a'; ELSE\n      RETURN;\n    THROW;\n", F),
    ("    WHILE @i < 1 RETURN;\n    THROW;\n", F),
    ("    IF @x = 1 IF @y = 2 RETURN;\n    THROW;\n", F),
    ("    BEGIN TRY RETURN; END TRY BEGIN CATCH THROW; END CATCH\n    THROW;\n", F),
    ("    IF @x = 1 RETURN;\n    ELSE RETURN;\n    THROW;\n", F),     # a limit: both branches return, which is not seen
])
def test_unreachable_after_return(body, e2):
    assert fires("TSQL-EXC-002", catch(body)) is e2


# a CATCH that is not closed cannot be read: keep the hit, mark the line, the file is degraded
def test_unclosed_catch_with_no_throw_is_review_and_degraded(tmp_path):
    text = "CREATE PROC p AS\nBEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n  PRINT 'x';\nGO\n"
    out = run("TSQL-EXC-002", text)
    (h,) = out.hits
    assert h.confidence == "REVIEW" and h.line_no == 3
    assert out.degraded_files


@pytest.mark.parametrize("rid", ["TSQL-EXC-001", "TSQL-EXC-002"])
@pytest.mark.parametrize("tail", ["  THROW;\n", "  PRINT 'x';\n", "", "  SELECT NULL;\n"])
def test_unclosed_catch_keeps_the_hit(rid, tail):
    for text in ("CREATE PROC p AS\nBEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n" + tail + "GO\n",
                 "BEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n" + tail,                 # cut off by the end of the file
                 "BEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n" + tail + "-- end\n"):
        out = run(rid, text)
        (h,) = out.hits
        assert h.confidence == "REVIEW"
        assert out.degraded_files


def test_unclosed_inner_catch_is_unsound_but_the_outer_one_is_too():
    text = ("CREATE PROC p AS\nBEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n  BEGIN TRY SELECT 1 END TRY\n"
            "  BEGIN CATCH\n    THROW;\nGO\n")
    out = run("TSQL-EXC-002", text)
    assert sorted(h.line_no for h in out.hits) == [3, 5]
    assert all(h.confidence == "REVIEW" for h in out.hits) and out.degraded_files


def test_closed_catch_is_not_degraded():
    out = run("TSQL-EXC-002", catch("    ROLLBACK;\n"))
    assert not out.degraded_files and out.hits[0].confidence == "REVIEW"
    out = run("TSQL-EXC-001", catch(""))
    assert not out.degraded_files and out.hits[0].confidence == "CONFIRM"


def test_a_rejected_catch_does_not_mark_the_file():
    out = run("TSQL-EXC-002", catch("    THROW;\n"))
    assert not out.hits and not out.degraded_files


def test_custom_log_calls_are_read_when_the_scan_runs(monkeypatch):
    text = catch("    EXEC dbo.zzhandler;\n")
    assert fires("TSQL-EXC-002", text)
    monkeypatch.setattr(common, "CUSTOM_LOG_CALLS", common.CUSTOM_LOG_CALLS + ["zzhandler"])
    assert not fires("TSQL-EXC-002", text)
    assert fires("TSQL-EXC-002", catch("    EXEC dbo.zzhandlerx;\n"))
    assert fires("TSQL-EXC-002", catch("    EXEC dbo.azzhandler;\n"))


def test_default_custom_log_calls():
    assert not fires("TSQL-EXC-002", catch("    EXEC etl_log.fail;\n"))
    assert not fires("TSQL-EXC-002", catch("    EXEC dbo.msg_log;\n"))


# -- EXC-003: the text of an error is returned --------------------------------------------
ERR3 = [
    # (body, parameters of the module, fires: True, False or "review")
    ("    SELECT ERROR_MESSAGE();\n", "", T),
    ("    SELECT ERROR_MESSAGE() AS m;\n", "", T),
    ("    SELECT ERROR_PROCEDURE() AS p, ERROR_LINE() AS l;\n", "", T),
    ("    SELECT 1 AS ok,\n      ERROR_MESSAGE() AS err;\n", "", T),
    ("    select error_message();\n", "", T),
    ("    SELECT ERROR_MESSAGE ( ) ;\n", "", T),
    ("    SELECT ERROR_MESSAGE\n    (\n    ) AS m;\n", "", T),
    ("    SELECT CONCAT('Error: ', ERROR_MESSAGE()) AS m;\n", "", T),
    ("    SELECT 'Error: ' + ERROR_MESSAGE() AS m;\n", "", T),
    ("    SELECT CAST(ERROR_LINE() AS VARCHAR(10)) AS l;\n", "", T),
    ("    SELECT CONVERT(NVARCHAR(10), ERROR_LINE());\n", "", T),
    ("    SELECT ISNULL(ERROR_MESSAGE(), '');\n", "", T),
    ("    SELECT COALESCE(NULL, ERROR_MESSAGE(), 'x');\n", "", T),
    ("    SELECT UPPER(ERROR_MESSAGE());\n", "", T),
    ("    SELECT LEFT(ERROR_MESSAGE(), 100);\n", "", T),
    ("    SELECT REPLACE(ERROR_MESSAGE(), 'a', 'b');\n", "", T),
    ("    SELECT CASE WHEN 1 = 1 THEN ERROR_MESSAGE() ELSE 'x' END;\n", "", T),
    ("    SELECT CASE WHEN 1 = 2 THEN 'x' ELSE ERROR_MESSAGE() END;\n", "", T),
    ("    SELECT CASE WHEN ERROR_NUMBER() = 1 THEN ERROR_MESSAGE() END;\n", "", T),
    ("    SELECT CASE WHEN CASE WHEN 1 = 1 THEN 1 END = 1 THEN ERROR_MESSAGE() END;\n", "", T),   # the inner END closes the inner CASE
    ("    SELECT CASE WHEN 1 = 1 THEN CASE WHEN 2 = 2 THEN ERROR_MESSAGE() END END;\n", "", T),
    ("    SELECT CASE WHEN 1 = 1 THEN 'a' END + ERROR_MESSAGE();\n", "", T),
    ("    SELECT CASE WHEN 1 = 1 THEN 'a' ELSE 'b' END, ERROR_MESSAGE();\n", "", T),
    ("    SELECT (SELECT ERROR_MESSAGE()) AS m;\n", "", T),
    ("    SELECT (ERROR_MESSAGE());\n", "", T),
    ("    SELECT ERROR_MESSAGE() UNION ALL SELECT 'x';\n", "", T),
    ("    SELECT 'x' UNION ALL SELECT ERROR_MESSAGE();\n", "", T),
    ("    SELECT TOP 1 ERROR_MESSAGE();\n", "", T),
    ("    SELECT TOP (1) ERROR_MESSAGE() AS m;\n", "", T),
    ("    SELECT DISTINCT ERROR_MESSAGE();\n", "", T),
    ("    SELECT 1 AS a, ERROR_MESSAGE() AS m FROM sys.objects WHERE 1 = 0;\n", "", T),
    ("    SELECT ERROR_MESSAGE() AS m FOR XML PATH('');\n", "", T),
    ("    PRINT ERROR_MESSAGE();\n", "", T),
    ("    PRINT 'Error: ' + ERROR_MESSAGE();\n", "", T),
    ("    PRINT CONCAT('line ', ERROR_LINE());\n", "", T),
    ("    PRINT 'x' + CAST(ERROR_LINE() AS VARCHAR(10));\n", "", T),
    ("    print error_procedure()\n", "", T),
    ("    PRINT\n      ERROR_MESSAGE();\n", "", T),
    ("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = ERROR_MESSAGE(); SELECT ERROR_MESSAGE();\n", "", T),
    ("    DECLARE @m NVARCHAR(4000);\n    SET @m = ERROR_MESSAGE(); PRINT ERROR_LINE();\n", "", T),
    ("    SELECT ERROR_LINE() AS l, ERROR_NUMBER() AS n;\n", "", T),
    # an OUT or OUTPUT parameter is assigned
    ("    SET @e = ERROR_MESSAGE();\n", OUT, T),
    ("    SET @E = ERROR_MESSAGE();\n", OUT, T),
    ("    set @e = error_message()\n", OUT, T),
    ("    SET @e = 'x' + ERROR_PROCEDURE();\n", OUT, T),
    ("    SET @e += ERROR_MESSAGE();\n", OUT, T),
    ("    SELECT @e = ERROR_MESSAGE();\n", OUT, T),
    ("    SET @e = CAST(ERROR_LINE() AS NVARCHAR(10));\n", OUT, T),
    ("    SET @e = CONCAT('a', ERROR_MESSAGE());\n", OUT, T),
    ("    SET @e = ISNULL(@e, '') + ERROR_MESSAGE();\n", OUT, T),
    ("    SET @e = (SELECT ERROR_MESSAGE());\n", OUT, T),
    ("    SET @e =\n      ERROR_MESSAGE();\n", OUT, T),
    ("    UPDATE t SET @e = ERROR_MESSAGE();\n", OUT, T),
    ("    SET @e = CASE WHEN 1 = 1 THEN ERROR_MESSAGE() END;\n", OUT, T),
    ("    SET @e = ERROR_MESSAGE();\n", "@a INT, @e NVARCHAR(4000) = NULL OUT", T),
    ("    SET @e = ERROR_MESSAGE();\n", "@e NVARCHAR(4000) output, @a INT", T),
    ("    SET @e = ERROR_MESSAGE();\n", "@e NVARCHAR(4000) = N'' OUTPUT", T),
    ("    SET @e = ERROR_MESSAGE();\n", "@a NVARCHAR(10) = 'OUTPUT', @e NVARCHAR(4000) OUT", T),
    ("    SET @e = ERROR_MESSAGE();\n", "(@a INT, @e NVARCHAR(4000) OUTPUT)", T),
    ("    SELECT @a = 1, @e = ERROR_MESSAGE();\n", "@a INT, @e NVARCHAR(4000) OUTPUT", T),
    ("    SELECT @a = ERROR_MESSAGE(), @b = 1;\n", "@a NVARCHAR(4000) OUTPUT, @b INT", T),
    # not returned
    ("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = ERROR_MESSAGE();\n", "", F),
    ("    DECLARE @m NVARCHAR(4000);\n    SET @m = ERROR_MESSAGE();\n", "", F),
    ("    DECLARE @m NVARCHAR(4000) = ERROR_MESSAGE();\n", "", F),
    ("    DECLARE @m NVARCHAR(4000), @l INT;\n    SELECT @m = ERROR_MESSAGE(), @l = ERROR_LINE();\n", "", F),
    ("    SET @e = ERROR_MESSAGE();\n", "@e NVARCHAR(4000)", F),                    # an input parameter
    ("    SET @e = ERROR_MESSAGE();\n", "@e NVARCHAR(4000), @o INT OUTPUT", F),
    ("    SET @a = ERROR_MESSAGE();\n", "@a NVARCHAR(10) = 'OUTPUT', @e NVARCHAR(4000) OUT", F),
    ("    SELECT @m = ERROR_MESSAGE();\n", OUT, F),
    ("    INSERT INTO t SELECT ERROR_MESSAGE();\n", "", F),
    ("    INSERT INTO t (m) VALUES (ERROR_MESSAGE());\n", "", F),
    ("    INSERT INTO t (m, l) SELECT ERROR_MESSAGE(), ERROR_LINE();\n", "", F),
    ("    INSERT INTO dbo.error_log (m)\n    SELECT ERROR_MESSAGE();\n", "", F),
    ("    SELECT ERROR_MESSAGE() AS m INTO #t;\n", "", F),
    ("    SELECT ERROR_MESSAGE() AS m, ERROR_LINE() AS l\n    INTO dbo.err_copy;\n", "", F),
    ("    SELECT x FROM t WHERE m = ERROR_MESSAGE();\n", "", F),
    ("    SELECT 1 WHERE ERROR_LINE() > 5;\n", "", F),
    ("    SELECT x FROM t JOIN u ON u.m = ERROR_MESSAGE();\n", "", F),
    ("    SELECT x FROM t GROUP BY x HAVING MAX(m) = ERROR_MESSAGE();\n", "", F),
    ("    SELECT x FROM t ORDER BY ERROR_LINE();\n", "", F),
    ("    SELECT CASE WHEN ERROR_MESSAGE() LIKE '%a%' THEN 'a' ELSE 'b' END;\n", "", F),
    ("    SELECT CASE ERROR_LINE() WHEN 1 THEN 'a' ELSE 'b' END;\n", "", F),
    ("    SELECT CASE WHEN CASE WHEN 1 = 1 THEN ERROR_MESSAGE() END = 'x' THEN 1 END;\n", "", F),
    ("    SELECT CASE WHEN 1 = 1 THEN CASE WHEN ERROR_MESSAGE() IS NULL THEN 1 END END;\n", "", F),
    ("    SELECT CASE WHEN 1 = 1 THEN 1 END, CASE WHEN ERROR_LINE() = 1 THEN 1 END;\n", "", F),
    ("    IF ERROR_MESSAGE() IS NULL PRINT 'x';\n", "", F),
    ("    IF ERROR_LINE() > 1\n      PRINT 'x';\n", "", F),
    ("    WHILE ERROR_LINE() < 0 PRINT 'x';\n", "", F),
    ("    SELECT LEN(ERROR_MESSAGE());\n", "", F),
    ("    SELECT CHARINDEX('a', ERROR_MESSAGE());\n", "", F),
    ("    SELECT ERROR_NUMBER(), ERROR_SEVERITY(), ERROR_STATE();\n", "", F),
    ("    PRINT ERROR_NUMBER();\n", "", F),
    ("    RAISERROR(ERROR_MESSAGE(), 16, 1);\n", "", F),
    ("    THROW 50000, ERROR_MESSAGE(), 1;\n", "", F),
    ("    SELECT 'ERROR_MESSAGE()';\n", "", F),
    ("    PRINT 'ERROR_LINE()';\n", "", F),
    ("    -- SELECT ERROR_MESSAGE();\n", "", F),
    ("    /* PRINT ERROR_MESSAGE(); */\n", "", F),
    ("    SELECT dbo.ERROR_MESSAGE();\n", "", F),
    ("    SELECT ERROR_MESSAGE;\n", "", F),                                      # no call
    ("    DECLARE c CURSOR FOR SELECT ERROR_MESSAGE();\n", "", F),
    ("    SELECT x FROM t WHERE EXISTS (SELECT 1 WHERE ERROR_MESSAGE() IS NOT NULL);\n", "", F),
    ("    SELECT x FROM t WHERE y IN (SELECT ERROR_MESSAGE());\n", "", F),
    ("    SELECT x FROM t WHERE y = (SELECT ERROR_MESSAGE());\n", "", F),
    ("    EXEC dbo.usp_Save @n = 1;\n", "", F),
    # kept, but for review: the text may reach the caller or may not
    ("    SELECT dbo.fn_Mask(ERROR_MESSAGE());\n", "", "review"),
    ("    PRINT dbo.fn_Mask(ERROR_MESSAGE());\n", "", "review"),
    ("    SELECT SOUNDEX(ERROR_MESSAGE());\n", "", "review"),                  # a function that is not in the table of the scanner
    ("    SELECT IIF(1 = 1, ERROR_MESSAGE(), 'x');\n", "", "review"),
    ("    PRINT SOUNDEX(ERROR_MESSAGE());\n", "", "review"),
    ("    SELECT m FROM (SELECT ERROR_MESSAGE() AS m) d;\n", "", "review"),
    ("    ;WITH c AS (SELECT ERROR_MESSAGE() AS m)\n    SELECT m FROM c;\n", "", "review"),
    ("    SELECT * FROM t CROSS APPLY (SELECT ERROR_MESSAGE() AS m) a;\n", "", "review"),
    ("    SELECT @e = m FROM (SELECT ERROR_MESSAGE() AS m) d;\n", OUT, "review"),
]


def err3_text(body, params):
    return proc(body, params=params) if params else catch(body)


@pytest.mark.parametrize("body,params,want", ERR3)
def test_error_text_returned(body, params, want):
    text = err3_text(body, params)
    out = run("TSQL-EXC-003", text)
    if want is True:
        assert [h.confidence for h in out.hits] == ["CONFIRM"], out.hits
    elif want == "review":
        assert [h.confidence for h in out.hits] == ["REVIEW"], out.hits
    else:
        assert not out.hits, [h.line for h in out.hits]
    assert not out.degraded_files


@pytest.mark.parametrize("body,params,want", ERR3)
def test_error_text_returned_in_a_module_with_other_rules(tmp_path, body, params, want):
    assert ("TSQL-EXC-003" in ids(tmp_path, err3_text(body, params))) is bool(want)


def test_out_parameter_is_read_in_its_own_module_only():
    first = "CREATE PROC a @e NVARCHAR(100) OUTPUT AS\nBEGIN\n  SELECT 1;\nEND\nGO\n"
    second = ("CREATE PROC b AS\nBEGIN\n  DECLARE @e NVARCHAR(100);\n  BEGIN TRY SELECT 1 END TRY\n"
              "  BEGIN CATCH SET @e = ERROR_MESSAGE(); THROW; END CATCH\nEND\nGO\n")
    assert not fires("TSQL-EXC-003", first + second)
    assert not fires("TSQL-EXC-003", second + first)
    both = ("CREATE PROC a @e NVARCHAR(100) OUTPUT AS\nBEGIN\n  BEGIN TRY SELECT 1 END TRY\n"
            "  BEGIN CATCH SET @e = ERROR_MESSAGE(); THROW; END CATCH\nEND\nGO\n")
    assert fires("TSQL-EXC-003", second + both)
    assert fires("TSQL-EXC-003", both + second)


@pytest.mark.parametrize("head", [
    "CREATE PROCEDURE [dbo].[p] (@a int, @e nvarchar(10) OUTPUT) AS",
    "ALTER PROC dbo.p @e int OUT AS",
    "CREATE PROC p @a INT = 5, @e INT OUTPUT WITH RECOMPILE AS",
    "CREATE PROC p @e INT OUTPUT WITH EXECUTE AS OWNER AS",
    "CREATE PROC p /* c */ @e /* x */ INT /* y */ OUTPUT AS",
    "CREATE OR ALTER PROCEDURE dbo.p\n  @a INT,\n  @e INT\n    OUTPUT\nAS",
    "CREATE PROC p;1 @e INT OUTPUT AS",
])
def test_out_parameter_header_forms(head):
    body = "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SET @e = ERROR_MESSAGE(); THROW; END CATCH"
    assert fires("TSQL-EXC-003", head + "\nBEGIN\n  " + body + "\nEND\nGO\n")


@pytest.mark.parametrize("head", [
    "CREATE PROC p @e INT AS",
    "CREATE PROC p @a INT OUTPUT, @e INT AS",
    "CREATE PROC p @e INT = 0, @a INT OUTPUT AS",
    "CREATE FUNCTION f(@e INT) RETURNS INT AS",
])
def test_not_an_out_parameter_header_forms(head):
    body = "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SET @e = ERROR_MESSAGE(); THROW; END CATCH"
    assert not fires("TSQL-EXC-003", head + "\nBEGIN\n  " + body + "\nEND\nGO\n")


def test_out_parameter_in_a_loose_batch_is_not_found():
    text = "DECLARE @e NVARCHAR(100);\nBEGIN TRY SELECT 1 END TRY\nBEGIN CATCH SET @e = ERROR_MESSAGE(); END CATCH\nGO\n"
    assert not fires("TSQL-EXC-003", text)


def test_out_parameter_of_an_unreadable_unit_is_kept_as_review():
    # the module never closes: where it ends is a guess, so an OUT parameter of any module may be it
    text = ("CREATE PROC a @e NVARCHAR(100) OUTPUT AS\nBEGIN\n  BEGIN TRY SELECT 1 END TRY\n"
            "  BEGIN CATCH SET @e = ERROR_MESSAGE(); THROW; END CATCH\nGO\n")
    out = run("TSQL-EXC-003", text)
    (h,) = out.hits
    assert h.confidence == "REVIEW" and out.degraded_files


def test_later_returned_call_is_not_hidden_by_an_earlier_assignment():
    body = ("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = ERROR_MESSAGE(); SELECT ERROR_MESSAGE();\n")
    assert lines_of("TSQL-EXC-003", catch(body)) == [10]
    body = "    SELECT @m = ERROR_MESSAGE(), @n = 1\n    SELECT ERROR_LINE()\n"
    assert lines_of("TSQL-EXC-003", catch(body)) == [10]
    body = "    SET @m = ERROR_MESSAGE()\n    PRINT ERROR_LINE()\n"
    assert lines_of("TSQL-EXC-003", catch(body)) == [10]


def test_exc_003_is_found_outside_a_catch():
    # a logging procedure called from a CATCH reads the error too
    text = "CREATE PROC dbo.usp_Report AS\nBEGIN\n  SELECT ERROR_MESSAGE() AS m;\nEND\nGO\n"
    assert fires("TSQL-EXC-003", text)


def test_statement_with_two_calls_is_one_hit():
    assert len(run("TSQL-EXC-003", catch("    SELECT ERROR_MESSAGE(), ERROR_LINE(), ERROR_PROCEDURE();\n")).hits) == 1


# -- EXC-004: BEGIN TRAN with neither TRY nor XACT_ABORT ON ------------------------------
TRAN = [
    # (body of the module, fires)
    ("  BEGIN TRAN;\n  UPDATE t SET a = 1;\n  COMMIT;\n", T),
    ("  BEGIN TRANSACTION;\n", T),
    ("  BEGIN TRAN t1;\n", T),
    ("  BEGIN TRAN t1 WITH MARK 'x';\n", T),
    ("  BEGIN TRANSACTION @name;\n", T),
    ("  BEGIN DISTRIBUTED TRAN;\n", T),
    ("  BEGIN DISTRIBUTED TRANSACTION t;\n", T),
    ("  begin tran\n", T),
    ("  BEGIN\n  TRAN;\n", T),
    ("  BEGIN\n    DISTRIBUTED\n    TRANSACTION;\n", T),
    ("  PRINT 'x'; BEGIN TRAN\n  UPDATE t SET a = 1\n  COMMIT\n", T),
    ("  IF @x = 1 BEGIN TRAN;\n", T),
    ("  SET NOCOUNT ON;\n  BEGIN TRAN;\n", T),
    ("  SET XACT_ABORT OFF;\n  BEGIN TRAN;\n", T),
    ("  SET XACT_ABORT ON;\n  SET XACT_ABORT OFF;\n  BEGIN TRAN;\n", T),
    ("  SET NOCOUNT, XACT_ABORT OFF;\n  BEGIN TRAN;\n", T),
    ("  BEGIN TRAN;\n  SET XACT_ABORT ON;\n", T),                      # set after the transaction began
    ("  -- SET XACT_ABORT ON\n  BEGIN TRAN;\n", T),
    ("  /* SET XACT_ABORT ON */\n  BEGIN TRAN;\n", T),
    ("  PRINT 'SET XACT_ABORT ON';\n  BEGIN TRAN;\n", T),
    ("  PRINT 'BEGIN TRY';\n  BEGIN TRAN;\n", T),
    ("  -- BEGIN TRY\n  BEGIN TRAN;\n", T),
    ("  /* BEGIN TRY */\n  BEGIN TRAN;\n", T),
    ("  SET XACT_ABORT_X ON;\n  BEGIN TRAN;\n", T),
    ("  SET @XACT_ABORT = 1;\n  BEGIN TRAN;\n", T),
    ("  DECLARE @xact_abort INT;\n  BEGIN TRAN;\n", T),
    ("  BEGIN TRY\n  PRINT 'x';\n  END TRY\n  BEGIN CATCH\n  THROW;\n  END CATCH\n  BEGIN TRAN;\n", F),   # a TRY anywhere in the unit
    ("  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\n", F),
    ("  set xact_abort on\n  begin tran\n", F),
    ("  SET XACT_ABORT ON\n  BEGIN TRAN\n", F),
    ("  SET XACT_ABORT\n    ON;\n  BEGIN TRAN;\n", F),
    ("  SET NOCOUNT, XACT_ABORT ON;\n  BEGIN TRAN;\n", F),
    ("  SET XACT_ABORT, NOCOUNT ON;\n  BEGIN TRAN;\n", F),
    ("  SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRAN;\n", F),
    ("  SET XACT_ABORT ON;\n  SET XACT_ABORT OFF;\n  SET XACT_ABORT ON;\n  BEGIN TRAN;\n", F),
    ("  SET XACT_ABORT ON;\n  IF @x = 1\n    BEGIN TRAN;\n", F),
    ("  SET XACT_ABORT ON;\n  BEGIN DISTRIBUTED TRAN;\n", F),
    ("  SET XACT_ABORT ON;\n  BEGIN TRAN t1 WITH MARK 'x';\n", F),
    ("  BEGIN TRY\n    BEGIN TRAN;\n    COMMIT;\n  END TRY\n  BEGIN CATCH\n    ROLLBACK;\n    THROW;\n  END CATCH\n", F),
    ("  BEGIN TRAN;\n  BEGIN TRY\n    COMMIT;\n  END TRY\n  BEGIN CATCH\n    ROLLBACK;\n    THROW;\n  END CATCH\n", F),
    ("  COMMIT TRAN;\n  ROLLBACK TRANSACTION;\n  SAVE TRAN s;\n", F),
    ("  PRINT 'BEGIN TRAN';\n", F),
    ("  -- BEGIN TRAN\n", F),
    ("  /* BEGIN TRAN */\n", F),
    ("  EXEC('BEGIN TRAN');\n", F),
    ("  SELECT 1 AS tran;\n", F),
    ("  BEGIN\n    PRINT 'x';\n  END\n", F),
]


@pytest.mark.parametrize("body,want", TRAN)
def test_begin_tran(body, want):
    text = tproc(body)
    out = run("TSQL-EXC-004", text)
    assert bool(out.hits) is want
    if want:
        assert out.hits[0].confidence == "REVIEW" and not out.degraded_files


@pytest.mark.parametrize("body,want", TRAN)
def test_begin_tran_with_all_rules(tmp_path, body, want):
    assert ("TSQL-EXC-004" in ids(tmp_path, tproc(body))) is want


def test_each_begin_tran_is_judged_where_it_is():
    body = "  BEGIN TRAN;\n  COMMIT;\n  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\n"
    assert lines_of("TSQL-EXC-004", tproc(body)) == [3]
    body = "  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\n  SET XACT_ABORT OFF;\n  BEGIN TRAN;\n  COMMIT;\n"
    assert lines_of("TSQL-EXC-004", tproc(body)) == [7]
    body = "  BEGIN TRAN; COMMIT; BEGIN TRAN; COMMIT;\n"
    assert lines_of("TSQL-EXC-004", tproc(body)) == [3]


def test_safe_setting_in_another_unit_does_not_count():
    safe = "CREATE PROC a AS\nBEGIN\n  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\nEND\nGO\n"
    unsafe = "CREATE PROC b AS\nBEGIN\n  BEGIN TRAN;\n  COMMIT;\nEND\nGO\n"
    assert lines_of("TSQL-EXC-004", safe + unsafe) == [10]
    assert lines_of("TSQL-EXC-004", unsafe + safe) == [3]
    with_try = "CREATE PROC a AS\nBEGIN\n  BEGIN TRY SELECT 1 END TRY BEGIN CATCH THROW; END CATCH\nEND\nGO\n"
    assert lines_of("TSQL-EXC-004", with_try + unsafe) == [8]
    # the setting of a batch before GO is not the unit's
    assert lines_of("TSQL-EXC-004", "SET XACT_ABORT ON;\nGO\n" + unsafe) == [5]
    # two modules with no GO between them
    two = ("CREATE PROC a AS\nBEGIN\n  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\nEND\n"
           "CREATE PROC b AS\nBEGIN\n  BEGIN TRAN;\n  COMMIT;\nEND\nGO\n")
    assert lines_of("TSQL-EXC-004", two) == [9]


def test_script_without_a_module():
    assert fires("TSQL-EXC-004", "BEGIN TRAN;\nUPDATE t SET a = 1;\nCOMMIT;\nGO\n")
    assert not fires("TSQL-EXC-004", "SET XACT_ABORT ON;\nBEGIN TRAN;\nUPDATE t SET a = 1;\nCOMMIT;\nGO\n")
    assert fires("TSQL-EXC-004", "SET XACT_ABORT ON;\nGO\nBEGIN TRAN;\nCOMMIT;\nGO\n")
    assert not fires("TSQL-EXC-004", "BEGIN TRY\n  BEGIN TRAN;\n  COMMIT;\nEND TRY\nBEGIN CATCH\n  THROW;\nEND CATCH\nGO\n")


def test_trigger_with_begin_tran():
    text = "CREATE TRIGGER trg ON t AFTER INSERT AS\nBEGIN\n  BEGIN TRAN;\n  COMMIT;\nEND\nGO\n"
    assert fires("TSQL-EXC-004", text)


def test_begin_tran_in_a_unit_that_cannot_be_read_is_kept_as_review():
    # the module never closes, so where it ends is a guess: a SET or TRY found in it proves nothing
    text = "CREATE PROC p AS\nBEGIN\n  SET XACT_ABORT ON;\n  BEGIN TRAN;\n  COMMIT;\nGO\n"
    out = run("TSQL-EXC-004", text)
    (h,) = out.hits
    assert h.confidence == "REVIEW" and out.degraded_files and h.line_no == 4


# -- LOG-003: a secret in the output -------------------------------------------------------
SECRET = [
    # (body of the module, fires: True, False or "review")
    ("  PRINT 'pw ' + @user_password;\n", T),
    ("  PRINT @password;\n", T),
    ("  print @PWD\n", T),
    ("  PRINT @passwd;\n", T),
    ("  PRINT @apikey;\n", T),
    ("  PRINT @api_key;\n", T),
    ("  PRINT @client_secret;\n", T),
    ("  PRINT CONCAT('x', @token);\n", T),
    ("  PRINT CAST(@secret AS VARCHAR(10));\n", T),
    ("  PRINT 'k=' + CONVERT(VARCHAR(50), @api_key);\n", T),
    ("  PRINT 'a' +\n    @client_secret;\n", T),
    ("  PRINT ISNULL(@token, '');\n", T),
    ("  PRINT 'x' + @a + @token;\n", T),
    ("  PRINT 'x' + UPPER(@token);\n", T),
    ("  RAISERROR('bad %s', 16, 1, @secret);\n", T),
    ("  RAISERROR(@password, 16, 1);\n", T),
    ("  RAISERROR('a %s %s', 16, 1, @a, @token);\n", T),
    ("  RAISERROR(N'x %s', 10, 1, @pwd) WITH LOG;\n", T),
    ("  RAISERROR('x %s', 16, 1, CAST(@secret AS VARCHAR(10)));\n", T),
    ("  RAISERROR('x %s', 16, 1, @api_key) WITH NOWAIT;\n", T),
    ("  raiserror ('x %s', 16, 1,\n    @token);\n", T),
    ("  THROW 50000, @password, 1;\n", T),
    ("  THROW 50000, @secret_msg, 1;\n", T),
    ("  ;THROW 50000, @token, 1;\n", T),
    ("  INSERT INTO dbo.audit_trail (m)\n  SELECT @api_token;\n", T),
    ("  INSERT INTO dbo.error_log (m) VALUES (@password);\n", T),
    ("  INSERT INTO app_log VALUES (@token);\n", T),
    ("  INSERT INTO app_log (a, b) VALUES (1, 'x'), (2, @token);\n", T),
    ("  INSERT INTO app_log (a) VALUES (1), (2),\n    (@secret);\n", T),
    ("  INSERT INTO audit_log (m) SELECT password FROM users;\n", T),
    ("  INSERT INTO audit_log (m) SELECT u.token FROM users u;\n", T),
    ("  INSERT INTO [dbo].[Audit Log] (m) SELECT @password;\n", T),
    ("  INSERT audit_log (m) SELECT 'x' + @secret;\n", T),
    ("  INSERT INTO trace_log (m) SELECT CONCAT(@a, @pwd);\n", T),
    ("  insert into log_t (m) select isnull(@token, '');\n", T),
    ("  INSERT INTO audit_log (m) SELECT CASE WHEN 1 = 1 THEN @token ELSE 'x' END;\n", T),
    ("  INSERT INTO audit_log (m) SELECT (SELECT password FROM users WHERE id = 1);\n", T),
    ("  INSERT INTO audit_log (m, n) SELECT @a, @token FROM t;\n", T),
    ("  INSERT INTO audit_log (m) SELECT @token WHERE 1 = 1;\n", T),
    ("  INSERT INTO srv.db.dbo.audit_log (m) VALUES (@token);\n", T),
    ("  INSERT INTO audit_log (m)\n  VALUES\n    (@token);\n", T),
    ("  INSERT INTO audit_log (password) SELECT @token;\n", T),            # the column list is not it; the value is
    ("  INSERT INTO dbo.AuditLog (ts, d) VALUES (1, @password);\n", T),   # CamelCase table names
    ("  INSERT INTO [dbo].[ErrorLog] SELECT @token;\n", T),
    ("  INSERT INTO dbo.TraceEvents (m) VALUES ('pw=' + @pwd);\n", T),
    ("  INSERT INTO dbo.UserLogins VALUES (@password);\n", F),
    ("  INSERT INTO dbo.Catalog VALUES (@token);\n", F),
    ("  PRINT @password_hash; PRINT @password;\n", T),
    ("  INSERT INTO user_logins (t) VALUES (@token); INSERT INTO audit_log VALUES (@token);\n", T),
    ("  PRINT 'password'; PRINT @token;\n", T),
    ("  PRINT @password_hash\n  PRINT @password\n", T),
    ("  PRINT 'password reset sent';\n", F),
    ("  INSERT INTO user_logins (t) VALUES (@token);\n", F),
    ("  PRINT @password_hash;\n", F),
    ("  PRINT @token_len;\n", F),
    ("  PRINT @pwd_mask;\n", F),
    ("  PRINT @masked_password;\n", F),
    ("  PRINT @user_password_hash;\n", F),
    ("  PRINT @x;\n", F),
    ("  PRINT LEN(@password);\n", F),
    ("  PRINT HASHBYTES('SHA2_256', @password);\n", F),
    ("  PRINT CASE WHEN @token IS NULL THEN 'none' ELSE 'set' END;\n", F),
    ("  RAISERROR('x %s', 16, 1, @user_token_hash);\n", F),
    ("  RAISERROR('token expired', 16, 1);\n", F),
    ("  THROW 50000, 'bad token', 1;\n", F),
    ("  INSERT INTO audit_log (token, m) VALUES (1, 'x');\n", F),
    ("  INSERT INTO audit_log (password) SELECT 1;\n", F),
    ("  INSERT INTO audit_log (m) SELECT x FROM t WHERE password = @x;\n", F),
    ("  INSERT INTO audit_log (m) SELECT 'ok' WHERE @token IS NOT NULL;\n", F),
    ("  INSERT INTO audit_log (m) SELECT m FROM tokens;\n", F),
    ("  INSERT INTO audit_log (m) SELECT t.m FROM t JOIN u ON u.token = t.token;\n", F),
    ("  INSERT INTO audit_log (m) SELECT CASE WHEN @token IS NULL THEN 'n' ELSE 'y' END;\n", F),
    ("  INSERT INTO audit_log (m) SELECT COUNT(*) FROM users WHERE token = @token;\n", F),
    ("  INSERT INTO audit_log (m) SELECT 'x' AS token;\n", F),
    ("  INSERT INTO audit_log (m) VALUES (LEN(@password));\n", F),
    ("  INSERT INTO audit_log_token (m) VALUES (@x);\n", F),
    ("  INSERT INTO dbo.users (password) VALUES (@password);\n", F),
    ("  INSERT INTO dbo.users VALUES (@password);\n", F),
    ("  INSERT INTO #log VALUES (@token);\n", T),
    ("  INSERT INTO @log VALUES (@token);\n", T),
    ("  SELECT @password;\n", F),
    ("  SET @x = @password;\n", F),
    ("  EXEC dbo.usp_Do @password;\n", F),
    ("  -- PRINT @password\n", F),
    ("  /* RAISERROR('x %s', 16, 1, @token) */\n", F),
    ("  PRINT 'x'; -- @password\n", F),
    ("  PRINT 'a @password b';\n", F),
    ("  SELECT 1 AS throw, @password;\n", F),
    ("  SELECT throw, @password FROM t;\n", F),
    ("  DECLARE @print INT, @password INT;\n", F),
    ("  SELECT 1 AS [PRINT], @password;\n", F),
    # for review: a function between the secret and the output may hide it, or the name is a call
    ("  PRINT dbo.fn_mask(@password);\n", "review"),
    ("  PRINT dbo.get_password();\n", "review"),
    ("  PRINT SOUNDEX(@password);\n", "review"),
    ("  INSERT INTO audit_log (m) SELECT IIF(1 = 1, @token, 'x');\n", "review"),
    ("  INSERT INTO audit_log (m) SELECT dbo.fn_clean(@token);\n", "review"),
    ("  INSERT INTO audit_log (m) SELECT m FROM (SELECT @token AS m) d;\n", "review"),
    ("  RAISERROR('x %s', 16, 1, dbo.fn_mask(@password));\n", "review"),
]


@pytest.mark.parametrize("body,want", SECRET)
def test_secret_in_output(body, want):
    out = run("TSQL-LOG-003", proc(body))
    if want is True:
        assert [h.confidence for h in out.hits] == ["CONFIRM"], out.hits
    elif want == "review":
        assert [h.confidence for h in out.hits] == ["REVIEW"], out.hits
    else:
        assert not out.hits
    assert not out.degraded_files


@pytest.mark.parametrize("body,want", SECRET)
def test_secret_in_output_with_all_rules(tmp_path, body, want):
    assert ("TSQL-LOG-003" in ids(tmp_path, proc(body))) is bool(want)


def test_secret_name_re_is_used_as_it_is():
    assert common.SECRET_NAME_RE.search("@v_selenium_token")
    assert not common.SECRET_NAME_RE.search("@password_hash")
    assert not fires("TSQL-LOG-003", proc("  PRINT @password_hash;\n"))
    assert fires("TSQL-LOG-003", proc("  PRINT @v_selenium_token;\n"))


def test_later_secret_is_not_hidden_by_an_earlier_safe_one():
    assert lines_of("TSQL-LOG-003", proc("  PRINT @password_hash\n  PRINT @password\n")) == [7]
    assert lines_of("TSQL-LOG-003", proc("  PRINT @password_hash; PRINT @password;\n")) == [6]
    body = "  INSERT INTO user_logins (t) VALUES (@token);\n  INSERT INTO audit_log (t) VALUES (@token);\n"
    assert lines_of("TSQL-LOG-003", proc(body)) == [7]


def test_insert_into_log_table_wrapped_over_lines():
    body = "  INSERT INTO\n    dbo.audit_log\n    (m, n)\n  SELECT\n    1,\n    @token\n  FROM t;\n"
    assert lines_of("TSQL-LOG-003", proc(body)) == [6]


def test_one_hit_per_statement():
    assert len(run("TSQL-LOG-003", proc("  PRINT @password + @token + @secret;\n")).hits) == 1


# -- the rules know each other ---------------------------------------------------------------
def test_a_catch_line_can_carry_several_rules(tmp_path):
    text = catch("    SELECT 1;\n").replace("BEGIN CATCH\n", "BEGIN CATCH PRINT ERROR_MESSAGE();\n")
    got = ids(tmp_path, text)
    assert {"TSQL-EXC-002", "TSQL-EXC-003"} <= got


def test_empty_catch_reports_both_001_and_002(tmp_path):
    text = catch("    -- ignore\n")
    got = {(h.rule.id, tuple(h.also_matched)) for h in hits(tmp_path, text)}
    assert ("TSQL-EXC-001", ("TSQL-EXC-002",)) in got


# -- the regexes of tsql_errors.py on hostile input ----------------------------------------------
def _fast(fn, text, limit=0.15):
    import time
    t0 = time.process_time()
    fn(text)
    assert time.process_time() - t0 < limit, (fn, text[:20], time.process_time() - t0)


@pytest.mark.parametrize("text", [
    "(" * 19000 + "*", ")" * 19000 + "x", "(" * 9000 + "1" + "(" * 9000 + "*", " " * 19000 + "1" + " " * 19000 + ".",
    "(-" * 9000 + "1x", "0" * 19000 + "(*", "1" * 19000 + "-" * 19000 + "*", "+ " * 9000 + "(" * 1000 + "z",
])
def test_return_text_regex_is_linear(text):
    from checks.sqlcode import tsql_errors as te
    _fast(te._RET_TEXT.fullmatch, text)
    _fast(te._SIGNS.fullmatch, text)


@pytest.mark.parametrize("text", [
    "A" * 19000 + "a", "a" * 19000, "Aa" * 9500, "_" * 19000, "A_" * 9500, "1" * 19000, "aB" * 9500,
    "ABCDEFGHIJ" * 1900 + "k", "a1" * 9500, "A1a" * 6000, "x" + "-" * 19000 + "Y", "Ab" + "." * 19000,
])
def test_name_regexes_are_linear(text):
    from checks.sqlcode import tsql_errors as te
    _fast(te._words, text)
    _fast(lambda t: te._CAMEL_GAP.sub("_", t), text)
    _fast(lambda t: te._log_table([t]), text)


def test_return_text_regex_still_reads_what_it_should():
    from checks.sqlcode import tsql_errors as te
    for good in ("", " ", "0", " 0 ", "(0)", "-1", " ( - 1 ) ", "((0))", "0x1F", "( )"):
        assert te._RET_TEXT.fullmatch(good), good
    for bad in ("x", "0 x", "1 + @x", "0 * 2", "a0", "1 2"):
        assert not te._RET_TEXT.fullmatch(bad), bad       # (balanced parentheses are checked by the caller)


# -- rules on hostile input ----------------------------------------------------------------------
@pytest.mark.parametrize("piece", ["BEGIN CATCH ", "END CATCH ", "BEGIN TRAN ", "TRAN ", "ERROR_MESSAGE(", "PRINT ",
                                   "INSERT INTO ", "RAISERROR(", "THROW ", "-- ", "/* ", "'", "@password ", "WITH ",
                                   "SET XACT_ABORT, ", "EXEC dbo.", "LOGLOGLOG", "a_", "(" ])
def test_hostile_repeated_pieces_are_fast(piece):
    import time
    for rid in ("TSQL-EXC-001", "TSQL-EXC-002", "TSQL-EXC-003", "TSQL-EXC-004", "TSQL-LOG-003"):
        text = proc("  " + piece * (1500 // max(1, len(piece))) + "\n")
        t0 = time.process_time()
        run(rid, text)
        assert time.process_time() - t0 < 2, (rid, piece)


# -- fix round 1: WITH ... INSERT, temporary log tables ----------------------------------------
WITH_SECRET = [
    ("  WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) SELECT @token FROM c;\n", T),
    ("  WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) SELECT password FROM users;\n", T),
    ("  ;WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) SELECT @token FROM c;\n", T),
    ("  ;WITH c AS (SELECT 1 AS a), d AS (SELECT 2 AS b) INSERT INTO audit_log (m) SELECT @token FROM c, d;\n", T),
    ("  ;WITH c (a, b) AS (SELECT 1, 2) INSERT INTO audit_log (m) SELECT @token FROM c;\n", T),
    ("  ;WITH c AS (\n    SELECT 1 AS a\n  )\n  INSERT INTO\n    audit_log (m)\n  SELECT\n    @token\n  FROM c;\n", T),
    ("  ;WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) VALUES (@token);\n", T),
    ("  ;WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) SELECT x FROM c WHERE y = @token;\n", F),
    ("  ;WITH c AS (SELECT 1 AS a) INSERT INTO user_logins (m) SELECT @token FROM c;\n", F),
    ("  ;WITH c AS (SELECT @token AS a) INSERT INTO audit_log (m) SELECT a FROM c;\n", "review"),
    ("  ;WITH c AS (SELECT 1 AS a) INSERT INTO audit_log (m) SELECT 'x' AS token FROM c;\n", F),
    ("  ;WITH c AS (SELECT m FROM audit_log) INSERT INTO c (m) VALUES (@token);\n", F),     # a CTE as the target: not covered
    ("  INSERT TOP (5) INTO audit_log (m) SELECT @token;\n", T),
    ("  INSERT TOP 5 PERCENT INTO audit_log (m) SELECT @token;\n", T),
    ("  INSERT audit_log SELECT @token;\n", T),
    ("  INSERT INTO audit_log WITH (TABLOCK) (m) SELECT @token;\n", T),
    ("  INSERT INTO audit_log (m) OUTPUT inserted.m INTO @t SELECT @token;\n", T),
    ("  IF @x = 1 INSERT INTO audit_log (m) SELECT @token;\n", T),
    ("  IF @x = 1 INSERT INTO audit_log (m) VALUES (@token);\n", T),
    ("  INSERT INTO audit_log (m) OUTPUT @token SELECT 1;\n", F),       # a secret in OUTPUT: not covered
    ("  MERGE audit_log AS t USING (SELECT 1 AS a) AS s ON 1 = 0 WHEN NOT MATCHED THEN INSERT (m) VALUES (@token);\n", F),
    # temporary tables and table variables are log tables for this rule
    ("  INSERT INTO #audit_log (m) VALUES (@password);\n", T),
    ("  INSERT INTO ##audit_log (m) VALUES (@password);\n", T),
    ("  INSERT INTO tempdb..#log (m) VALUES (@password);\n", T),
    ("  INSERT INTO @log (m) VALUES (@password);\n", T),
    ("  INSERT INTO #log SELECT @token;\n", T),
    ("  INSERT INTO #results (m) VALUES (@password);\n", F),
    ("  INSERT INTO @t (m) VALUES (@password);\n", F),
]


@pytest.mark.parametrize("body,want", WITH_SECRET)
def test_with_insert_and_temporary_log_tables(body, want):
    out = run("TSQL-LOG-003", proc(body))
    if want is True:
        assert [h.confidence for h in out.hits] == ["CONFIRM"], out.hits
    elif want == "review":
        assert [h.confidence for h in out.hits] == ["REVIEW"], out.hits
    else:
        assert not out.hits


# EXC-003 and the assignment checks through a WITH statement
WITH_ERR = [
    (";WITH c AS (SELECT 1 AS a) SELECT ERROR_MESSAGE() AS m FROM c;", "", "CONFIRM"),
    (";WITH c AS (SELECT 1 AS a) SELECT ERROR_MESSAGE();", "", "CONFIRM"),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO t (m) SELECT ERROR_MESSAGE() FROM c;", "", None),
    (";WITH c AS (SELECT 1 AS a) INSERT INTO t (m) VALUES (ERROR_MESSAGE());", "", None),
    (";WITH c AS (SELECT 1 AS a) SELECT @m = ERROR_MESSAGE() FROM c;", "", None),
    (";WITH c AS (SELECT 1 AS a) SELECT @e = ERROR_MESSAGE() FROM c;", OUT, "CONFIRM"),
    (";WITH c AS (SELECT 1 AS a) SELECT ERROR_MESSAGE() AS m INTO #t FROM c;", "", None),
    (";WITH c AS (SELECT 1 AS a) UPDATE t SET @e = ERROR_MESSAGE() FROM c;", OUT, "CONFIRM"),
]


@pytest.mark.parametrize("body,params,want", WITH_ERR)
def test_with_statements_and_error_text(body, params, want):
    out = run("TSQL-EXC-003", err3_text("    " + body + "\n", params))
    assert [h.confidence for h in out.hits] == ([want] if want else [])


def test_with_insert_into_log_table_is_logging_for_exc_002():
    body = "    ;WITH c AS (SELECT 1 AS a) INSERT INTO dbo.error_log (m) SELECT 1 FROM c;\n"
    assert not fires("TSQL-EXC-002", catch(body))
    assert fires("TSQL-EXC-002", catch(body.replace("error_log", "orders")))


def test_temporary_tables_are_not_logging_for_exc_002_but_are_for_log_003():
    for t in ("#log", "##audit_log", "tempdb..#log", "@log"):
        assert fires("TSQL-EXC-002", catch(f"    INSERT INTO {t} (m) VALUES (1);\n")), t
        assert fires("TSQL-LOG-003", proc(f"  INSERT INTO {t} (m) VALUES (@password);\n")), t
