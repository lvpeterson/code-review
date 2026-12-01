"""Task 6: growth tests for the error-handling rules (TSQL-EXC-001..004) and TSQL-LOG-003.

A scan of 4x the input must not take much more than 8x the time (assert_growth, which counts
the smaller run as at least 0.032 s and adds `slack`). Every shape names the table or lookup
it guards; a version that scans a body, a statement, a unit or the file per hit (the slow
versions are timed in the task report) fails them. Lines stay under 20,000 characters (a longer
line is not scanned), so a long statement is written over many lines."""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import catch, proc, scan_only


def scan(rid):
    one = scan_only(rid)

    def run(text):
        out = one(text)
        assert out.hits, "the scan must find something, or the shape is not what it should be"
        return out
    return run


def scan_any(rid):
    return scan_only(rid)


def tproc(body):
    return f"CREATE PROC p AS\nBEGIN\n{body}END\nGO\n"


# -- CATCH blocks ------------------------------------------------------------------------------
def nested_catch(n):
    """n CATCH blocks, each inside the body of the one before; none has a THROW of its own, the
    innermost has one"""
    body = "    THROW;\n"
    for _ in range(n):
        body = "    BEGIN TRY SELECT 1 END TRY\n    BEGIN CATCH\n" + body + "    END CATCH\n"
    return catch(body)


def test_nested_catch_blocks_exc_002():
    assert_growth(nested_catch, scan("TSQL-EXC-002"), small=1750, big=7000, slack=0.1)


def test_nested_catch_blocks_exc_001():
    # every block holds only the block inside it (never empty): the table is read for all of them
    assert_growth(nested_catch, scan_any("TSQL-EXC-001"), small=1750, big=7000, slack=0.1)


def test_nested_catch_blocks_with_a_throw_in_each():
    def make(n):
        body = "    THROW;\n"
        for _ in range(n):
            body = "    BEGIN TRY SELECT 1 END TRY\n    BEGIN CATCH\n    THROW;\n" + body + "    END CATCH\n"
        return catch(body)
    assert_growth(make, scan_any("TSQL-EXC-002"), small=1750, big=7000, slack=0.1)


def test_many_catch_blocks_in_one_unit():
    def make(n):
        return "CREATE PROC p AS\nBEGIN\n" + "  BEGIN TRY SELECT 1 END TRY\n  BEGIN CATCH\n    ROLLBACK;\n  END CATCH\n" * n + "END\nGO\n"
    assert_growth(make, scan("TSQL-EXC-002"), small=1700, big=6800, slack=0.1)


def test_many_catch_blocks_with_a_long_body_each():
    def make(n):
        body = "".join(f"    SET @a{i} = {i};\n" for i in range(20))
        return "CREATE PROC p AS\nBEGIN\n" + f"  BEGIN TRY SELECT 1 END TRY\n  BEGIN CATCH\n{body}  END CATCH\n" * n + "END\nGO\n"
    assert_growth(make, scan("TSQL-EXC-002"), small=220, big=880, slack=0.1)


def test_one_catch_with_a_long_body():
    # the sweep reads every token of the body once, however long
    def make(n):
        return catch("    ROLLBACK;\n" + "    SET @a = 1;\n    PRINT 'x';\n    SELECT NULL;\n" * n)
    assert_growth(make, scan("TSQL-EXC-002"), small=2000, big=8000, slack=0.1)


def test_one_catch_with_many_unreachable_throws():
    def make(n):
        return catch("    RETURN;\n" + "    THROW;\n    RAISERROR('x', 16, 1);\n    EXEC dbo.usp_LogError;\n" * n)
    assert_growth(make, scan("TSQL-EXC-002"), small=1700, big=6800, slack=0.1)


def test_many_raiserror_and_exec_in_a_catch():
    def make(n):
        return catch("    RAISERROR('x', 10, 1);\n    EXEC dbo.catalog_sync @a = 1;\n    INSERT INTO t VALUES (1);\n" * n)
    assert_growth(make, scan("TSQL-EXC-002"), small=1000, big=4000, slack=0.1)


def test_many_unclosed_raiserror_parentheses():
    # an unclosed RAISERROR( reads to the end of its own statement only
    def make(n):
        return catch("    RAISERROR('x', 16\n" * n)
    assert_growth(make, scan("TSQL-EXC-002"), small=3600, big=14400, slack=0.1)


def test_many_end_catch_words_on_one_line_are_cheap():
    def make(n):
        return catch("    ROLLBACK;\n") + ("SELECT " + "1 AS catch, " * 150 + "1;\n") * n
    assert_growth(make, scan("TSQL-EXC-002"), small=60, big=240, slack=0.1)


def test_unclosed_catch_blocks_without_go():
    def make(n):
        return "BEGIN TRY SELECT 1 END TRY\nBEGIN CATCH\n  ROLLBACK;\n" * n
    assert_growth(make, scan("TSQL-EXC-002"), small=2400, big=9600, slack=0.1)


# -- ERROR_MESSAGE() ---------------------------------------------------------------------------
def test_many_error_calls_in_one_select_list():
    def make(n):
        return catch("    SELECT\n" + ",\n".join(f"      ERROR_MESSAGE() AS c{i}" for i in range(n)) + ";\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=5000, big=20000, slack=0.1)


def test_many_error_calls_none_returned_in_one_statement():
    # every call is a candidate that is rejected; the statement is read once
    def make(n):
        return catch("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = ERROR_MESSAGE()" + "".join(
            f" + ERROR_PROCEDURE()\n      + ERROR_MESSAGE()" for _ in range(n)) + ";\n    SELECT ERROR_LINE();\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=3500, big=14000, slack=0.1)


def test_error_calls_in_nested_wrappers():
    # a call at every depth: the verdict of a frame is made when it opens, not by walking the frames
    def make(n):
        return catch("    SELECT " + "CONCAT(ERROR_MESSAGE(),\n      " * n + "'x'" + ")" * n + ";\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=4500, big=18000, slack=0.1)


def test_error_calls_in_nested_wrappers_all_rejected():
    def make(n):
        return catch("    DECLARE @m NVARCHAR(4000);\n    SELECT @m = " + "CONCAT(ERROR_MESSAGE(),\n      " * n + "'x'" + ")" * n
                     + ";\n    SELECT ERROR_LINE();\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=3500, big=14000, slack=0.1)


def test_error_calls_in_nested_case_and_subqueries():
    def make(n):
        return catch("    SELECT " + "CASE WHEN ERROR_NUMBER() = 1 THEN ERROR_MESSAGE() ELSE (SELECT\n      " * n
                     + "'x'" + ") END" * n + ";\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=2700, big=10800, slack=0.1)


def test_many_statements_with_error_calls():
    def make(n):
        return catch("    PRINT ERROR_MESSAGE();\n    SELECT @m = ERROR_LINE();\n    SELECT ERROR_PROCEDURE() AS p;\n" * n)
    assert_growth(make, scan("TSQL-EXC-003"), small=1000, big=4000, slack=0.1)


def test_many_modules_with_out_parameters():
    def make(n):
        return "".join(f"CREATE PROC p{i} @e NVARCHAR(100) OUTPUT AS\nBEGIN\n  SET @e = ERROR_MESSAGE();\nEND\nGO\n"
                       for i in range(n))
    assert_growth(make, scan("TSQL-EXC-003"), small=1000, big=4000, slack=0.1)


def test_one_module_with_many_parameters_and_assignments():
    def make(n):
        params = ",\n  ".join(f"@p{i} NVARCHAR(10) = NULL OUTPUT" for i in range(n))
        body = "".join(f"  SET @p{i} = ERROR_MESSAGE();\n" for i in range(n))
        return f"CREATE PROC p\n  {params}\nAS\nBEGIN\n{body}END\nGO\n"
    assert_growth(make, scan("TSQL-EXC-003"), small=1600, big=6400, slack=0.1)


def test_many_local_assignments_in_a_unit_with_out_parameters():
    def make(n):
        return ("CREATE PROC p @e NVARCHAR(100) OUTPUT AS\nBEGIN\n  DECLARE @m NVARCHAR(100);\n"
                + "  SET @m = ERROR_MESSAGE();\n" * n + "  PRINT ERROR_LINE();\nEND\nGO\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=3000, big=12000, slack=0.1)


def test_many_error_calls_on_one_line_are_cheap():
    def make(n):
        return catch(("    SELECT @m = ERROR_MESSAGE()" + "; SELECT @m = ERROR_LINE()" * 150 + ";\n") * n
                     + "    PRINT ERROR_LINE();\n")
    assert_growth(make, scan("TSQL-EXC-003"), small=25, big=100, slack=0.1)


# -- BEGIN TRAN ------------------------------------------------------------------------------------
def test_many_begin_tran_in_one_unit():
    assert_growth(lambda n: tproc("  BEGIN TRAN;\n  UPDATE t SET a = 1;\n  COMMIT;\n" * n),
                  scan("TSQL-EXC-004"), small=2500, big=10000, slack=0.1)


def test_many_begin_tran_and_xact_abort_settings_in_one_unit():
    # each BEGIN TRAN asks for the last SET XACT_ABORT before it in its unit: a bisect
    assert_growth(lambda n: tproc("  SET XACT_ABORT OFF;\n  BEGIN TRAN;\n  COMMIT;\n  SET XACT_ABORT ON;\n" * n
                                  + "  BEGIN TRAN;\n  COMMIT;\n  SET XACT_ABORT OFF;\n  BEGIN TRAN;\n"),
                  scan("TSQL-EXC-004"), small=2000, big=8000, slack=0.1)


def test_many_units_with_a_begin_tran_each():
    def make(n):
        return "".join(f"CREATE PROC p{i} AS\nBEGIN\n  BEGIN TRAN;\n  COMMIT;\nEND\nGO\n" for i in range(n))
    assert_growth(make, scan("TSQL-EXC-004"), small=2000, big=8000, slack=0.1)


def test_many_units_each_with_try_and_a_begin_tran_hit_elsewhere():
    def make(n):
        safe = "".join(f"CREATE PROC s{i} AS\nBEGIN\n  BEGIN TRY BEGIN TRAN; COMMIT; END TRY BEGIN CATCH THROW; END CATCH\nEND\nGO\n"
                       for i in range(n))
        return safe + tproc("  BEGIN TRAN;\n  COMMIT;\n")
    assert_growth(make, scan("TSQL-EXC-004"), small=1000, big=4000, slack=0.1)


def test_many_tran_words_that_are_not_begin_tran():
    def make(n):
        return tproc("  COMMIT TRAN; ROLLBACK TRANSACTION; SAVE TRAN s;\n" * n + "  BEGIN TRAN;\n")
    assert_growth(make, scan("TSQL-EXC-004"), small=3600, big=14400, slack=0.1)


def test_many_tran_words_on_one_line_are_cheap():
    def make(n):
        return tproc("  " + "COMMIT TRAN; " * 150 + "BEGIN TRAN;\n" * 1 + ("  " + "COMMIT TRAN; " * 150 + "\n") * n)
    assert_growth(make, scan("TSQL-EXC-004"), small=60, big=240, slack=0.1)


def test_a_huge_unit_that_cannot_be_read():
    # a module that never closes: every BEGIN TRAN is kept without looking in the unit
    assert_growth(lambda n: "CREATE PROC p AS\nBEGIN\n  SET XACT_ABORT ON;\n" + "  BEGIN TRAN;\n  COMMIT;\n" * n + "GO\n",
                  scan("TSQL-EXC-004"), small=6000, big=24000, slack=0.1)


# -- secrets in the output -----------------------------------------------------------------------------
def test_one_insert_with_many_value_rows_and_secrets():
    def make(n):
        return proc("  INSERT INTO app_log (a, b)\n  VALUES\n" + ",\n".join(f"    ({i}, @token)" for i in range(n)) + ";\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=6000, big=24000, slack=0.1)


def test_one_print_with_many_operands():
    def make(n):
        return proc("  PRINT 'a'" + "".join(" +\n    @x + @y" for _ in range(n)) + " + @password;\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=14000, big=56000, slack=0.1)


def test_many_statements_that_are_not_output():
    # a file with many secret-named tokens that are in no output, and many output statements without one
    def make(n):
        return proc("  SELECT @password, @token;\n  PRINT @x;\n  INSERT INTO app_log (m) VALUES (@x);\n" * n
                    + "  PRINT @password;\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=2000, big=8000, slack=0.1)


def test_many_secrets_in_where_clauses_of_log_inserts():
    def make(n):
        return proc("  INSERT INTO audit_log (m) SELECT x FROM t WHERE a = @token AND b = @password;\n" * n
                    + "  INSERT INTO audit_log (m) SELECT @secret;\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=1700, big=6800, slack=0.1)


def test_many_print_statements_with_secrets():
    assert_growth(lambda n: proc("  PRINT 'pw ' + @password;\n  RAISERROR('x %s', 16, 1, @token);\n  THROW 50000, @secret, 1;\n" * n),
                  scan("TSQL-LOG-003"), small=1000, big=4000, slack=0.1)


def test_secret_in_nested_wrappers():
    def make(n):
        return proc("  PRINT " + "CONCAT(@password,\n    " * n + "'x'" + ")" * n + ";\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=7000, big=28000, slack=0.1)


def test_secret_in_nested_wrappers_rejected():
    def make(n):
        return proc("  PRINT " + "CONCAT(LEN(@password),\n    " * n + "'x'" + ")" * n + ";\n  PRINT @password;\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=4500, big=18000, slack=0.1)


def test_many_secrets_in_one_select_list_of_an_insert():
    def make(n):
        return proc("  INSERT INTO audit_log (m)\n  SELECT\n" + ",\n".join(f"    @token + @x{i}" for i in range(n)) + ";\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=9000, big=36000, slack=0.1)


def test_many_secret_words_on_one_line_are_cheap():
    def make(n):
        return proc(("  PRINT @x; " + "PRINT @password_hash; " * 150 + "\n") * n + "  PRINT @token;\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=60, big=240, slack=0.1)


def test_many_insert_statements_into_other_tables():
    def make(n):
        return proc("  INSERT INTO user_logins (m) VALUES (@token);\n" * n + "  INSERT INTO audit_log (m) VALUES (@token);\n")
    assert_growth(make, scan("TSQL-LOG-003"), small=3600, big=14400, slack=0.1)


# -- all five rules together on a file made of all of the above ----------------------------------------
def test_all_new_rules_together():
    from checks.sqlcode import engine, tsql_rules
    from checks.sqlcode.tsql_dialect import TSQL
    import tempfile
    from pathlib import Path
    rules = [r for r in tsql_rules.RULES if r.id.startswith(("TSQL-EXC-", "TSQL-LOG-003"))]
    assert len(rules) == 5

    def run(text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.sql"
            p.write_text(text, encoding="utf-8")
            return engine.scan_files([p], rules, TSQL, tsql_rules.build_facts)

    block = (catch("    SELECT ERROR_MESSAGE();\n    ROLLBACK;\n    PRINT @password;\n")
             + tproc("  BEGIN TRAN;\n  INSERT INTO app_log VALUES (@token);\n  COMMIT;\n"))
    assert_growth(lambda n: block * n, run, small=300, big=1200, slack=0.1)
