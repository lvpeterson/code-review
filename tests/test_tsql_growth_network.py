"""Task 10: timing of hostile input for the network, mail, data exposure and external response rules.

The new regexes are linear: the triggers are the `split_word` patterns of the earlier rules (a fixed word, with at most 3 x 120
characters between two letters, no nested quantifier); `_CONSUME_VALIDATOR_RE` starts after a character that is not a word
character and has one optional schema (a bracketed name or a word of at most 128 characters, then a dot) and a name that starts with
VALIDATE_ or IS_VALID, so a position can give back at most 128 characters; `_TEXT_PROGID` is one blank run, one quote and at most
120 characters, run on at most 160 characters; `select_star` skips blanks by hand and reads at most four names and 200 characters
of a TOP( ). The ProgID table and the unit lookups are made once for each file and asked with `bisect`.

Time is counted with assert_growth (4x input, 8x time; the smaller run counts at least 0.032 s). The sizes are chosen so that
the bigger run of a linear scan takes about 0.1 to 0.5 s: a version that scanned the unit, the statement or the file for each hit would
take about 16 times the smaller run, which is above 8 * 0.032 + 0.1 s = 0.356 s (the report has the timings of one such version).
"""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import proc, scan_only

CALL = "  EXEC sp_invoke_external_rest_endpoint @url = N'https://x.example.com', @response = @r OUTPUT;\n"
D = "  DECLARE @r NVARCHAR(MAX);\n"


def _per_call(n: int) -> str:
    return proc("".join(f"  DECLARE @r{i} NVARCHAR(MAX);\n" for i in range(n))
                + "".join(CALL.replace("@r ", f"@r{i} ") for i in range(n))
                + "".join(f"  INSERT INTO t VALUES (@r{i});\n" for i in range(n)))


# (rule, shape): (text for n, small, big)
SHAPES = {
    ("TSQL-CONSUME-001", "brief: n calls then n inserts, one variable"):
        (lambda n: proc(D + CALL * n + "  INSERT INTO t VALUES (@r);\n" * n), 1000, 4000),
    ("TSQL-CONSUME-001", "brief: n calls then n inserts, a variable for each call"): (_per_call, 1000, 4000),
    ("TSQL-CONSUME-001", "one call, many guards"):
        (lambda n: proc(D + CALL + "  IF ISJSON(@r) = 1 PRINT 1;\n" * n + "  INSERT INTO t VALUES (@r);\n"), 4000, 16000),
    ("TSQL-CONSUME-001", "one call, many validators in one sink"):
        (lambda n: proc(D + CALL + "  INSERT INTO t VALUES (" + ", ".join(["TRY_CAST(@r AS INT)"] * n) + ");\n"), 500, 2000),
    ("TSQL-CONSUME-001", "one call, many uses in one sink"):
        (lambda n: proc(D + CALL + "  INSERT INTO t VALUES (\n" + ",\n".join(["@r"] * n) + ");\n"), 2000, 8000),
    ("TSQL-CONSUME-001", "one call, many CTE uses before the sink"):
        (lambda n: proc(D + CALL + "  WITH " + ",\n".join(f"c{i} AS (SELECT v FROM OPENJSON(@r) WITH (v INT))" for i in range(n))
                        + "\n  INSERT INTO t SELECT v FROM c0;\n"), 2000, 8000),
    ("TSQL-CONSUME-001", "many CTE statements, one sink each"):
        (lambda n: proc(D + CALL + "  ;WITH c AS (SELECT v FROM OPENJSON(@r) WITH (v INT)) INSERT INTO t SELECT v FROM c;\n" * n),
         1000, 4000),
    ("TSQL-CONSUME-001", "many calls, no sink"):
        (lambda n: proc(D + CALL * n + "  SELECT @r;\n" * n), 1000, 4000),
    ("TSQL-CONSUME-001", "validator words, brackets and dots"):
        (lambda n: proc(D + CALL + ("  IF dbo.[VALIDATE_x](@r) = 1 PRINT [VALIDATE_ a.b.VALIDATE_ [[[ VALIDATE_;\n") * n
                        + "  INSERT INTO t VALUES (@r);\n"), 1000, 4000),
    ("TSQL-NET-001", "many sp_OAMethod after one sp_OACreate"):
        (lambda n: proc("  EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT;\n" + "  EXEC sp_OAMethod @o, 'send';\n" * n), 2000, 8000),
    ("TSQL-NET-001", "many sp_OACreate and sp_OAMethod"):
        (lambda n: proc("  EXEC sp_OACreate 'MSXML2.XMLHTTP', @o OUT;\n  EXEC sp_OAMethod @o, 'send';\n" * n), 1000, 4000),
    ("TSQL-NET-001", "many sp_OAMethod without sp_OACreate"):
        (lambda n: proc("  EXEC sp_OAMethod @o, 'send';\n" * n), 2000, 8000),
    ("TSQL-NET-001", "sp_OACreate names in text"):
        (lambda n: proc("  EXEC('EXEC sp_OACreate ''MSXML2.XMLHTTP'', @o OUT');\n" * n + "  EXEC sp_OAMethod @o, 'send';\n"), 1000, 4000),
    ("TSQL-NET-001", "many REST calls"):
        (lambda n: proc("  EXEC sp_invoke_external_rest_endpoint @url = N'x', @response = @r OUTPUT;\n" * n), 2000, 8000),
    ("TSQL-NET-001", "repeated names"):
        (lambda n: proc("  EXEC sp_OAMethod sp_OAMethod sp_OAMethod sp_OAMethod, 'send';\n" * n), 1000, 4000),
    ("TSQL-NET-002", "many OPENROWSET"):
        (lambda n: proc("  SELECT a FROM OPENROWSET('MSOLEDBSQL', 'x', 'SELECT 1') AS r;\n" * n), 2000, 8000),
    ("TSQL-NET-002", "OPENQUERY in text with input"):
        (lambda n: proc("  EXEC('SELECT a FROM OPENQUERY(srv, ''' + @p + ''')');\n" * n), 1000, 4000),
    ("TSQL-NET-002", "OPENQUERY in code"):
        (lambda n: proc("  SELECT a FROM OPENQUERY(srv, 'SELECT 1');\n" * n), 2000, 8000),
    ("TSQL-NET-002", "OPENQUERY in text of one variable"):
        (lambda n: proc("  DECLARE @s NVARCHAR(MAX) = N'SELECT a FROM OPENQUERY(srv, x)' + @p;\n" * n + "  EXEC(@s);\n"), 1000, 4000),
    ("TSQL-NET-002", "many OPENDATASOURCE"):
        (lambda n: proc("  SELECT a FROM OPENDATASOURCE('p', 'x').db.dbo.t;\n" * n), 2000, 8000),
    ("TSQL-NET-002", "the names without a call"):
        (lambda n: proc("  SELECT OPENROWSET OPENQUERY OPENDATASOURCE\n" * n), 2000, 8000),
    ("TSQL-NET-003", "many BULK INSERT"):
        (lambda n: proc("  BULK INSERT t FROM 'x';\n" * n), 2000, 8000),
    ("TSQL-NET-003", "many xp_dirtree"):
        (lambda n: proc("  EXEC master.sys.xp_dirtree @p;\n" * n), 2000, 8000),
    ("TSQL-NET-003", "many OPENROWSET(BULK"):
        (lambda n: proc("  SELECT a FROM OPENROWSET(BULK 'x', SINGLE_CLOB) AS r;\n" * n), 2000, 8000),
    ("TSQL-NET-003", "the word BULK alone"):
        (lambda n: proc("  SELECT bulk BULK bulk\n" * n), 2000, 8000),
    ("TSQL-XSS-001", "many calls, one body variable"):
        (lambda n: proc("  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n" + "  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = 'HTML';\n" * n),
         1000, 4000),
    ("TSQL-XSS-001", "many calls, a variable for each"):
        (lambda n: proc("  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n" * n + "  EXEC msdb.dbo.sp_send_dbmail @body = @h, @body_format = 'HTML';\n" * n),
         500, 2000),
    ("TSQL-XSS-001", "many positional calls"):
        (lambda n: proc("  EXEC msdb.dbo.sp_send_dbmail 'p', 'a', NULL, NULL, 's', @h, 'HTML';\n" * n), 1000, 4000),
    ("TSQL-DATA-001", "many SELECT *"):
        (lambda n: proc("  SELECT * FROM t;\n" * n), 4000, 16000),
    ("TSQL-DATA-001", "many EXISTS (SELECT *"):
        (lambda n: proc("  IF EXISTS (SELECT * FROM t) PRINT 1;\n" * n), 2000, 8000),
    ("TSQL-DATA-001", "the word SELECT alone"):
        (lambda n: proc("  SELECT SELECT SELECT SELECT SELECT\n" * n), 2000, 8000),
    ("TSQL-DATA-001", "many SELECT on one line"):
        (lambda n: proc("  " + "SELECT * FROM t; " * n + "\n"), 250, 1000),
    ("TSQL-DATA-001", "long blank runs and qualifiers after SELECT"):
        (lambda n: proc(("  SELECT" + " " * 40 + "a." * 20 + "b\n") * n), 500, 2000),
    ("TSQL-DATA-001", "many select lists with a wildcard at the end"):
        (lambda n: proc("  SELECT a, b, c, d, e, f, g, h, * FROM t;\n" * n), 2000, 8000),
    ("TSQL-DATA-001", "many select lists with no FROM (the walk stops at 400 tokens)"):
        (lambda n: proc("  SELECT a, b, c, d, e, f, g, h\n" * n), 1000, 4000),
    ("TSQL-DATA-001", "many multiplications and counts in a list"):
        (lambda n: proc("  SELECT a * 2, COUNT(*), (b * c), f(x, y) * 2 FROM t;\n" * n), 2000, 8000),
    ("TSQL-DATA-002", "many names"):
        (lambda n: proc("  SELECT ssn, dob, cvv FROM t;\n" * n), 2000, 8000),
}


@pytest.mark.parametrize("rid,shape", sorted(SHAPES))
def test_shape_grows_linearly(rid, shape):
    make, small, big = SHAPES[(rid, shape)]
    assert_growth(make, scan_only(rid), small=small, big=big, slack=0.1)


@pytest.mark.parametrize("rid,make", [
    ("TSQL-DATA-001", lambda n: proc("  SELECT" + " " * n + "a FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT TOP " + "(" * n + "1" + ")" * n + " * FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT " + "a." * n + "* FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT " + "a, " * n + "b FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT " + "(a), " * (n // 2) + "b FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT " + "(" * n + "a" + ")" * n + ", b FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  SELECT a," + " " * n + "b FROM t;\n")),
    ("TSQL-DATA-001", lambda n: proc("  IF EXISTS " + "(" * n + "SELECT * FROM t" + ")" * n + " PRINT 1;\n")),
    ("TSQL-NET-001", lambda n: proc("  EXEC sp_OACreate" + " " * n + "'MSXML2.XMLHTTP', @o OUT;\n  EXEC sp_OAMethod @o, 'send';\n")),
    ("TSQL-NET-002", lambda n: proc("  SELECT a FROM OPENROWSET(" + " " * n + "BULK 'x', SINGLE_CLOB) AS r;\n")),
    ("TSQL-NET-003", lambda n: proc("  BULK" + " " * n + "INSERT t FROM 'x';\n")),
    ("TSQL-CONSUME-001", lambda n: proc(D + CALL.replace("@response = @r", "@response" + " " * n + "= " + " " * n + "@r")
                                       + "  INSERT INTO t VALUES (@r);\n")),
    ("TSQL-CONSUME-001", lambda n: proc(D + CALL + "  IF " + "VALIDATE_" * n + "(@r) = 1 PRINT 1;\n  INSERT INTO t VALUES (@r);\n")),
    ("TSQL-CONSUME-001", lambda n: proc(D + CALL + "  IF " + "[" * n + "(@r) = 1 PRINT 1;\n  INSERT INTO t VALUES (@r);\n")),
    ("TSQL-CONSUME-001", lambda n: proc(D + CALL + "  IF " + "a." * n + "VALIDATE_X(@r) = 1 PRINT 1;\n  INSERT INTO t VALUES (@r);\n")),
])
def test_one_long_line_of_blanks_nesting_or_names_is_fast(rid, make):
    """One line of up to 19,000 characters (a line over 20,000 is not scanned) takes well under a second."""
    import time
    for n in (1000, 2000):
        text = make(n)
        assert max(len(line) for line in text.splitlines()) <= 19000
        t0 = time.process_time()
        scan_only(rid)(text)
        assert time.process_time() - t0 < 0.5
