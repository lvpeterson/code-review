"""Fix round 3: the regexes that read run text must be linear (no exponential or quadratic
backtracking on comments, blanks and unclosed comments after a keyword)."""
from __future__ import annotations

import time

import pytest

from tsql_cases import proc, scan_only

LIMIT = 0.5          # seconds, process time, for a text that took the old regex many seconds


def timed(text, rid):
    t = time.process_time()
    scan_only(rid)(text)
    return time.process_time() - t


# keyword (first part), rule, what completes it
CASES = [
    ("DROP", "TSQL-PRIV-002"), ("TRUNCATE", "TSQL-PRIV-002"), ("ALTER SERVER", "TSQL-PRIV-001"),
    ("GRANT", "TSQL-PRIV-001"), ("CREATE", "TSQL-INT-004"), ("CREATE OR", "TSQL-INT-004"),
    ("CREATE OR ALTER", "TSQL-INT-004"), ("ALTER", "TSQL-INT-004"),
]


@pytest.mark.parametrize("kw,rid", CASES)
def test_many_line_comment_markers_after_the_keyword(kw, rid):
    body = f"  EXEC(N'{kw} " + "-- a " * 14 + "' + @p);\n"
    assert timed(proc(body), rid) < LIMIT


@pytest.mark.parametrize("kw,rid", CASES)
def test_many_statements_with_comment_markers(kw, rid):
    body = (f"  EXEC(N'{kw} " + "-- a " * 12 + "' + @p);\n") * 6
    assert timed(proc(body), rid) < 2 * LIMIT


@pytest.mark.parametrize("kw,rid", CASES[:3] + CASES[4:6])
def test_blanks_and_unclosed_comments_after_many_keywords(kw, rid):
    one = f"{kw} /* " * 200
    assert timed(proc(f"  EXEC(N'{one}' + @p);\n"), rid) < LIMIT
    assert timed(proc(f"  EXEC(N'{kw}" + " " * 3000 + "' + @p);\n"), rid) < LIMIT
    assert timed(proc(f"  EXEC(N'{(kw + ' /* a */ ') * 200}' + @p);\n"), rid) < LIMIT


def test_a_line_comment_between_the_words_of_a_keyword_in_a_comment_still_counts():
    text = proc("  EXEC(N'/* DROP -- c' + CHAR(10) + N' TABLE t */');\n")
    assert [h.confidence for h in scan_only("TSQL-PRIV-002")(text).hits] == ["REVIEW"]


def test_long_blank_runs_around_a_job_step_subsystem_and_a_call():
    sub = "EXEC msdb.dbo.sp_add_jobstep @subsystem =" + " " * 3500 + "!"
    assert timed(proc("  EXEC(N'" + sub + "' + @p);\n"), "TSQL-CMD-002") < 0.1      # the old pattern took 0.16 s here
    call = "EXEC" + " " * 3500 + "xp_cmdshell"
    assert timed(proc("  EXEC(N'" + call + "' + @p);\n"), "TSQL-CMD-001") < LIMIT
    bare = " " * 3500 + "xp_cmdshell"
    assert timed(proc("  DECLARE @s NVARCHAR(MAX) = N'" + bare + "';\n  EXEC dbo.run @s;\n"), "TSQL-CMD-001") < LIMIT
    many = ("EXEC" + " " * 150 + "xp_cmdshell 'x'; ") * 20
    assert timed(proc("  EXEC(N'" + many.replace("'", "''") + "' + @p);\n"), "TSQL-CMD-001") < LIMIT
