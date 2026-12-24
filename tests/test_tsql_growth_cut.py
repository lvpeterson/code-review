"""Task 5 fix round 5: growth tests for the chain that the 4,000-character limit cuts.

A scan of 4x the input must not take much more than 8x the time (assert_growth). The new code is
(1) the unknown piece at the end of every cut chain, (2) the partial hit for a keyword that crosses
a cut (the words before an unknown piece, read back from it), (3) the group of literals that starts
after a cut, and (4) the table of CREATE and ALTER positions that INT-004 reads with `bisect` for
the part of a cut chain that is not read. A quadratic version (a scan of the rest of the file for
each cut chain, a scan of the whole text for each unread operand) fails these: the timings of the
deliberately slow versions are in the task report. Every statement is under 20,000 characters (a
longer line is not scanned)."""
from __future__ import annotations

from sql_growth import assert_growth
from tsql_cases import proc, scan_only

BLANKS = " " * 4100


def scan(rid):
    one = scan_only(rid)

    def run(text):
        out = one(text)
        assert out.hits, "the scan must find something, or the shape is not what it should be"
        return out
    return run


def test_many_cut_chains():
    # each chain is cut; the keyword is before the cut, with an unknown piece after it
    assert_growth(lambda n: "".join(proc(f"  EXEC(N'DROP TABLE t' + N'{BLANKS}' + @p);\n") for _ in range(n)),
                  scan("TSQL-PRIV-002"), small=50, big=200, slack=0.1)


def test_many_keywords_after_a_cut():
    # the keyword is wholly after the cut: read from its own group of literals
    assert_growth(lambda n: "".join(proc(f"  EXEC(N'{BLANKS}' + (N'DR') + (N'OP TABLE t'));\n") for _ in range(n)),
                  scan("TSQL-PRIV-002"), small=50, big=200, slack=0.1)


def test_many_triggers_that_cross_a_cut():
    # the keyword starts before the cut and ends after it
    assert_growth(lambda n: "".join(proc(f"  EXEC(N'{' ' * 3990}DR' + N'OP TABLE t');\n") for _ in range(n)),
                  scan("TSQL-PRIV-002"), small=50, big=200, slack=0.1)


def test_many_triggers_that_cross_a_cut_in_one_module():
    assert_growth(lambda n: proc("".join(f"  EXEC(N'{' ' * 3990}GRANT' + N' CONTROL TO u' + @p);\n" for _ in range(n))),
                  scan("TSQL-PRIV-001"), small=50, big=200, slack=0.1)


def test_many_unread_operands_in_each_chain():
    # operands nested deeper than the limit are text that was not read: each is a point where a keyword
    # can end, and the words are read back from every one of them
    nest = "CONCAT(" * 12 + "N'x'" + ")" * 12
    chain = " + ".join([f"N'AL'"] + [nest] * 30)
    assert_growth(lambda n: "".join(proc(f"  EXEC({chain});\n") for _ in range(n)),
                  scan("TSQL-PRIV-001"), small=50, big=200, slack=0.1)


def test_many_create_and_alter_positions_after_cuts():
    # INT-004 asks, for each cut and tainted chain, whether CREATE or ALTER is written after the cut: one
    # table per file and a bisect. The chains have none after their cut; the file has many elsewhere
    def make(n):
        cut = "".join(proc(f"  EXEC(N'{BLANKS}' + @p + N'SELECT 1');\n") for _ in range(n))
        many = "".join(f"PRINT N'CREATE or ALTER {i}';\n" for i in range(n * 20))
        return cut + many + proc("  EXEC(N'CREATE PROC p AS SELECT 1' + @p);\n")
    assert_growth(make, scan("TSQL-INT-004"), small=50, big=200, slack=0.1)


def test_many_create_and_alter_positions_inside_the_cut_part():
    def make(n):
        return "".join(proc(f"  EXEC(N'{BLANKS}' + @p + N'CREATE PROC p AS SELECT 1' + N'ALTER ');\n") for _ in range(n))
    assert_growth(make, scan("TSQL-INT-004"), small=50, big=200, slack=0.1)
