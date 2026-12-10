"""Growth tests for fix round 4: a comment with an unknown operand in the gap after a keyword.
The offsets of those operands are found once per run text (one pass over the text) and searched
with bisect, and the gap is read once per keyword, so these must stay linear: many keywords in
one run text, many statements, and one long gap. A chain is read up to 4,000 characters, so a
run text cannot grow past that; the shapes that fill it repeat the statement n times (and the
shapes that only grow in the number of statements use short ones)."""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import proc, scan_only

# the first word of the keyword of each rule
_FIRST = {"TSQL-PRIV-002": "DROP", "TSQL-PRIV-001": "GRANT", "TSQL-INT-004": "CREATE"}
PIECES = 100          # 100 pieces of about 28 characters: a chain of about 2,800 characters


def _many_keywords(rid):
    """statements that fill a run text with keywords, each followed by a comment that holds an
    unknown operand"""
    word = _FIRST[rid]
    one = "  EXEC(N'x'" + ("\n    + N'" + word + " /* a ' + @p + N' */ '") * PIECES + ");\n"
    return (50, lambda n: one * n)


def _many_statements(rid):
    word = _FIRST[rid]
    return (500, lambda n: (f"  EXEC(N'{word} -- c' + @p);\n" f"  EXEC(N'{word} /* c ' + @p + N' */ x');\n") * n)


def _long_gap(rid):
    """a keyword, then 200 comments in a row, the last one holds the unknown operand"""
    word = _FIRST[rid]
    one = f"  EXEC(N'{word}'" + "\n    + N' /* a */'" * 200 + " + N' /* ' + @p + N' */');\n"
    return (50, lambda n: one * n)


_SHAPES = {}
for _rid in _FIRST:
    _SHAPES[("many keywords, each with a comment that holds an unknown operand", _rid)] = _many_keywords(_rid)
    _SHAPES[("many statements with such a comment", _rid)] = _many_statements(_rid)
    _SHAPES[("one long gap of comments, the last holds the operand", _rid)] = _long_gap(_rid)


def _dense(piece):
    one = "  EXEC(N'x'" + ("\n    + N'" + piece + "'") * PIECES + ");\n"
    return (50, lambda n: one * n)


# the exclusions: the sp_configure guard, the GRANT/DENY/REVOKE excuse and the job step's @subsystem
_SHAPES[("many sp_configure guards in one run text", "TSQL-CMD-001")] = _dense(
    "EXEC sp_configure /* ' + @p + N' */ xp_cmdshell, 1; ")
_SHAPES[("many GRANT excuses in one run text", "TSQL-CMD-001")] = _dense(
    "GRANT /* ' + @p + N' */ EXECUTE ON xp_cmdshell TO u; ")
_SHAPES[("many job steps in one run text", "TSQL-CMD-002")] = _dense(
    "EXEC msdb.dbo.sp_add_jobstep @subsystem = /* ' + @p + N' */ N''TSQL''; ")
_SHAPES[("many statements with a guard", "TSQL-CMD-001")] = (
    500, lambda n: "  EXEC(N'EXEC sp_configure /* ' + @p + N' */ xp_cmdshell, 1');\n" * n)


@pytest.mark.parametrize("shape,rid", sorted(_SHAPES), ids=[f"{r[5:]}-{s[:28]}" for s, r in sorted(_SHAPES)])
def test_comment_gaps_grow_linearly(shape, rid):
    small, make = _SHAPES[(shape, rid)]
    assert_growth(lambda n: proc(make(n)), scan_only(rid), small=small, big=4 * small, slack=0.1)


def test_every_shape_builds_a_hit():
    """The shapes are not empty scans: each one is a hit."""
    for (shape, rid), (small, make) in _SHAPES.items():
        assert scan_only(rid)(proc(make(small))).hits, (shape, rid)
