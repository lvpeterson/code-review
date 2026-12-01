"""Task 8: growth tests for the server settings and auditing rules (TSQL-CFG-001..003, TSQL-LOG-001..002), in code and in
executed text, and the timing of hostile input for each new regex and keyword. The cryptography rules are in
test_tsql_growth_crypto.py and the shapes of both are in tsql_settings_shapes.py (every shape names the table or the
lookup it guards).

A scan of 4x the input must not take much more than 8x the time (assert_growth, which counts the smaller run as at
least 0.032 s and adds `slack`). The sizes are chosen so that the bigger run takes about 0.2 s or more."""
from __future__ import annotations

import pytest

from sql_growth import assert_growth
from tsql_cases import proc, scan_only
from tsql_settings_shapes import KEYWORD_TEXTS, LIMIT, SCALE, SHAPES, timed

RULES = ("TSQL-CFG-001", "TSQL-CFG-002", "TSQL-CFG-003", "TSQL-LOG-001", "TSQL-LOG-002")
MINE = sorted(n for n, (r, _m, _s) in SHAPES.items() if r in RULES)
KEYWORDS = sorted(r for r in KEYWORD_TEXTS if r in RULES)


@pytest.mark.parametrize("name", MINE)
def test_shape_grows_linearly(name):
    rid, make, small = SHAPES[name]
    small *= SCALE.get(name, 1)
    assert_growth(make, scan_only(rid), small=small, big=4 * small, slack=0.1)


def test_every_rule_has_shapes_in_code_and_in_executed_text():
    for rid in RULES:
        names = [n for n, (r, _m, _s) in SHAPES.items() if r == rid]
        assert any("executed" in n or "run text" in n for n in names), rid
        assert any("executed" not in n and "run text" not in n for n in names), rid
        assert len(names) >= 3, rid


# -- hostile input for each new regex and keyword: one text, a small time ---------------------------------------------
@pytest.mark.parametrize("rid", KEYWORDS)
def test_the_rules_own_keyword_repeated_with_comment_markers_blanks_and_quotes(rid):
    kw = KEYWORD_TEXTS[rid]
    texts = [
        (kw + " -- a ") * 3000,                                    # many line comment markers after the keyword
        (kw + " /* ") * 3000,                                      # many unclosed comments
        (kw + " /* a */ ") * 3000,
        kw + " " * 19000,                                          # a long blank run after the keyword
        (kw + " '") * 3000,                                        # many open literals
        "EXEC(N'" + (kw.replace(" ", "''' + N'' ") + " ") * 500 + "' + @p);",     # a keyword split at every blank
        "EXEC(N'" + (kw + " -- a ") * 800 + "' + @p);",
        "EXEC(N'" + kw + " " * 3500 + "' + @p);",
    ]
    for text in texts:
        assert timed(rid, proc("  " + text.replace("\n", " ")[:19000] + "\n")) < LIMIT, (rid, text[:40])


@pytest.mark.parametrize("rid", KEYWORDS)
def test_the_rules_own_keyword_repeated_in_one_statement_over_many_lines(rid):
    kw = KEYWORD_TEXTS[rid]
    for sep in ("\n", " -- c\n", " /* c */\n", " (\n", " ,\n", " '\n"):
        text = "SELECT\n" + (kw + sep) * 4000
        assert timed(rid, text) < 2 * LIMIT, (rid, sep)


@pytest.mark.parametrize("rid", KEYWORDS)
def test_unclosed_brackets_and_quotes_after_the_keyword_are_cheap(rid):
    """`[` and `"` that nothing closes: the tokens of a statement look for a closer up to 128 characters only."""
    kw = KEYWORD_TEXTS[rid]
    for opener in ("[", '"', "[[", "['"):
        text = (kw + " " + opener * 4000 + "\n") * 6
        assert timed(rid, text) < LIMIT, (rid, opener)
        text = kw + " " + (opener + " x ") * 4000
        assert timed(rid, text[:19000]) < LIMIT, (rid, opener)


HUNDREDS = [n for n in MINE if "hundreds of operands" in n]


@pytest.mark.parametrize("name", HUNDREDS)
def test_a_word_or_name_with_hundreds_of_operands_costs_little_when_repeated(name):
    """A chain is read to 4,000 characters, so a run text holds about 350 operands at most. The growth test above counts the
    repetitions; this one holds the cost of each run text (a version that did work for each pair of operands of a name
    takes about 3 times as long as this one; the ceiling is 2x what it takes)."""
    rid, make, _small = SHAPES[name]
    text = make(100)
    best = min(timed(rid, text) for _ in range(3))
    assert best < 1.0, (name, best)
