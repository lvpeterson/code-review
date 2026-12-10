"""Task 8, fix round 3 correction: growth of the two functions that read an unknown operand inside a word, called directly on
long inputs (a chain of a script is read to 4,000 characters, so the scanner itself never gives them this much; the functions
must not depend on that). LIMIT is the ceiling of each run: the correct version takes at most a third of it at the biggest
size, and a quadratic version takes at least three times it (the figures are in the report)."""
from __future__ import annotations

import time

import pytest

from checks.sqlcode.tsql_settings import _glue, loose_match, wild_match
from sql_growth import assert_growth

LIMIT = 1.0
ZERO = chr(0)


def timed(fn):
    best = None
    for _ in range(2):
        t0 = time.process_time()
        fn()
        dt = time.process_time() - t0
        best = dt if best is None else min(best, dt)
    return best


def wild_text(n: int) -> str:
    return "a" + ZERO + ("a" + ZERO) * n + "b"


def wild_target(text: str) -> str:
    return "a" * (len(text)) + "b"


@pytest.mark.parametrize("match", [wild_match, loose_match])
def test_wild_match_grows_linearly_in_the_parts(match):
    assert_growth(wild_text, lambda text: match(text, wild_target(text)), small=10000, big=40000, slack=0.1)
    text = wild_text(40000)
    assert timed(lambda: match(text, wild_target(text))) < LIMIT / 3


def test_wild_match_with_many_parts_that_do_not_fit_is_fast():
    text = "x" + ZERO + ("y" + ZERO) * 200000 + "z"
    assert timed(lambda: wild_match(text, "x" * 100000 + "y" * 100000 + "z")) < LIMIT / 3
    assert timed(lambda: wild_match(text, "xyz")) < LIMIT / 3


def glue_input(n: int):
    """n separate words, each a word, an unknown operand, a word, touching (a group of 3 tokens), then a comma and a word."""
    out = []
    pos = 0
    for _ in range(n):
        out += [("word", "A", pos, pos + 1), ("nul", ZERO, pos + 1, pos + 2), ("word", "B", pos + 2, pos + 3), ("punct", ",", pos + 3, pos + 4), ("word", "C", pos + 4, pos + 5)]
        pos += 6
    return out


def one_group(n: int):
    """one word with n unknown operands in it: 2n tokens that all touch"""
    out = []
    for k in range(n):
        out += [("word", "A", 2 * k, 2 * k + 1), ("nul", ZERO, 2 * k + 1, 2 * k + 2)]
    return out


@pytest.mark.parametrize("make,small", [(glue_input, 15000), (one_group, 15000)], ids=["many groups", "one group"])
def test_glue_grows_linearly(make, small):
    assert_growth(make, _glue, small=small, big=4 * small, slack=0.1)
    data = make(4 * small)
    assert timed(lambda: _glue(data)) < LIMIT / 3
