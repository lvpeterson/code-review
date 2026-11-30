"""Shared growth check for the SQL scan tests: a scan of 4x the input must not
take much more than 8x the time (a quadratic scan would take about 16x)."""
from __future__ import annotations

import time
from typing import Callable


def _best_of_two(make_text: Callable[[int], str], scan: Callable[[str], object], n: int) -> float:
    best = float("inf")
    for _ in range(2):
        text = make_text(n)
        t0 = time.process_time()
        scan(text)
        best = min(best, time.process_time() - t0)
    return best


def assert_growth(make_text: Callable[[int], str], scan: Callable[[str], object], *,
                  small: int = 1000, big: int = 4000, slack: float = 0.5,
                  ceiling: float = 10.0) -> None:
    """Scan `make_text(small)` and `make_text(big)` (each timed with
    time.process_time(), the faster of two runs) and assert
    `t_big < 8 * t_small + slack` and `t_big < ceiling`."""
    assert big == 4 * small, "big must be 4 times small"
    t_small = _best_of_two(make_text, scan, small)
    t_big = _best_of_two(make_text, scan, big)
    assert t_big < 8 * t_small + slack, (t_small, t_big)
    assert t_big < ceiling, t_big
