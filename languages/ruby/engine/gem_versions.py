"""RubyGems version order and requirements (`Gem::Version` / `Gem::Requirement` as far as the dependency rules need).

A version is `(release, prerelease)`: tuples of segments without trailing zeros. A requirement string may hold
several clauses separated by commas; all must hold. Anything unreadable is None, never a guess.
"""
from __future__ import annotations

import re

_MAX = 100                                  # longer text is not a version (int() of a huge number raises)
_VERSION = re.compile(r"\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z\-]+(?:\.[0-9A-Za-z\-]+)*)?")
_CLAUSE = re.compile(r"\s*(~>|>=|<=|!=|=|>|<)?\s*([0-9A-Za-z.\-]+)\s*")

Version = tuple[tuple, tuple]


def split_platform(text: str) -> tuple[str, str]:
    """A lockfile spec version `1.15.4-x86_64-linux` -> (version, platform)."""
    version, _, platform = text.partition("-")
    return version, platform


def parse(text: str) -> Version | None:
    text = text.strip()
    if len(text) > _MAX or not _VERSION.fullmatch(text):
        return None
    parts = [int(p) if p.isdigit() else p for p in re.findall(r"\d+|[A-Za-z]+", text.replace("-", ".pre."))]
    cut = next((i for i, p in enumerate(parts) if isinstance(p, str)), len(parts))
    return _trim(parts[:cut]), _trim(parts[cut:])


def _trim(parts: list) -> tuple:
    while parts and parts[-1] == 0:
        parts = parts[:-1]
    return tuple(parts)


def cmp(a: Version, b: Version) -> int:
    x, y = a[0] + a[1], b[0] + b[1]
    for i in range(max(len(x), len(y))):
        p, q = x[i] if i < len(x) else 0, y[i] if i < len(y) else 0
        if p == q:
            continue
        if isinstance(p, str) != isinstance(q, str):
            return -1 if isinstance(p, str) else 1
        return -1 if p < q else 1
    return 0


def _clauses(requirement: str) -> list[tuple[str, str, Version]] | None:
    out = []
    for text in requirement.split(","):
        m = _CLAUSE.fullmatch(text)
        version = parse(m.group(2)) if m else None
        if version is None:
            return None
        out.append((m.group(1) or "=", m.group(2), version))
    return out


def _bump(text: str) -> Version:
    """The upper bound of `~> text`: the release without its last part, plus one."""
    nums: list[int] = []
    for p in text.split("-")[0].split("."):
        if not p.isdigit():
            break
        nums.append(int(p))
    if len(nums) > 1:
        nums.pop()
    nums[-1] += 1
    return _trim(nums), ()


def satisfies(version: Version, requirement: str) -> bool | None:
    clauses = _clauses(requirement)
    if clauses is None:
        return None
    for op, text, want in clauses:
        c = cmp(version, want)
        if op == "~>":
            ok = c >= 0 and cmp((version[0], ()), _bump(text)) < 0
        else:
            ok = {"=": c == 0, "!=": c != 0, ">": c > 0, ">=": c >= 0, "<": c < 0, "<=": c <= 0}[op]
        if not ok:
            return False
    return True


# -- ranges ------------------------------------------------------------------------------------------------------------
# (low, low included, high, high included); None is "no bound". `!=` is ignored, which only widens the range.
Interval = tuple


def interval(requirements: list[str]) -> Interval | None:
    out: Interval = (None, True, None, True)
    for requirement in requirements:
        clauses = _clauses(requirement)
        if clauses is None:
            return None
        for op, text, v in clauses:
            if op in ("=", ">=", ">", "~>"):
                out = _meet(out, (v, op != ">", None, True))
            if op in ("=", "<=", "<"):
                out = _meet(out, (None, True, v, op != "<"))
            if op == "~>":
                out = _meet(out, (None, True, _bump(text), False))
    return out


def _meet(a: Interval, b: Interval) -> Interval:
    lo, lo_in, hi, hi_in = a
    if b[0] is not None and (lo is None or cmp(b[0], lo) > 0 or (cmp(b[0], lo) == 0 and not b[1])):
        lo, lo_in = b[0], b[1]
    if b[2] is not None and (hi is None or cmp(b[2], hi) < 0 or (cmp(b[2], hi) == 0 and not b[3])):
        hi, hi_in = b[2], b[3]
    return lo, lo_in, hi, hi_in


def is_empty(i: Interval) -> bool:
    lo, lo_in, hi, hi_in = i
    if lo is None or hi is None:
        return False
    c = cmp(lo, hi)
    return c > 0 or (c == 0 and not (lo_in and hi_in))


def overlaps(a: Interval, b: Interval) -> bool:
    return not is_empty(_meet(a, b))
