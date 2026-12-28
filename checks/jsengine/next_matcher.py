"""Does a Next.js middleware `matcher` cover a route path?

The matcher is a path-to-regexp source. Read here: literal text, `:name` with `?`, `*`, `+` and a
custom `(..)` pattern, and unnamed `(..)` groups. A route parameter stands for any text, so the path is
tried with a set of sample values: the usual awkward ones and every word of the matcher, so that an
exclusion such as `(?!login)` is seen. `yes` for a path with parameters also needs every group to be of
a form whose exclusions those words show; any other form of group gives `maybe` at best.
"""
from __future__ import annotations

import itertools
import re
from functools import lru_cache
from typing import Literal

_SAMPLES = ["x1", "a.b", "a.png", "favicon.ico", "_next", "api"]
_SEGMENT = "[^/#?]+?"
_MAX_PATTERN = 600
_MAX_QUANTIFIERS = 6
_MAX_VALUES = 200
_MAX_PATHS = 4000
_PARAM = re.compile(r":([A-Za-z0-9_]+)")
# a group that only names its alternatives
_ALTERNATION = re.compile(r"(?:\?:)?(?:\\[^A-Za-z0-9]|[\w\-~/.|])*")
# inside `(?!..)`: literal text, alternatives, `.*`, `.+` and `$`
_EXCLUDED = re.compile(r"(?:\\[^A-Za-z0-9]|\(\?:|\.[*+]?|[\w\-~/|$()])*")


def _closing(text: str, start: int) -> int | None:
    """The index of the `)` that closes the `(` at `start`."""
    depth, i, in_class = 0, start, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return None


def _readable(group: str) -> bool:
    """May this group text be run as a Python `re`, in bounded time? No capturing group, no
    repeated group that itself repeats or branches."""
    if group.startswith("?") and not group.startswith(("?!", "?=", "?:")):
        return False
    opened, i = [], 0
    while i < len(group):
        c = group[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            if group[i + 1:i + 3] not in ("?!", "?=", "?:"):
                return False
            opened.append(i)
        elif c == ")":
            if not opened:
                return False
            start = opened.pop()
            if group[i + 1:i + 2] in ("*", "+", "{") and re.search(r"[*+{|]", group[start:i]):
                return False
        i += 1
    return not opened


def _universal(group: str) -> bool:
    """Is the group "any text but these words": `(?!a|b).*`, `.*`, or a list of words?"""
    if _ALTERNATION.fullmatch(group):
        return True
    while group.startswith("(?!"):
        end = _closing(group, 0)
        if end is None or not _EXCLUDED.fullmatch(group[3:end]):
            return False
        group = group[end + 1:]
    return group in (".*", ".+")


def _compile(matcher: str):
    """(regex, every group is universal), or None when the matcher is not read."""
    if not matcher.startswith("/") or len(matcher) > _MAX_PATTERN \
            or sum(matcher.count(q) for q in "*+{") > _MAX_QUANTIFIERS:
        return None
    parts: list[str] = []
    prefix = None  # the `/` or `.` just written: it belongs to a parameter that follows it
    safe, i, n = True, 0, len(matcher)
    while i < n:
        c = matcher[i]
        name = _PARAM.match(matcher, i) if c == ":" else None
        if c == "\\" and i + 1 < n:
            parts.append(re.escape(matcher[i + 1]))
            prefix, i = None, i + 2
        elif name or c == "(":
            i = name.end() if name else i
            body = _SEGMENT
            if i < n and matcher[i] == "(":
                end = _closing(matcher, i)
                if end is None:
                    return None
                body = matcher[i + 1:end]
                if not body or body.startswith("?") or not _readable(body):
                    return None
                safe = safe and _universal(body)
                i = end + 1
            mod = matcher[i] if i < n and matcher[i] in "?*+" else ""
            i += bool(mod)
            before = re.escape(prefix) if prefix else ""
            if prefix:
                parts.pop()
            if mod in ("*", "+"):
                if not prefix:
                    return None
                piece = f"{before}(?:{body})(?:{before}(?:{body}))*"
            else:
                piece = f"{before}(?:{body})"
            parts.append(f"(?:{piece})?" if mod in ("?", "*") else f"(?:{piece})")
            prefix = None
        elif c in "{}*+?):":
            return None
        else:
            parts.append(re.escape(c))
            prefix, i = c if c in "/." else None, i + 1
    try:
        return re.compile("".join(parts) + "[/#?]?"), safe
    except (re.error, RecursionError, OverflowError):
        return None


def _values(matcher: str, catch_all: bool) -> tuple[list, list]:
    """(values for a parameter, further values for a catch-all)."""
    bare = matcher.replace(".*", " ").replace(".+", " ").replace("\\", "")
    words = re.findall(r"[\w\-~.]+", bare)
    values = list(_SAMPLES)
    for w in words:
        values += [w, "a" + w, "a." + w.lstrip("."), w + "x", w.strip(".") or w]
    values = list(dict.fromkeys(values))
    deeper = []
    if catch_all:
        phrases = [p.strip("/") for p in re.findall(r"[\w\-~./]+", bare) if p.strip("/")]
        deeper = ["x1/a.png"] + phrases
        for v in values:
            deeper += ["x1/" + v, v + "/x1"]
    return values, list(dict.fromkeys(deeper))


@lru_cache(maxsize=4096)
def covers(matcher: str, route_path: str, catch_all: bool) -> Literal["yes", "no", "maybe"]:
    """`yes` when the matcher runs for every URL of the route, `no` when for none that was tried."""
    built = _compile(matcher)
    if built is None:
        return "maybe"
    regex, safe = built
    pieces = _PARAM.split(route_path)  # text, name, text, name, .., text
    holes = len(pieces) // 2
    if not holes:
        return "yes" if regex.fullmatch(route_path) else "no"
    values, deeper = _values(matcher, catch_all)
    if len(values) > _MAX_VALUES:
        return "maybe"
    last = values + deeper
    if len(values) ** (holes - 1) * len(last) <= _MAX_PATHS:
        tried = itertools.product(*[values] * (holes - 1), last)
    else:
        tried = (tuple(v if i == at or at < 0 else "x1" for i in range(holes))
                 for at in range(-1, holes) for v in (last if at == holes - 1 else values))
        safe = safe and "(" not in matcher
    hits = misses = False
    for combo in tried:
        url = pieces[0] + "".join(v + t for v, t in zip(combo, pieces[2::2]))
        if regex.fullmatch(url):
            hits = True
        else:
            misses = True
        if hits and misses:
            return "maybe"
    if not hits:
        return "no"
    return "yes" if safe else "maybe"
