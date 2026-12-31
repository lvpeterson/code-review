"""Maven version ordering (the rules of Maven's ComparableVersion) and advisory ranges.

1.0-alpha < 1.0-beta < 1.0-milestone < 1.0-rc < 1.0-SNAPSHOT < 1.0 = 1.0.0 = 1.0.Final = 1.0-ga < 1.0-sp < 1.0.1.
A range is ``>=2.0,<2.15.0`` (all must hold), with alternatives joined by ``||``."""
from __future__ import annotations

import re
from functools import total_ordering

MAX_LENGTH = 200      # a longer text is no version (and would nest without end)
_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_RELEASE = _QUALIFIERS.index("")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_OPERATORS = (">=", "<=", ">", "<", "=")
_VERSION = re.compile(r"[0-9][0-9A-Za-z._\-]*")


def _qualifier(text: str) -> tuple:
    text = _ALIASES.get(text, text)
    return (_QUALIFIERS.index(text), "") if text in _QUALIFIERS else (len(_QUALIFIERS), text)


def _parse(text: str) -> list:
    """Items are int (number), str (qualifier) and list (what follows a dash or a change of letters and digits)."""
    text = text.lower()
    top: list = []
    stack = [top]
    current = top
    start = 0
    digit = False

    def nest() -> None:
        nonlocal current
        child: list = []
        current.append(child)
        current = child
        stack.append(child)

    def item(chunk: str, followed_by_digit: bool = False):
        if chunk.isdigit():
            return int(chunk)
        if followed_by_digit and chunk in _SHORT:
            chunk = _SHORT[chunk]
        return _ALIASES.get(chunk, chunk)

    after_dot = False
    for i, c in enumerate(text):
        if c in ".-":
            if i == start:
                current.append(0)
            else:
                if after_dot and current and not text[start:i].isdigit():
                    nest()                       # 1.0.RC1 is read as 1.0-RC1
                current.append(item(text[start:i]))
            start = i + 1
            after_dot = c == "."
            if c == "-" and current:
                nest()
        elif c.isdigit():
            if not digit and i > start:
                if current:
                    nest()
                current.append(item(text[start:i], True))
                start = i
                nest()
                after_dot = False
            digit = True
        else:
            if digit and i > start:
                current.append(item(text[start:i]))
                start = i
                nest()
                after_dot = False
            digit = False
    if len(text) > start:
        if after_dot and current and not text[start:].isdigit():
            nest()
        current.append(item(text[start:]))
    for level in reversed(stack):                # deepest first: drop trailing zeros, releases and empty lists
        for i in range(len(level) - 1, -1, -1):
            x = level[i]
            if x == 0 or x == "" or x == []:
                del level[i]
            elif not isinstance(x, list):
                break
    return top


def _compare(a, b) -> int:
    """a and b are items; None is a missing one."""
    if a is None:
        return 0 if b is None else -_compare(b, None)
    if isinstance(a, int):
        if b is None:
            return 1 if a else 0
        return (a > b) - (a < b) if isinstance(b, int) else 1
    if isinstance(a, str):
        if b is None:
            left, right = _qualifier(a), (_RELEASE, "")
        elif isinstance(b, str):
            left, right = _qualifier(a), _qualifier(b)
        else:
            return -1
        return (left > right) - (left < right)
    if b is None:
        for x in a:
            got = _compare(x, None)
            if got:
                return got
        return 0
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for i in range(max(len(a), len(b))):
        got = _compare(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
        if got:
            return got
    return 0


@total_ordering
class Version:
    def __init__(self, text: str):
        self.text = text
        self.items = _parse(text)

    def __eq__(self, other) -> bool:
        return _compare(self.items, other.items) == 0

    def __lt__(self, other) -> bool:
        return _compare(self.items, other.items) < 0

    def __hash__(self) -> int:
        return hash(repr(self.items))

    def __str__(self) -> str:
        return self.text


def parse(text) -> Version | None:
    """The version, or None when the text is not one concrete version (a range, `1.+`, a variable, LATEST)."""
    if not isinstance(text, str) or len(text) > MAX_LENGTH or not _VERSION.fullmatch(text):
        return None
    return Version(text)


def parse_range(spec) -> list[list[tuple[str, Version]]] | None:
    """Alternatives of clauses, or None when any part cannot be read."""
    if not isinstance(spec, str) or not spec:
        return None
    out = []
    for alternative in spec.split("||"):
        clauses = []
        for clause in alternative.split(","):
            clause = clause.strip()
            op = next((o for o in _OPERATORS if clause.startswith(o)), None)
            version = parse(clause[len(op):].strip()) if op else None
            if version is None:
                return None
            clauses.append((op, version))
        out.append(clauses)
    return out


_HOLDS = {">=": lambda v, w: v >= w, "<=": lambda v, w: v <= w, ">": lambda v, w: v > w,
          "<": lambda v, w: v < w, "=": lambda v, w: v == w}


def in_range(spec, version: Version) -> bool:
    return any(all(_HOLDS[op](version, bound) for op, bound in clauses) for clauses in parse_range(spec) or ())
