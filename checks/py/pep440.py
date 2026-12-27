"""PEP 440 versions and specifiers, for comparing Python dependency versions with advisory ranges.

Two rules differ from an installer's on purpose. ``matches`` uses pure ordering, so a pre-release of a fixed version is
still inside ``<fixed``. A candidate's local label is ignored against a clause that has none. Text that cannot be read
gives ``None``, never a guess, and nothing here raises on a hostile string.
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass

MAX_TEXT = 128
MAX_DIGITS = 12      # a longer number is not a version: int() of a hostile 5000-digit string raises

# VERSION_PATTERN from PEP 440, appendix B
_VERSION = re.compile(r"""
    v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
""", re.VERBOSE | re.IGNORECASE | re.ASCII)
_PRE_NAMES = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}
_CLAUSE = re.compile(r"(===|==|~=|!=|<=|>=|<|>)(.*)", re.DOTALL)


@functools.total_ordering
@dataclass(frozen=True)
class Version:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[str, int] | None
    post: int | None
    dev: int | None
    local: tuple

    def _key(self) -> tuple:
        release = list(self.release)
        while release and release[-1] == 0:
            release.pop()
        if self.pre is not None:
            pre = (1, self.pre)
        elif self.post is None and self.dev is not None:
            pre = (0,)                      # 1.0.dev1 sorts before 1.0a1
        else:
            pre = (2,)
        post = -1 if self.post is None else self.post
        dev = (1, 0) if self.dev is None else (0, self.dev)
        local = tuple((1, p, "") if isinstance(p, int) else (0, 0, p) for p in self.local)
        return self.epoch, tuple(release), pre, post, dev, local

    def __eq__(self, other):
        return self._key() == other._key() if isinstance(other, Version) else NotImplemented

    def __lt__(self, other):
        return self._key() < other._key() if isinstance(other, Version) else NotImplemented

    def __hash__(self):
        return hash(self._key())

    def __str__(self):
        out = f"{self.epoch}!" if self.epoch else ""
        out += ".".join(map(str, self.release))
        if self.pre is not None:
            out += f"{self.pre[0]}{self.pre[1]}"
        if self.post is not None:
            out += f".post{self.post}"
        if self.dev is not None:
            out += f".dev{self.dev}"
        if self.local:
            out += "+" + ".".join(map(str, self.local))
        return out


@dataclass(frozen=True)
class Clause:
    op: str
    version: Version | str      # str only for ===
    wildcard: bool = False


def parse_version(text: str) -> Version | None:
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        return None
    m = _VERSION.fullmatch(text.strip())
    if not m:
        return None
    release = m["release"].split(".")
    local = re.split(r"[-_.]", m["local"].lower()) if m["local"] else []
    numbers = [m["epoch"], m["pre_n"], m["post_n1"], m["post_n2"], m["dev_n"], *release,
               *(p for p in local if p.isdigit())]
    if any(n is not None and len(n) > MAX_DIGITS for n in numbers):
        return None
    pre = (_PRE_NAMES[m["pre_l"].lower()], int(m["pre_n"] or 0)) if m["pre"] else None
    post = int(m["post_n1"] or m["post_n2"] or 0) if m["post"] else None
    dev = int(m["dev_n"] or 0) if m["dev"] else None
    return Version(int(m["epoch"] or 0), tuple(map(int, release)), pre, post, dev,
                   tuple(int(p) if p.isdigit() else p for p in local))


def _parse_clause(text: str) -> Clause | None:
    m = _CLAUSE.fullmatch(text.strip())
    if not m:
        return None
    op, rest = m[1], m[2].strip()
    if op == "===":
        return Clause(op, rest) if rest else None
    wildcard = rest.endswith(".*")
    version = parse_version(rest[:-2] if wildcard else rest)
    if version is None:
        return None
    if wildcard and (op not in ("==", "!=") or (version.pre, version.post, version.dev) != (None, None, None)
                     or version.local):
        return None
    if version.local and op not in ("==", "!="):
        return None
    if op == "~=" and len(version.release) < 2:
        return None
    return Clause(op, version, wildcard)


def parse_specifier(text: str) -> tuple[Clause, ...] | None:
    """The comma-separated clauses of a specifier; ``()`` for an empty one, ``None`` when any clause is unreadable."""
    if not isinstance(text, str):
        return None
    if not text.strip():
        return ()
    clauses = tuple(_parse_clause(part) for part in text.split(","))
    return None if None in clauses else clauses


def _has_prefix(v: Version, prefix: Version, length: int) -> bool:
    release = v.release + (0,) * length
    wanted = prefix.release + (0,) * length
    return v.epoch == prefix.epoch and release[:length] == wanted[:length]


def _matches_one(clause: Clause, v: Version) -> bool:
    op, bound = clause.op, clause.version
    if op == "===":
        return str(v).lower() == bound.lower()
    if v.local and not bound.local:
        v = Version(v.epoch, v.release, v.pre, v.post, v.dev, ())
    if clause.wildcard:
        return _has_prefix(v, bound, len(bound.release)) == (op == "==")
    if op == "~=":
        return v >= bound and _has_prefix(v, bound, len(bound.release) - 1)
    if op == "==":
        return v == bound
    if op == "!=":
        return v != bound
    if op == "<":
        return v < bound
    if op == "<=":
        return v <= bound
    if op == ">":
        return v > bound
    return v >= bound


def matches(clauses, v: Version) -> bool:
    return all(_matches_one(c, v) for c in clauses)


def in_range(range_text: str, v: Version) -> bool | None:
    """True when ``v`` is in any ``||`` alternative; None when the version or any alternative cannot be read."""
    if not isinstance(range_text, str) or v is None:
        return None
    alternatives = [parse_specifier(part) for part in range_text.split("||")]
    if any(not a for a in alternatives):        # None is unreadable; () is an empty alternative
        return None
    return any(matches(a, v) for a in alternatives)


def pinned(clauses) -> Version | None:
    for c in clauses:
        if c.op == "===":
            version = parse_version(c.version)
            if version is not None:
                return version
        elif c.op == "==" and not c.wildcard:
            return c.version
    return None


def lowest_allowed(clauses) -> tuple[Version | None, bool]:
    """(highest lower bound of the clauses, whether that bound is itself excluded)."""
    bounds = [c.version for c in clauses if c.op in (">=", "~=", ">") or (c.op == "==" and c.wildcard)]
    if not bounds:
        return None, False
    low = max(bounds)
    excluded = any((c.op == ">" and c.version == low) or (c.op == "!=" and not _matches_one(c, low)) for c in clauses)
    return low, excluded
