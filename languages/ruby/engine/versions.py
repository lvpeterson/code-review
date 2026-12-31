"""Framework and runtime versions read from Gemfile, Gemfile.lock,
`.ruby-version` and `config/application.rb`. Every field is None when the
project does not say; callers must treat None as unknown, never as old/new."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import read_text_safe


@dataclass
class Versions:
    rails: str | None = None
    load_defaults: str | None = None
    ruby: str | None = None
    sinatra: str | None = None
    grape: str | None = None
    psych: str | None = None
    sources: dict = field(default_factory=dict)     # framework -> (file, line, description), for the reports


_NUM = r"\d+(?:\.\d+)*"


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _locked(v: Versions, lock: str, name: str, gem: str) -> str | None:
    m = _spec_match(lock, gem)
    if m is None:
        return None
    v.sources[name] = ("Gemfile.lock", _line(lock, m.start()), f"{gem} version from Gemfile.lock")
    return m.group(1)


def _spec_match(lock: str, gem: str):
    return re.search(rf"^    {re.escape(gem)} \(({_NUM})[^)]*\)", lock, re.M)


def _first_num(s: str) -> str | None:
    m = re.search(_NUM, s)
    return m.group(0) if m else None


def _pinned(req: str) -> str | None:
    """First version of a Gemfile requirement, only when it is an exact pin
    or pessimistic (`~>`) lower bound; `>=`, `<`, `!=` and multi-part
    requirements are not a version, so None."""
    m = re.match(rf"""\s*["']\s*(~>|=)?\s*({_NUM})\s*["']\s*(?:$|#|,\s*(?:\w+:|:\w+\s*=>))""", req)
    return m.group(2) if m else None


def read_versions(root: Path) -> Versions:
    lock = read_text_safe(root / "Gemfile.lock")
    gemfile = read_text_safe(root / "Gemfile")
    v = Versions()
    v.rails = _locked(v, lock, "rails", "rails") or _locked(v, lock, "rails", "railties")
    if v.rails is None:
        m = re.search(r"""^\s*gem\s+["']rails["']\s*(?:,\s*([^\n]*))?""", gemfile, re.M)
        if m and m.group(1):
            v.rails = _pinned(m.group(1))
            if v.rails:
                v.sources["rails"] = ("Gemfile", _line(gemfile, m.start(1)), "rails version from the Gemfile")
    v.sinatra = _locked(v, lock, "sinatra", "sinatra")
    v.grape = _locked(v, lock, "grape", "grape")
    v.psych = _locked(v, lock, "psych", "psych")
    m = re.search(rf"""config\.load_defaults\s+["']?({_NUM})""", read_text_safe(root / "config" / "application.rb"))
    v.load_defaults = m.group(1) if m else None

    rv = read_text_safe(root / ".ruby-version").strip()
    if rv and re.match(rf"(?:ruby-)?{_NUM}", rv):  # not jruby-/truffleruby-
        v.ruby = _first_num(rv)
    if v.ruby is None:
        m = re.search(r"""^\s*ruby\s+["']([^"']+)["']""", gemfile, re.M)
        if m:
            v.ruby = _first_num(m.group(1))
    if v.ruby is None:
        m = re.search(rf"^RUBY VERSION\s*\n\s*ruby ({_NUM})", lock, re.M)
        if m:
            v.ruby = m.group(1)
    return v


def _tuple(s: str) -> tuple[int, ...] | None:
    nums = re.match(_NUM, s.strip())
    return tuple(int(x) for x in nums.group(0).split(".")) if nums else None


def version_at_least(v: str | None, floor: str) -> bool | None:
    """True/False when `v` is known, None when it is not."""
    if v is None:
        return None
    a, b = _tuple(v), _tuple(floor)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) >= b + (0,) * (n - len(b))
