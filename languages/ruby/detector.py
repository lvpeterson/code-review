"""Language + framework detection for Ruby targets."""
from __future__ import annotations

import re
from pathlib import Path

from core.fsutil import any_file_exists, iter_files, read_text_safe


def detect_language(target_path: Path) -> bool:
    if any_file_exists(target_path, "Gemfile"):
        return True
    return any(True for _ in iter_files(target_path, (".rb",)))


def _gem(names: str) -> tuple[re.Pattern, re.Pattern]:
    return (re.compile(rf"""^\s*gem\s*\(?\s*["'](?:{names})["']""", re.M),
            re.compile(rf"^ {{4}}(?:{names}) \(", re.M))


# Results without routes, added for every Ruby project. A project with only these had none of its code analysed.
ROUTELESS = ("config", "deps")

_RAILS = _gem("rails|railties")
_SINATRA = _gem("sinatra")
_GRAPE = _gem("grape")
_SINATRA_SRC = re.compile(r"""Sinatra::Base|require\s*\(?\s*["']sinatra["']""")
_GRAPE_SRC = re.compile(r"<\s*(?:::)?Grape::API")


def _names(pats: tuple[re.Pattern, re.Pattern], gemfile: str, lock: str) -> bool:
    return bool(pats[0].search(gemfile) or pats[1].search(lock))


def detect_frameworks(target_path: Path) -> list[str]:
    """Frameworks present, in the order rails, sinatra, grape, then the results that have no routes (`ROUTELESS`,
    there with any Ruby code, web app or not)."""
    gemfile = read_text_safe(target_path / "Gemfile")
    lock = read_text_safe(target_path / "Gemfile.lock")
    rails = _names(_RAILS, gemfile, lock) or any_file_exists(target_path, "config/routes.rb", "config/application.rb")
    sinatra = _names(_SINATRA, gemfile, lock)
    grape = _names(_GRAPE, gemfile, lock)
    if not (sinatra and grape):
        for rb in iter_files(target_path, (".rb",)):
            text = read_text_safe(rb)
            sinatra = sinatra or bool(_SINATRA_SRC.search(text))
            grape = grape or bool(_GRAPE_SRC.search(text))
            if sinatra and grape:
                break
    web = [name for name, hit in (("rails", rails), ("sinatra", sinatra), ("grape", grape)) if hit]
    return web + list(ROUTELESS)
