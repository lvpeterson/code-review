"""Which files of a project are PHP, their text, and the line rules over it in bounded time.

Nothing is left out silently: PHP in a folder that every scanner skips, and a file that could not be read in full,
come back to the caller for the scan note.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, walk
from core.models import Finding
from core.rulescan import dedupe, scan_text

from checks.php.rewrite import XML_DECLARATION

EXTENSIONS = frozenset({".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8"})
# Names that a PHP project may well use for its own code. The rest of _SKIP_DIRS is other people's code or tool data.
_MAYBE_OWN = frozenset({"bin", "build", "dist", "target"})
# PHP only when there is an open tag: .inc is also assembler, C or Pascal; the others are Drupal's names.
_WITH_TAG = frozenset({".inc", ".module", ".install", ".theme", ".profile", ".engine"})
_ENV_EXAMPLES = (".example", ".sample", ".template", ".dist")
_OPEN_TAG = re.compile(rb"<\?(?!" + XML_DECLARATION + rb")", re.I)
_SHEBANG = re.compile(rb"#![^\n]*\bphp[\d.]*\b")

MAX_BYTES = 2 * 1024 * 1024
_PIECE = 2_000      # the line rules take time that grows with the square of a line,
_OVERLAP = 300      # so a longer line is matched in pieces; a match up to this long is found across two of them


@dataclass
class PhpFiles:
    sources: list[Path] = field(default_factory=list)
    env: list[Path] = field(default_factory=list)
    composer: list[Path] = field(default_factory=list)
    skipped: list[Path] = field(default_factory=list)   # PHP below a folder in _MAYBE_OWN
    skipped_env: list[Path] = field(default_factory=list)
    unlisted: list[str] = field(default_factory=list)   # folders that could not be listed


def _head(path: Path, size: int) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except OSError:
        return b""


def _is_php(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in EXTENSIONS:
        return True
    if suffix in _WITH_TAG:
        return bool(_OPEN_TAG.search(_head(path, MAX_BYTES)))
    return not suffix and bool(_SHEBANG.match(_head(path, 200)))


def collect(root: Path) -> PhpFiles:
    found = PhpFiles()
    never = _SKIP_DIRS - _MAYBE_OWN
    for folder, dirs, names in walk(root, onerror=lambda ex: found.unlisted.append(str(ex.filename))):
        dirs[:] = sorted(d for d in dirs if d not in never)
        here = Path(folder)
        skipped = any(part in _MAYBE_OWN for part in here.relative_to(root).parts)
        for name in sorted(names):
            path = here / name
            if not path.is_file():
                continue
            if _is_php(path):
                (found.skipped if skipped else found.sources).append(path)
            elif name == "composer.json" and not skipped:
                found.composer.append(path)
            elif name == ".env" or name.startswith(".env.") and not name.endswith(_ENV_EXAMPLES):
                (found.skipped_env if skipped else found.env).append(path)
    return found


def read(path: Path) -> tuple[str, str | None]:
    """(text, why it was not read in full or None)."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError:
        return "", "could not be opened"
    why = None
    if len(raw) > MAX_BYTES:
        raw, why = raw[:MAX_BYTES], "larger than 2 MB, the rest was not read"
    return raw.decode("utf-8", errors="replace"), why      # dropping bad bytes could join `?` and `>`


_ALTERNATIVES = re.compile(r"\s*\|\|?\s*")
_HYPHEN = re.compile(r"v?(\d[\d.]*)\s+-\s+v?(\d[\d.]*)")
_PART = re.compile(r"(\^|~|>=|<=|!=|==|>|<|=)?\s*v?(\d+)((?:\.(?:\d+|[*xX]))*)(?:[-@][\w.]+)?")


def _version(major: str, rest: str) -> tuple:
    minor = re.match(r"\.?(\d+)", rest)
    return int(major), int(minor[1]) if minor else 0


def _allows_below(alternative: str, bound: tuple) -> bool:
    """Whether one alternative of a version constraint, all of whose parts must hold, lets a version below `bound`
    pass."""
    span = _HYPHEN.fullmatch(alternative)
    if span:
        major, _, rest = span[1].partition(".")
        return _version(major, rest) < bound
    parts = list(_PART.finditer(alternative))
    if not parts or _PART.sub("", alternative).strip(" ,\t"):
        return True     # not understood
    for part in parts:
        operator, major = part[1] or "", int(part[2])
        if operator in (">=", ">", "^", "~", "", "=", "==") and _version(part[2], part[3]) >= bound:
            return False
        if operator == "<" and major < 5:
            return False
    return True


def allows_php_below_8(constraint: str, bound: tuple = (8, 0)) -> bool:
    """Whether a composer version constraint lets PHP 5 or 7 (or one below `bound`) run the project. True when it is
    not understood."""
    return any(_allows_below(a.strip(), bound) for a in _ALTERNATIVES.split(constraint.strip()))


def _php_wanted(found: PhpFiles) -> list:
    """The PHP constraints of the composer.json files."""
    wanted = []
    for path in found.composer:
        try:
            data = json.loads(read(path)[0])
        except (ValueError, RecursionError):
            continue
        require = data.get("require") if isinstance(data, dict) else None
        constraint = require.get("php") if isinstance(require, dict) else None
        if isinstance(constraint, str):
            wanted.append(constraint)
    return wanted


def php_below_8(found: PhpFiles) -> bool:
    """Whether composer.json allows PHP before 8, or does not say."""
    wanted = _php_wanted(found)
    return not wanted or any(map(allows_php_below_8, wanted))


def php_at_least_81(found: PhpFiles) -> bool | None:
    """Whether composer.json asks for PHP 8.1 or later, where `htmlspecialchars` encodes both quotes by default. None
    when it does not say."""
    wanted = _php_wanted(found)
    return not any(allows_php_below_8(c, (8, 1)) for c in wanted) if wanted else None


def scan_masked(masked: str, rules, file: str) -> list[Finding]:
    """The line rules over a text whose comments are masked, in bounded time per line."""
    pieces, origin = [], []
    for number, line in enumerate(masked.split("\n"), start=1):
        for start in range(0, max(len(line) - _OVERLAP, 1), _PIECE - _OVERLAP):
            pieces.append(line[start:start + _PIECE])
            origin.append(number)
    findings = scan_text("\n".join(pieces), rules, file, "none")
    for f in findings:
        f.line = origin[f.line - 1]
    return dedupe(findings)
