"""Which files of a project are PHP, and their text in a form the line rules can match in bounded time.

Nothing is left out silently: PHP in a folder that every scanner skips, and a file that could not be read in full,
come back to the caller for the scan note.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS, walk

EXTENSIONS = frozenset({".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8"})
# Names that a PHP project may well use for its own code. The rest of _SKIP_DIRS is other people's code or tool data.
_MAYBE_OWN = frozenset({"bin", "build", "dist", "target"})
_ENV_EXAMPLES = (".example", ".sample", ".template", ".dist")
_OPEN_TAG = re.compile(rb"<\?(?:php\b|=|\s)", re.I)
_SHEBANG = re.compile(rb"#![^\n]*\bphp[\d.]*\b")

MAX_BYTES = 2 * 1024 * 1024
MAX_LINE = 10_000
_KEEP_WORD = 200
_LONG_WORD = re.compile(r"([\w.-]{%d})([\w.-]+)" % _KEEP_WORD)


@dataclass
class PhpFiles:
    sources: list[Path] = field(default_factory=list)
    env: list[Path] = field(default_factory=list)
    composer: list[Path] = field(default_factory=list)
    skipped: list[Path] = field(default_factory=list)   # PHP below a folder in _MAYBE_OWN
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
    if suffix == ".inc":     # also used by assembler, C, Pascal and SQL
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
            elif skipped:
                continue
            elif name == "composer.json":
                found.composer.append(path)
            elif name == ".env" or name.startswith(".env.") and not name.endswith(_ENV_EXAMPLES):
                found.env.append(path)
    return found


def read(path: Path) -> tuple[str, str | None]:
    """(text, why it was not read in full or None). Positions of what is kept are those of the file.

    The line rules take time that grows with the square of a line and worse with a word, so the rest of a word after
    200 characters is blanked (no rule needs it) and so is the rest of a line after 10,000 (which is reported)."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError:
        return "", "could not be opened"
    why = None
    if len(raw) > MAX_BYTES:
        raw, why = raw[:MAX_BYTES], "larger than 2 MB, the rest was not read"
    text = _LONG_WORD.sub(lambda m: m.group(1) + " " * len(m.group(2)), raw.decode("utf-8", errors="ignore"))
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if len(line.rstrip()) > MAX_LINE:
            lines[i] = line[:MAX_LINE]
            why = why or "has lines longer than 10,000 characters, the rest of them was not read"
    return "\n".join(lines), why
