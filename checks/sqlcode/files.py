"""SQL source-file discovery: which files under a target count as SQL,
including .txt files whose contents look like SQL."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

# ── Constants ─────────────────────────────────────────────────────────────────
IGNORE_DIRS = {
    ".git", ".svn", ".idea", "__pycache__",
    "node_modules", "target", "build", "out", "bin",
}

SQL_EXTENSIONS = {".sql", ".pls", ".pkb", ".pks", ".pck", ".fnc", ".prc", ".trg", ".typ", ".txt"}

# Extensions that hold SQL only some of the time -- code delivered as .txt
# is common (pasted out of a ticket, emailed, exported from a DB client), but
# so are requirements.txt, LICENSE.txt and READMEs. These are scanned only
# when their contents look like SQL statements.
SNIFFED_EXTENSIONS = {".txt"}
# Sniffing streams the file in chunks cut at line boundaries (every sniff
# pattern fits on one line), so a large SQL dump is accepted as soon as its
# first matching line is read and memory stays flat regardless of file size.
_SNIFF_CHUNK_CHARS = 1024 * 1024

# Statement shapes, anchored at line start, that prose and dependency lists
# don't produce: a CREATE of a stored unit followed by its name, a line
# that's only BEGIN/DECLARE, EXECUTE IMMEDIATE, or a GRANT ... TO ...; that
# ends in a semicolon.
_SQL_SNIFF_RE = re.compile(
    r"(?im)^\s*(?:"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?"
    r"(?:PROCEDURE|FUNCTION|PACKAGE(?:\s+BODY)?|TRIGGER|TYPE(?:\s+BODY)?)\s+[\w\"$#.]+"
    r"\s*(?:\(|\b(?:IS|AS|AUTHID|RETURN|BEFORE|AFTER|INSTEAD|FOR|UNDER|ACCESSIBLE)\b|$)"
    r"|(?:BEGIN|DECLARE)\s*$"
    r"|EXECUTE\s+IMMEDIATE\b"
    r"|GRANT\s+[^;\n]+\s+TO\s+[^;\n]+;"
    r")"
)


def looks_like_sql(path: Path) -> bool:
    try:
        with path.open(encoding="utf-8", errors="ignore") as fh:
            carry = ""
            while True:
                chunk = fh.read(_SNIFF_CHUNK_CHARS)
                if not chunk:
                    return bool(carry) and bool(_SQL_SNIFF_RE.search(carry))
                buf = carry + chunk
                cut = buf.rfind("\n") + 1
                if cut and _SQL_SNIFF_RE.search(buf, 0, cut):
                    return True
                carry = buf[cut:]
    except OSError:
        return False


def iter_sql_files(root: Path) -> Iterator[Path]:
    """Yield SQL source files under root. Extension match is case-
    insensitive (.SQL/.PKB are common on Oracle shops), and IGNORE_DIRS is
    checked against the path *relative to root* so a target that itself
    lives under e.g. a "build" folder isn't skipped wholesale. A .txt is
    yielded only if looks_like_sql()."""
    for path in root.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.relative_to(root).parts):
            continue
        suffix = path.suffix.lower()
        if suffix not in SQL_EXTENSIONS or not path.is_file():
            continue
        if suffix in SNIFFED_EXTENSIONS and not looks_like_sql(path):
            continue
        yield path
