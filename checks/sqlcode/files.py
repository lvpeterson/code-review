"""SQL source-file discovery: which files under a target count as SQL,
including .txt files whose contents look like SQL."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from core.fsutil import walk_files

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
    r"(?im)^[ \t]*(?:"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?"
    r"(?:PROCEDURE|FUNCTION|PACKAGE(?:\s+BODY)?|TRIGGER|TYPE(?:\s+BODY)?)\s+[\w\"$#.]+"
    r"\s*(?:\(|\b(?:IS|AS|AUTHID|RETURN|BEFORE|AFTER|INSTEAD|FOR|UNDER|ACCESSIBLE)\b|[ \t]*\r?$)"
    r"|(?:BEGIN|DECLARE)[ \t]*\r?$"
    r"|EXECUTE\s+IMMEDIATE\b"
    r"|GRANT\s+[^;\n]+\s+TO\s+[^;\n]+;"
    # T-SQL (all on one line, with [ \t] between the words, so a chunk cut at a line
    # break never splits one). Each branch starts with a fixed word at the line start; the
    # name classes hold no blank, so a name cannot trade characters with the blanks around it,
    # and only the AUDIT branch counts (at most 300 characters, after a first character that
    # is not a blank). `GO` and `AUDIT` are case-sensitive in the forms prose does not use
    # ("Go", "Audit the logs"), because those are ordinary words.
    r"|EXEC(?:UTE)?[ \t]+sp_configure\b"
    r"|(?-i:ALTER|alter)[ \t]+SYSTEM[ \t]+SET\b"
    r"|(?-i:CREATE|create|ALTER|alter)[ \t]+LOGIN[ \t]+[\w\[\]\".$#\\@-]+[ \t]+(?:WITH|FROM|ENABLE|DISABLE)\b"
    r"|(?-i:CREATE|create|ALTER|alter)[ \t]+SERVER[ \t]+AUDIT\b"
    r"|(?-i:ALTER|alter)[ \t]+DATABASE[ \t]+[\w\[\]\".$#-]+[ \t]+SET\b"
    r"|CREATE[ \t]+(?:OR[ \t]+ALTER[ \t]+)?PROC(?:EDURE)?[ \t]+[\w\[\]\".$#]+"
    r"(?:[ \t]*\(|[ \t]+@\w|[ \t]+(?:AS|WITH)\b|[ \t]*\r?$)"
    r"|BEGIN[ \t]+TRY[ \t]*\r?$"
    r"|(?-i:GO)[ \t]*\r?$"
    r"|(?-i:AUDIT|audit|NOAUDIT|noaudit)[ \t]+[^ \t;\n][^;\n]{0,299};"
    r")"
)


_ENCODING_PROBE_BYTES = 4096


def _encoding_for(head: bytes) -> str:
    """Codec for a file whose first bytes are `head`: UTF-16 when a UTF-16
    BOM is present or over 10% of the probe is NUL (SSMS writes UTF-16 by
    default), UTF-8 (BOM stripped) otherwise."""
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if head and head.count(0) * 10 > len(head):
        # BOM-less: ASCII text puts the NULs at even offsets in big-endian.
        return "utf-16-be" if head[0::2].count(0) > head[1::2].count(0) else "utf-16-le"
    return "utf-8-sig"


def read_sql_text(path: Path) -> str:
    """Decoded text of a SQL file. Raises OSError when it cannot be read."""
    data = path.read_bytes()
    enc = _encoding_for(data[:_ENCODING_PROBE_BYTES])
    return data.decode(enc, errors="replace").lstrip("﻿")


def looks_like_sql(path: Path) -> bool:
    try:
        with path.open("rb") as raw:
            enc = _encoding_for(raw.read(_ENCODING_PROBE_BYTES))
        with path.open(encoding=enc, errors="replace") as fh:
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
    for path in walk_files(root, IGNORE_DIRS):
        if any(part in IGNORE_DIRS for part in path.relative_to(root).parts):
            continue
        suffix = path.suffix.lower()
        if suffix not in SQL_EXTENSIONS or not path.is_file():
            continue
        if suffix in SNIFFED_EXTENSIONS and not looks_like_sql(path):
            continue
        yield path
