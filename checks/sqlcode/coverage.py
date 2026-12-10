"""SQL-COV-001: SQL files that no analyzer fully covers (unknown dialect, a script written
for another database such as MySQL or PL/pgSQL, or a file that could not be read). Reported
so that a repo this scanner cannot read is never mistaken for a clean one.
"""
from __future__ import annotations

from pathlib import Path

from checks.sqlcode.dialect import (ANALYZED_DIALECTS, DIALECT_NAMES, DIALECT_ORDER, classify_project,
                                    foreign_dialect)
from checks.sqlcode.files import read_sql_text
from core.models import Finding

_MAX_LISTED = 50


def _names(dialects) -> str:
    """"Oracle PL/SQL", "T-SQL" or "Oracle PL/SQL and T-SQL": the display names, in id order."""
    names = [DIALECT_NAMES[d] for d in DIALECT_ORDER if d in dialects]
    return " and ".join(names) if len(names) < 3 else ", ".join(names[:-1]) + " and " + names[-1]


def _hint(path: Path, dialects: frozenset[str]) -> str:
    """Why a file is listed: unreadable, or written for another database. When a dialect
    of ours also scans it, the hint says which."""
    try:
        text = read_sql_text(path)
    except OSError:
        return "unreadable"
    other = foreign_dialect(text)
    if not other:
        return ""
    scanned = dialects & ANALYZED_DIALECTS
    if scanned:
        return f"{other}; also scanned with the {_names(scanned)} rules"
    return other


def coverage_findings(root: Path) -> list[Finding]:
    c = classify_project(root)
    files = sorted(c.unknown)
    if not files:
        return []
    lines = []
    for path in files[:_MAX_LISTED]:
        rel = str(path.relative_to(root))
        hint = _hint(path, c.by_file.get(path, frozenset()))
        lines.append(f"{rel} ({hint})" if hint else rel)
    supported = ", ".join(DIALECT_NAMES[d] for d in DIALECT_ORDER if d in ANALYZED_DIALECTS)
    desc = (f"Dialect unknown or not analyzed by this scanner (supported: {supported}). Files: "
            + "; ".join(lines))
    if len(files) > _MAX_LISTED:
        desc += f"; ... and {len(files) - _MAX_LISTED} more"
    return [Finding(
        check_id="SQL-COV-001",
        severity="medium",
        title=("SQL Coverage: 1 SQL file was not analyzed" if len(files) == 1
               else f"SQL Coverage: {len(files)} SQL files were not analyzed"),
        description=desc,
        file=str(files[0].relative_to(root)),
        line=1,
        route=None,
        confidence="REVIEW",
    )]
