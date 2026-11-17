"""SQL-COV-001: SQL files that no analyzer covers (unknown dialect, or a
recognised dialect whose analyzer has not landed yet). Reported so that a
repo this scanner cannot read is never mistaken for a clean one.
"""
from __future__ import annotations

import re
from pathlib import Path

from checks.sqlcode.dialect import ANALYZED_DIALECTS, classify_project
from checks.sqlcode.files import read_sql_text
from core.models import Finding

_MAX_LISTED = 50
_PGSQL_LANG_RE = re.compile(r"(?i)\bLANGUAGE\s+plpgsql\b")
_MYSQL_RE = re.compile(r"(?im)^DELIMITER\b|\bDEFINER\s*=|\bENGINE\s*=")


def _hint(path: Path, dialects: frozenset[str]) -> str:
    try:
        text = read_sql_text(path)
    except OSError:
        return "unreadable"
    if _MYSQL_RE.search(text):
        return "MySQL"
    if "tsql" in dialects:
        if dialects & ANALYZED_DIALECTS:
            return "partially analyzed: T-SQL not analyzed yet"
        return "T-SQL (recognised, not analyzed yet)"
    if "$$" in text and _PGSQL_LANG_RE.search(text):
        return "PL/pgSQL"
    return ""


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
    desc = ("Dialect unknown or not analyzed by this scanner (supported: Oracle PL/SQL). Files: "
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
