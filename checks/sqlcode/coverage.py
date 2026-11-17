"""SQL-COV-001: SQL files that no analyzer covers (unknown dialect, or a
recognised dialect whose analyzer has not landed yet). Reported so that a
repo this scanner cannot read is never mistaken for a clean one.
"""
from __future__ import annotations

import re
from pathlib import Path

from checks.sqlcode.dialect import classify_project
from core.fsutil import read_text_safe
from core.models import Finding

_MAX_LISTED = 50
_PGSQL_RE = re.compile(r"(?is)\$\$.*LANGUAGE\s+plpgsql|LANGUAGE\s+plpgsql.*\$\$")
_MYSQL_RE = re.compile(r"(?im)^DELIMITER\b|DEFINER\s*=")


def _hint(path: Path, dialects: frozenset[str]) -> str:
    if "tsql" in dialects:
        return "T-SQL (recognised, not analyzed yet)"
    text = read_text_safe(path)
    if _PGSQL_RE.search(text):
        return "PL/pgSQL"
    if _MYSQL_RE.search(text):
        return "MySQL"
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
        title=f"SQL Coverage: {len(files)} SQL files were not analyzed",
        description=desc,
        file=str(files[0].relative_to(root)),
        line=1,
        route=None,
        confidence="REVIEW",
    )]
