"""Language + dialect detection for SQL targets. Which files count (including
.txt files whose contents look like SQL) is decided by
checks.sqlcode.files.iter_sql_files; which dialect each file is, by
checks.sqlcode.dialect.classify_project.

"Framework" here means SQL dialect ("plsql", "tsql") -- the only thing that
changes which rules apply. Files written for another database (MySQL,
PL/pgSQL) and files no marker identifies in a repo with no known dialect are
reported as "unsupported", which runs the SQL-COV-001 coverage finding
instead of silently scanning nothing.
"""
from __future__ import annotations

from pathlib import Path

from checks.sqlcode.dialect import classify_project
from checks.sqlcode.files import iter_sql_files


def detect_language(target_path: Path) -> bool:
    return any(True for _ in iter_sql_files(target_path))


def detect_frameworks(target_path: Path) -> list[str]:
    return classify_project(target_path).frameworks()
