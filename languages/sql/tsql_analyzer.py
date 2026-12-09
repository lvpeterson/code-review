"""T-SQL (SQL Server) deep-dive: runs the checks/sqlcode/tsql_rules.py rule set over every
T-SQL source file in the target and converts each hit into a project-wide Finding
(route=None), exactly as the PL/SQL analyzer does.

There are no routes: stored code is reached through whatever application calls it. The
scan runs once per target, over the files the classifier gives to "tsql" (project facts
such as the signed assemblies and the read-only session keys are built over all of them).
Files that could not be read, lines over the length limit and open strings or comments are
scan notes, never silent. See languages/sql/README.md.
"""
from __future__ import annotations

from checks.sqlcode import engine
from checks.sqlcode.dialect import classify_project
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.sql import adapter


@register("sql", "tsql")
class TsqlAnalyzer(BaseFrameworkAnalyzer):
    _outcome: engine.ScanOutcome | None = None

    def _scan(self) -> engine.ScanOutcome:
        """Scan once per analyzer instance; baseline checks and analyze() share it."""
        if self._outcome is None:
            self._outcome = adapter.scan_dialect(classify_project(self.target_path), "tsql", self.target_path)
        return self._outcome

    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        c = classify_project(self.target_path)
        return adapter.findings_for(self.target_path, c, "tsql", self._scan())

    def analyze(self) -> ScanResult:
        result = super().analyze()
        adapter.add_scan_notes(result, self._scan(), classify_project(self.target_path),
                               "tsql", self.target_path)
        return result
