"""Oracle PL/SQL deep-dive: runs the checks/sqlcode/plsql_rules.py rule set over every
PL/SQL source file in the target and converts each hit into a project-wide
Finding (route=None), so it lands in the HTML report's Findings tab, the
SARIF export, and --fail-on like any other check.

There are no routes to extract -- stored code is reached through whatever
application calls it, so tracing a hit back to an HTTP route (or a
scheduler job, or a DB link) is always manual. See languages/sql/README.md.

In a repo that also holds T-SQL, a file that both dialects scan (an unmarked file, or a file
with both kinds of marker) is reported once per line and family: see adapter.findings_for.
"""
from __future__ import annotations

from checks.sqlcode import engine
from checks.sqlcode.dialect import classify_project
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.sql import adapter
from languages.sql.adapter import hit_to_finding  # noqa: F401  (kept importable from here)


@register("sql", "plsql")
class PlsqlAnalyzer(BaseFrameworkAnalyzer):
    _outcome: engine.ScanOutcome | None = None

    def _scan(self) -> engine.ScanOutcome:
        """Scan once per analyzer instance; baseline checks and analyze() share it."""
        if self._outcome is None:
            self._outcome = adapter.scan_dialect(classify_project(self.target_path), "plsql", self.target_path)
        return self._outcome

    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        c = classify_project(self.target_path)
        return adapter.findings_for(self.target_path, c, "plsql", self._scan())

    def analyze(self) -> ScanResult:
        result = super().analyze()
        adapter.add_scan_notes(result, self._scan(), classify_project(self.target_path),
                               "plsql", self.target_path)
        return result
