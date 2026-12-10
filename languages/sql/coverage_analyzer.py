"""Reports SQL files that no dialect analyzer covers (SQL-COV-001)."""
from __future__ import annotations

from checks.sqlcode import coverage
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route
from core.registry import register


@register("sql", "unsupported")
class SqlCoverageAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        return coverage.coverage_findings(self.target_path)
