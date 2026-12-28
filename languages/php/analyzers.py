"""php / code: the checks that need no framework. So far these are the credential rules, and the finding that says
everything else was not checked."""
from __future__ import annotations

from checks.php import coverage, credentials
from checks.php.files import collect
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from core.rulescan import dedupe


@register("php", "code")
class PhpCodeAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        self._found = collect(self.target_path)
        findings, self._cut = credentials.scan(self.target_path, self._found)
        return [coverage.finding(self.target_path, self._found)] + dedupe(findings)

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.notes += coverage.notes(self.target_path, self._found, self._cut)
        return result
