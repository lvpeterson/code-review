"""php / code: the checks that need no framework. So far these are the credential rules, the rules that follow values
within and across functions to dangerous calls, the pages of plain PHP and their login, and the finding that says what
was not checked."""
from __future__ import annotations

from checks.php import coverage, credentials, plain_login, rules_taint, rules_uses
from checks.php.project import build
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from core.rulescan import dedupe


@register("php", "code")
class PhpCodeAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        self._pages = plain_login.judged(build(self.target_path))
        return plain_login.routes(self._pages)

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        project = build(self.target_path)
        self._found = project.found
        findings, self._cut = credentials.scan(self.target_path, self._found)
        followed, self._notes = rules_taint.scan(project)
        followed = rules_uses.merged(followed, rules_uses.scan(project))
        login, notes = plain_login.findings(project, self._pages, routes, followed)
        self._notes += notes
        return [coverage.finding(self.target_path, self._found)] + dedupe(findings) + followed + login

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.notes += coverage.notes(self.target_path, self._found, self._cut) + self._notes
        return result
