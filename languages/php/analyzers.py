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
    def _made(self, what: str, step, instead):
        """What a step gives. Code can be nested so deeply that Python gives up: that ends the step, not the scan."""
        try:
            return step()
        except RecursionError:
            self._too_deep.append(what)
            return instead

    def find_routes(self) -> list[Route]:
        self._too_deep: list[str] = []
        project = build(self.target_path)
        self._pages = self._made("the pages and their login", lambda: plain_login.judged(project), [])
        return plain_login.routes(self._pages)

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        project = build(self.target_path)
        self._found = project.found
        findings, self._cut = self._made("stored credentials", lambda: credentials.scan(self.target_path, self._found),
                                         ([], []))
        followed, self._notes = self._made("request data in dangerous calls and output",
                                           lambda: rules_taint.scan(project), ([], []))
        followed = rules_uses.merged(followed, self._made("uses that need no following of values",
                                                          lambda: rules_uses.scan(project), []))
        login, notes = self._made("findings about the login", lambda: plain_login.findings(
            project, self._pages, routes, followed), ([], []))
        self._notes += notes
        return [coverage.finding(self.target_path, self._found)] + dedupe(findings) + followed + login

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.notes += coverage.notes(self.target_path, self._found, self._cut) + self._notes
        if self._too_deep:
            result.notes.append("Some PHP code is nested too deeply to follow, so this was not checked: "
                                f"{'; '.join(self._too_deep)}.")
        return result
