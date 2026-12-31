"""php / code: the checks that need no framework. So far these are the credential rules, the rules that follow values
within and across functions to dangerous calls, the pages of plain PHP and their login, and the finding that says what
was not checked."""
from __future__ import annotations

from checks.php import coverage, credentials, frameworks, page_list, plain_login, rules_taint, rules_uses
from checks.php.failed import Failed
from checks.php.files import collect
from checks.php.project import build
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from core.rulescan import dedupe


@register("php", "code")
class PhpCodeAnalyzer(BaseFrameworkAnalyzer):
    def _made(self, what: str, step, instead):
        """What a step gives. Code can be nested so deeply that Python gives up, and the step can have a fault: that
        ends the step, not the scan."""
        try:
            return step()
        except RecursionError:
            self._too_deep.append(what)
        except Exception as ex:
            self._failed.add(what, "all of it", ex)
        return instead

    def find_routes(self) -> list[Route]:
        self._too_deep: list[str] = []
        self._failed = Failed()
        self._pages: list = []
        self._frameworks: list = []
        self._page_routes: list = []
        self._project = None
        try:
            self._project = build(self.target_path)
        except Exception as ex:     # nested too deeply, too: without the files there is next to nothing
            self._failed.add("reading the PHP files", "all of it but the stored credentials", ex, deep=True)
            return []
        self._failed = self._project.failed
        self._pages = self._made("the pages and their login", lambda: plain_login.judged(self._project), None)
        made = None if self._pages is None else \
            self._made("the list of pages", lambda: plain_login.routes(self._pages), None)
        if made is None:        # the list of pages is never lost: without a judgement, each of them is unknown
            self._pages = self._made("the files that may be pages", lambda: plain_login.unjudged(self._project), [])
            made = self._made("the files that may be pages",
                              lambda: page_list.bare([item.page for item in self._pages]), [])
        self._page_routes = made
        self._frameworks = self._made("the routes of frameworks", lambda: frameworks.found(self._project), [])
        return self._page_routes + [r for f in self._frameworks for r in f.routes]

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        project = self._project
        self._found = project.found if project is not None else collect(self.target_path)
        findings, self._cut = self._made("stored credentials", lambda: credentials.scan(
            self.target_path, self._found, self._failed), ([], []))
        self._notes = []
        first = [coverage.finding(self.target_path, self._found,
                                  [f.name for f in self._frameworks])] + dedupe(findings)
        if project is None:
            return first
        followed, self._notes = self._made("request data in dangerous calls and output",
                                           lambda: rules_taint.scan(project), ([], []))
        used = self._made("uses that need no following of values", lambda: rules_uses.scan(project), [])
        followed = self._made("putting findings of one line together", lambda: rules_uses.merged(followed, used),
                              followed + used)
        login, notes = self._made("findings about the login", lambda: plain_login.findings(
            project, self._pages, self._page_routes, followed), ([], []))
        self._notes += notes + [n for f in self._frameworks for n in f.notes]
        opened = self._made("open routes that lead to other findings",
                            lambda: frameworks.reached(self._frameworks, first + followed), [])
        return first + followed + login + [x for f in self._frameworks for x in f.findings] + opened

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.notes += self._made("the notes on files that were not read", lambda: coverage.notes(
            self.target_path, self._found, self._cut), []) + self._notes
        result.degraded = coverage.degraded(self._project) if self._project is not None else None
        result.failed_parts = self._failed      # `postprocess` makes results of them
        if self._too_deep:
            result.notes.append("Some PHP code is nested too deeply to follow, so this was not checked: "
                                f"{'; '.join(self._too_deep)}.")
        return result
