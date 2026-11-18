"""Oracle PL/SQL deep-dive: runs the checks/sqlcode/plsql_rules.py rule set over every
PL/SQL source file in the target and converts each hit into a project-wide
Finding (route=None), so it lands in the HTML report's Findings tab, the
SARIF export, and --fail-on like any other check.

There are no routes to extract -- stored code is reached through whatever
application calls it, so tracing a hit back to an HTTP route (or a
scheduler job, or a DB link) is always manual. See languages/sql/README.md.
"""
from __future__ import annotations

from pathlib import Path

from checks.sqlcode import engine, plsql_rules
from checks.sqlcode.dialect import PLSQL, classify_project
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register

_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def hit_to_finding(hit: engine.SqlHit, relative_file: str) -> Finding:
    guidance = hit.block_note or hit.rule.note
    if hit.block_note and hit.rule.note:
        guidance = f"{hit.block_note} {hit.rule.note}"
    return Finding(
        check_id=hit.rule.id,
        severity=_SEVERITY[hit.rule.severity],
        title=f"{hit.rule.category}: {hit.title}",
        description=guidance,
        file=relative_file,
        line=hit.line_no,
        route=None,
        confidence=hit.confidence,
    )


@register("sql", "plsql")
class PlsqlAnalyzer(BaseFrameworkAnalyzer):
    _outcome: engine.ScanOutcome | None = None

    def _scan(self) -> engine.ScanOutcome:
        """Scan once per analyzer instance; baseline checks and analyze() share it."""
        if self._outcome is None:
            c = classify_project(self.target_path)
            self._outcome = engine.scan_files(c.files_for("plsql"), plsql_rules.RULES, PLSQL)
        return self._outcome

    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        outcome = self._scan()
        findings = []
        for hit in outcome.hits:
            relative_file = str(Path(hit.file).relative_to(self.target_path))
            findings.append(hit_to_finding(hit, relative_file))
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        c = classify_project(self.target_path)
        outcome = self._scan()
        unterminated = set(outcome.unterminated_files)
        long_lines = set(outcome.long_line_files)
        for name in sorted(outcome.degraded_files):
            rel = Path(name).relative_to(self.target_path)
            if name in long_lines:
                result.notes.append(
                    f"{rel}: a line longer than {engine.MAX_LINE_CHARS} characters was not "
                    "pattern-matched (generated or minified code?); review that file by hand")
                if name not in unterminated:
                    continue
            if name in unterminated:
                result.notes.append(
                    f"{rel}: an unterminated string literal or comment was found; text after it "
                    "may not have been fully scanned; unit-scoped checks ran at file "
                    "scope and hits there are marked REVIEW")
            else:
                result.notes.append(
                    f"{rel}: unit structure could not be parsed; "
                    "unit-scoped checks ran at file scope and their hits are marked REVIEW")
        for path in sorted(c.inferred & set(c.files_for("plsql"))):
            result.notes.append(
                f"dialect inferred from the rest of the repo: {path.relative_to(self.target_path)}")
        for path in sorted(c.mixed & set(c.files_for("plsql"))):
            result.notes.append(
                f"mixed dialect markers: {path.relative_to(self.target_path)}")
        return result
