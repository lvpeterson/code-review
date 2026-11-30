"""AWS Lambda (Python) deep-dive. Handlers are reported as EntryPoints (kind
"LambdaHandler") rather than Routes -- the HTTP path/method, if any, lives in
API Gateway / function URL config (Terraform), not in the code. Findings
(LMB-xxx, SECRET-xxx) are project-wide and correlate to their handler card
in the Entry Points tab by line range. The taint rules run on the shared Python
taint engine; see checks/aws_lambda.py."""
from __future__ import annotations

import copy

from checks import aws_lambda
from checks.py.owner import project_level
from checks.py.rulebase import usable_location
from core.base import BaseFrameworkAnalyzer
from core.models import EntryPoint, Finding, Route, ScanResult
from core.registry import register
from core.rulescan import dedupe


def _is_api_trigger(ep: EntryPoint) -> bool:
    """The code guess or the Terraform context (the detail's "public: ..." part) says API
    Gateway / a function URL."""
    trigger = (ep.detail or "").lower()
    return "api gateway" in trigger or "function url" in trigger


def stamp_api_surface(findings: list, entry_points: list) -> None:
    """True inside an API Gateway / function-URL handler's line range, False inside any other
    handler, None (untouched) outside every handler. A finding that already has an `api_surface`
    (a Lambda rule sets its own) keeps it."""
    ranges: dict = {}
    for ep in entry_points:
        ranges.setdefault(str(ep.file).replace("\\", "/"), []).append(
            (ep.source_start_line or ep.line, ep.source_end_line or ep.line, _is_api_trigger(ep)))
    for i, f in enumerate(findings):
        if f.api_surface is not None or not usable_location(f):
            continue
        rows = ranges.get(str(f.file).replace("\\", "/"))
        if not rows:
            continue
        inside = [api for lo, hi, api in rows if lo <= f.line <= hi]
        if inside:
            f = findings[i] = copy.copy(f)  # project-level findings are cached and shared
            f.api_surface = any(inside)


@register("python", "aws_lambda")
class LambdaAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        findings, _ = aws_lambda.scan_project(self.target_path)
        return dedupe(findings)

    def analyze(self) -> ScanResult:
        findings, entry_points = aws_lambda.scan_project(self.target_path)
        notes = ["Lambda handlers are listed under Entry Points."] if entry_points else []
        from checks.py.project import get_project
        from checks.py.rules import lambda_rule_findings
        rule_findings = lambda_rule_findings(get_project(self.target_path), entry_points)
        pl_findings, pl_notes = project_level(self.target_path, self.framework, self.peer_frameworks)
        # Rule findings are not put through `dedupe` (it keys on id/file/line and would drop a
        # distinct finding on the same line); merge collapses their true duplicates.
        code = [f for f in pl_findings if getattr(f, "_code_rule", False)]
        merged = dedupe(findings + [f for f in pl_findings if not getattr(f, "_code_rule", False)])
        merged += rule_findings + code
        stamp_api_surface(merged, entry_points)
        result = ScanResult(
            language=self.language,
            framework=self.framework,
            findings=merged,
            entry_points=entry_points,
            notes=notes + pl_notes,
        )
        result._taint_root = self.target_path  # type: ignore[attr-defined]
        return result
