"""Generic Python analyzer: Python code with no recognised web framework.
It has no routes; it owns the project-level findings when nothing else does."""
from __future__ import annotations

from checks.py.owner import project_level
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register


@register("python", "generic")
class GenericAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        return []

    def analyze(self) -> ScanResult:
        findings, notes = project_level(self.target_path, self.framework, self.peer_frameworks)
        result = ScanResult(language=self.language, framework=self.framework,
                            findings=findings, notes=notes)
        result._taint_root = self.target_path  # type: ignore[attr-defined]
        return result
