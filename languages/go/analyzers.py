"""One registered analyzer per Go framework, all reading the shared fact model."""

from __future__ import annotations

from checks import idor as idor_checks
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.go import rules_auth
from languages.go.auth import AuthVerdict, resolve
from languages.go.dangerous_sinks import detect_dangerous_sinks
from languages.go.facts import RouteFact
from languages.go.model import get_model
from languages.go.routes import to_route
from languages.go.tables import load_tables

FRAMEWORKS = ("net_http", "gin", "echo", "chi", "gorilla_mux", "fiber", "grpc")


class GoAnalyzer(BaseFrameworkAnalyzer):
    def __init__(self, target_path):
        super().__init__(target_path)
        self._triples: list[tuple[RouteFact, Route, AuthVerdict]] = []

    def find_routes(self) -> list[Route]:
        model = get_model(self.target_path)
        tables = load_tables()
        self._triples = []
        for rf in model.facts.routes:
            if rf.framework != self.framework:
                continue
            verdict = resolve(rf, model.facts, tables)
            self._triples.append(
                (rf, to_route(rf, model.facts, verdict, degraded=bool(model.degraded)), verdict))
        return [t[1] for t in self._triples]

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        model = get_model(self.target_path)
        findings = rules_auth.check(model, self._triples, self.framework)
        findings += idor_checks.check_id_param_routes(routes)
        # Interim (removed in Plan 2): the dangerous-sink scan runs once per
        # scan, from whichever Go analyzer runs first.
        if not model.cache.get("sinks_done"):
            model.cache["sinks_done"] = True
            findings += detect_dangerous_sinks(self.target_path)
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        model = get_model(self.target_path)
        result.notes = list(model.notes)
        result.degraded = model.degraded
        return result


for _fw in FRAMEWORKS:
    register("go", _fw)(type(f"Go_{_fw}_Analyzer", (GoAnalyzer,), {}))
