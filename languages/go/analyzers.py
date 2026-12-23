"""One registered analyzer per Go framework, all reading the shared fact model."""

from __future__ import annotations

from typing import Callable

from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.go import (rules_auth, rules_config, rules_crypto, rules_errors, rules_flows, rules_inventory,
                          rules_object, rules_sca, rules_session, rules_taint)
from languages.go.auth import AuthVerdict, resolve
from languages.go.facts import RouteFact
from languages.go.model import GoModel, get_model
from languages.go.routes import to_route
from languages.go.tables import load_tables

# Each later rule module appends its ``check_project(model) -> list[Finding]``.
PROJECT_CHECKS: list[Callable[[GoModel], list[Finding]]] = [
    rules_crypto.check_project, rules_session.check_project, rules_config.check_project,
    rules_errors.check_project, rules_inventory.check_project, rules_sca.check_project]
WATCH_FAILED = "watch facts failed"
FRAMEWORKS = ("net_http", "gin", "echo", "chi", "gorilla_mux", "fiber", "grpc")


class GoAnalyzer(BaseFrameworkAnalyzer):
    def __init__(self, target_path):
        super().__init__(target_path)
        self._triples: list[tuple[RouteFact, Route, AuthVerdict]] = []
        self._orphans: list[str] = []

    def _enumerated(self, model) -> list[str]:
        return model.cache.get("enumerated") or [self.framework]

    def _is_owner(self, model) -> bool:
        return self._enumerated(model)[0] == self.framework

    def _orphan_frameworks(self, model) -> list[str]:
        """Frameworks with routes in the facts but no analyzer in this scan;
        the first enumerated analyzer reports them."""
        if not self._is_owner(model):
            return []
        ran = set(self._enumerated(model))
        return sorted({rf.framework for rf in model.facts.routes} - ran)

    def find_routes(self) -> list[Route]:
        model = get_model(self.target_path)
        tables = load_tables()
        self._triples = []
        self._orphans = self._orphan_frameworks(model)
        mine = {self.framework, *self._orphans}
        for rf in model.facts.routes:
            if rf.framework not in mine:
                continue
            verdict = resolve(rf, model.facts, tables)
            self._triples.append(
                (rf, to_route(rf, model.facts, verdict, degraded=bool(model.degraded)), verdict))
        return [t[1] for t in self._triples]

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        model = get_model(self.target_path)
        findings = rules_auth.check(
            model, self._triples, self.framework, self._orphans, self._is_owner(model))
        findings += rules_taint.check(
            model, self._triples, self.framework, self._orphans, self._is_owner(model))
        findings += rules_object.check(
            model, self._triples, self.framework, self._orphans, self._is_owner(model))
        findings += rules_flows.check(
            model, self._triples, self.framework, self._orphans, self._is_owner(model))
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        model = get_model(self.target_path)
        result.notes = list(model.notes) + [
            f"Go {fw} routes reported under {self.framework} (framework not detected)"
            for fw in self._orphans]
        if self._is_owner(model):
            result.notes += rules_taint.notes(model)
        result.degraded = model.degraded
        return result


class GoConfigAnalyzer(BaseFrameworkAnalyzer):
    """Project-wide Go rules that need no web framework. It adds no routes and is never the owner that reports
    route notes and orphan frameworks (the route analyzers do)."""

    language = "go"
    framework = "config"

    def find_routes(self) -> list[Route]:
        return []

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        model = get_model(self.target_path)
        findings: list[Finding] = []
        for check_project in PROJECT_CHECKS:
            findings += check_project(model)
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        model = get_model(self.target_path)
        # With no route analyzer to carry the model notes, this result must.
        result.notes = list(model.notes) if not model.cache.get("enumerated") else [
            n for n in model.notes if n.startswith(WATCH_FAILED)]
        # Once per scan: the table-date note and the module parser's notes belong to this project-wide analyzer.
        result.notes += rules_sca.notes(model)
        result.degraded = model.degraded
        return result


register("go", "config")(GoConfigAnalyzer)

for _fw in FRAMEWORKS:
    register("go", _fw)(type(f"Go_{_fw}_Analyzer", (GoAnalyzer,), {}))
