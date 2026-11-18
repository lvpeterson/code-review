"""Tree-sitter Java engine analyzers for Spring MVC / Spring Data REST (`spring`) and
WebFlux (`webflux`).

Not registered yet: the legacy `spring_analyzer.py` stays the live analyzer until the plan 4
switch-over, where `@register` decorators are added here and the old module is retired.

Both analyzers share one ProjectModel; route discovery and the rule modules run once per
model and the results are cached on `model.cache["engine_results"]`.
"""
from __future__ import annotations

from pathlib import Path

from checks.javaengine import entry_points, project, routes_spring, rules_auth
from core.base import BaseFrameworkAnalyzer
from core.models import EntryPoint, Finding, Route, ScanResult

_KINDS = ("spring", "webflux")
_WEB_ARTIFACTS = ("spring-webmvc", "spring-boot-starter-web")
_FLUX_ARTIFACTS = ("spring-webflux", "spring-boot-starter-webflux")


def _guarded(model, name: str, fn):
    # One crashing rule module must not hide the others; say so in the report.
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        note = f"{name} failed ({type(exc).__name__}: {exc}); its findings are missing"
        if note not in model.notes:
            model.notes.append(note)
        reason = f"{name} failed ({type(exc).__name__})"
        failures = model.cache.setdefault("failures", [])
        if reason not in failures:
            failures.append(reason)
        return []


def _kind_of(route: Route) -> str:
    return "webflux" if route.meta.get("kind") == "webflux" else "spring"


def _owner(model, routes_by_kind: dict[str, list[Route]]) -> str:
    """Analyzer that reports route-less findings and entry points: spring unless the project is
    recognisably WebFlux-only (WebFlux routes or a WebFlux dependency, and no Spring MVC)."""
    if routes_by_kind["spring"] or any(model.has_artifact(a) for a in _WEB_ARTIFACTS):
        return "spring"
    if routes_by_kind["webflux"] or any(model.has_artifact(a) for a in _FLUX_ARTIFACTS):
        return "webflux"
    return "spring"


def _results(model) -> dict[str, tuple[list[Route], list[Finding]]]:
    """{kind: (routes, findings)} for spring / webflux, computed once per model."""
    cached = model.cache.get("engine_results")
    if cached is not None:
        return cached
    out: dict[str, tuple[list[Route], list[Finding]]] = {k: ([], []) for k in _KINDS}
    if model.unavailable:
        model.cache["engine_results"] = out
        return out
    routes = (_guarded(model, "routes_spring", lambda: routes_spring.discover(model))
              + _guarded(model, "routes_spring", lambda: routes_spring.discover_functional(model)))
    for r in routes:
        out[_kind_of(r)][0].append(r)
    owner = _owner(model, {k: out[k][0] for k in _KINDS})
    findings = _guarded(model, "rules_auth", lambda: rules_auth.check(model, routes))
    for f in findings:
        kind = _kind_of(f.route) if f.route is not None else owner
        out[kind][1].append(f)
    model.cache["engine_results"] = out
    return out


class _EngineAnalyzer(BaseFrameworkAnalyzer):
    language = "java"

    def __init__(self, target_path: Path):
        super().__init__(target_path)
        self._model = None

    @property
    def model(self):
        if self._model is None:
            self._model = project.get_model(self.target_path)
        return self._model

    def find_routes(self) -> list[Route]:
        return list(_results(self.model)[self.framework][0])

    def run_baseline_checks(self, routes_: list[Route]) -> list[Finding]:
        return list(_results(self.model)[self.framework][1])

    def _entry_points(self) -> list[EntryPoint]:
        model = self.model
        res = _results(model)
        if _owner(model, {k: res[k][0] for k in _KINDS}) != self.framework:
            return []
        return list(_guarded(model, "entry_points", lambda: entry_points.find(model)))

    def analyze(self) -> ScanResult:
        result = super().analyze()
        model = self.model
        if model.unavailable:
            result.degraded = model.unavailable
            note = f"Java not analyzed: {model.unavailable}"
            if note not in model.notes:
                model.notes.append(note)
        else:
            result.entry_points = self._entry_points()
        result.api_surface = (any(r.meta.get("api_surface") for r in result.routes)
                              if result.routes else None)
        failures = model.cache.get("failures")
        if failures and not result.degraded:
            # A crashed module means missing findings: say so on every analyzer's result.
            result.degraded = "Java engine step failed: " + "; ".join(failures)
        # Model notes describe the whole scan, collected after every step ran (an entry-point
        # crash adds its note late): each analyzer reports the notes added since the last took.
        taken = model.cache.get("notes_taken", 0)
        result.notes = list(model.notes[taken:])
        model.cache["notes_taken"] = len(model.notes)
        return result


class SpringEngineAnalyzer(_EngineAnalyzer):
    framework = "spring"


class WebFluxEngineAnalyzer(_EngineAnalyzer):
    framework = "webflux"
