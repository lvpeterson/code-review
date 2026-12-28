"""Tree-sitter Java engine analyzers: Spring MVC / Spring Data REST (`spring`), WebFlux
(`webflux`), JAX-RS (`jaxrs`), servlets (`servlet`) and the fallback (`java`).

Not registered yet: the legacy `spring_analyzer.py` stays the live analyzer until the plan 4
switch-over, where `@register` decorators are added here and the old module is retired.

All analyzers share one ProjectModel; route discovery and the rule modules run once per
model and the results are cached on `model.cache["engine_results"]`. Each route is in exactly one
result, by its kind. Findings without a route, entry points and project-wide parse problems go to
one owner: the first framework `frameworks.detect` finds (spring, webflux, jaxrs, servlet), else
`java`. So a scan with no build file in which nothing Spring is detected reports them under `java`,
not `spring`; an app is identified as Spring by a Spring web dependency, import or route.
"""
from __future__ import annotations

from pathlib import Path

from checks.javaengine import (entry_points, frameworks, project, routes_jaxrs, routes_servlet,
                               routes_spring, rules_auth, rules_coverage, rules_taint)
from core.base import BaseFrameworkAnalyzer
from core.models import EntryPoint, Finding, Route, ScanResult

_KINDS = ("spring", "webflux", "jaxrs", "servlet", "java")


def _guarded(model, name: str, fn, lost: str = "", missing: str = "its findings are missing"):
    # One crashing rule module must not hide the others; say so in the report.
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        note = (f"{lost} failed ({type(exc).__name__}: {exc}): its routes are not listed and their "
                "authentication was not checked") if lost else \
            f"{name} failed ({type(exc).__name__}: {exc}); {missing}"
        if note not in model.notes:
            model.notes.append(note)
        reason = f"{name} failed ({type(exc).__name__})"
        failures = model.cache.setdefault("failures", [])
        if reason not in failures:
            failures.append(reason)
        return []


def _kind_of(route: Route) -> str:
    kind = route.meta.get("kind")
    return kind if kind in _KINDS else "spring"       # springdata, or no kind


def _discover(model) -> list[Route]:
    """The routes of every extractor; one that crashes does not hide the others."""
    out: list[Route] = []
    for name, key, label, discover in (
            ("routes_spring", "routes_spring", "Spring MVC", routes_spring.discover),
            ("routes_spring", "routes_functional", "functional", routes_spring.discover_functional),
            ("routes_jaxrs", "routes_jaxrs", "JAX-RS", routes_jaxrs.discover),
            ("routes_servlet", "routes_servlet", "Servlet", routes_servlet.discover)):
        def run(discover=discover, key=key):
            try:
                return discover(model)
            except Exception:
                model.cache[key] = []  # later callers must not run into the same crash
                raise

        out += _guarded(model, name, run, f"route discovery ({label})")
    return out


def _results(model) -> dict:
    """{"owner": kind, "by_kind": {kind: (routes, findings)}}, computed once per model."""
    cached = model.cache.get("engine_results")
    if cached is not None:
        return cached
    by_kind: dict[str, tuple[list[Route], list[Finding]]] = {k: ([], []) for k in _KINDS}
    routes = [] if model.unavailable else _discover(model)
    for r in routes:
        by_kind[_kind_of(r)][0].append(r)
    detected = [n for n in _guarded(model, "frameworks", lambda: frameworks.detect(model)) if n != "deps"]
    # a route-less finding always has an owner, also when nothing at all is detected
    owner = next(iter(detected or [k for k in _KINDS if by_kind[k][0]]), "java")
    findings: list[Finding] = []
    if not model.unavailable:
        findings += _guarded(model, "rules_auth", lambda: rules_auth.check(model, routes))
        for r in routes:    # the auth rules crashed: a route without a verdict is not a clean one
            r.meta.setdefault("auth", {"state": "unknown", "source": "",
                                       "reason": "authentication was not resolved", "ignored": False})
        findings += _guarded(model, "rules_taint", lambda: rules_taint.check(model, routes),
                             missing="taint analysis failed and no injection finding was checked")
    findings += _guarded(model, "rules_coverage", lambda: rules_coverage.check(model, routes))
    for f in findings:
        by_kind[_kind_of(f.route) if f.route is not None else owner][1].append(f)
    cached = model.cache["engine_results"] = {"owner": owner, "by_kind": by_kind}
    return cached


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
        return list(_results(self.model)["by_kind"][self.framework][0])

    def run_baseline_checks(self, routes_: list[Route]) -> list[Finding]:
        return list(_results(self.model)["by_kind"][self.framework][1])

    def _entry_points(self) -> list[EntryPoint]:
        model = self.model
        if _results(model)["owner"] != self.framework:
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


class JaxRsEngineAnalyzer(_EngineAnalyzer):
    framework = "jaxrs"


class ServletEngineAnalyzer(_EngineAnalyzer):
    framework = "servlet"


class JavaEngineAnalyzer(_EngineAnalyzer):
    framework = "java"
