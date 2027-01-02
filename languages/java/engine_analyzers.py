"""Tree-sitter Java engine analyzers: Spring MVC / Spring Data REST (`spring`), WebFlux
(`webflux`), JAX-RS (`jaxrs`), servlets (`servlet`) and the fallback (`java`).

`webflux`, `jaxrs`, `servlet` and `java` are registered here; `spring` is registered by
`spring_combined`, which adds the older `spring_analyzer.py` checks to `SpringEngineAnalyzer`.

All analyzers share one ProjectModel; route discovery and the rule modules run once per
model and the results are cached on `model.cache["engine_results"]`. Each route is in exactly one
result, by its kind. When the framework is forced, the first analyzer running also reports the kinds
whose own analyzer is not running, so nothing is lost. Findings without a route, entry points and project-wide parse problems go to
one owner: the first framework `frameworks.detect` finds (spring, webflux, jaxrs, servlet), else
`java`. So a scan with no build file in which nothing Spring is detected reports them under `java`,
not `spring`; an app is identified as Spring by a Spring web dependency, import or route.
"""
from __future__ import annotations

from pathlib import Path

from checks.javaengine import (entry_points, frameworks, project, routes_jaxrs, routes_servlet,
                               routes_spring, rules_auth, rules_config, rules_coverage, rules_errors,
                               rules_object, rules_parsers, rules_resources, rules_secrets, rules_session,
                               rules_taint, sca)
from checks.javaengine.findings import java_finding
from core.base import BaseFrameworkAnalyzer
from core.models import EntryPoint, Finding, Route, ScanResult
from core.registry import register

_KINDS = ("spring", "webflux", "jaxrs", "servlet", "java")
_NOT_SPRING = ("The presence checks of the older analyzer run for Spring projects only. Object ownership, mass "
               "assignment, sort fields and CORS are checked here by the JAVA- rules, which report less, so no "
               "finding there is not proof of safety.")


# Rule modules without a flow of their own: (name, check(model, routes) -> findings, what is missing if it crashes).
RULE_MODULES: tuple = (
    ("rules_session", rules_session.check, "cookie, session, token and password storage checks are missing"),
    ("sca", sca.check, "dependencies, end-of-life versions, repositories and jar files were not checked"),
    ("rules_object", rules_object.check,
     "object ownership, client-controlled roles, mass assignment and exposed fields were not checked"),
    ("rules_secrets", rules_secrets.check, "hardcoded secrets and plain-HTTP credentials were not checked"),
    ("rules_parsers", rules_parsers.check,
     "the XML parser, deserialization, template output, validation and CDN findings are missing"),
    ("rules_resources", rules_resources.check,
     "the resource, business-flow and external-response findings are missing"),
    ("rules_errors", rules_errors.check, "no logging or error handling finding was checked"),
    ("rules_config", rules_config.check, "configuration was not checked"),
)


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


def _report_verdict(route: Route) -> None:
    """The HTML report reads `auth_state`; without it an annotation that protects nothing shows as
    protection."""
    verdict = route.meta.get("auth")
    if not verdict:
        return
    route.meta["auth_state"] = verdict["state"]
    route.meta["auth_source"] = verdict["source"]
    if verdict["state"] == "unknown":
        route.meta.setdefault("auth_unresolved", verdict["reason"])


def kinds(model) -> list[str]:
    """The analyzers that have something to say about `model`, in `_KINDS` order: each framework
    detected, each kind with routes or findings, and the owner."""
    got = _results(model)
    return [k for k in _KINDS
            if k == got["owner"] or k in got["detected"] or any(got["by_kind"][k])]


def _results(model) -> dict:
    """{"owner": kind, "by_kind": {kind: (routes, findings)}, "detected": [kind]}, computed once
    per model."""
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
        for name, check, missing in RULE_MODULES:
            findings += _guarded(model, name, lambda check=check: check(model, routes), missing=missing)
    for r in routes:
        _report_verdict(r)
    findings += _guarded(model, "rules_coverage", lambda: rules_coverage.check(model, routes))
    for f in findings:
        by_kind[_kind_of(f.route) if f.route is not None else owner][1].append(f)
    cached = model.cache["engine_results"] = {"owner": owner, "by_kind": by_kind,
                                             "detected": [k for k in detected if k in _KINDS]}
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

    def _reported(self) -> list[str]:
        """The kinds this analyzer reports. Detection runs every kind that has something; a forced
        framework does not, so the first analyzer running takes the rest."""
        peers = self.peer_frameworks
        if not peers or peers[0] != self.framework:
            return [self.framework]
        return [k for k in _KINDS if k == self.framework or k not in peers]

    def find_routes(self) -> list[Route]:
        by_kind = _results(self.model)["by_kind"]
        return [r for k in self._reported() for r in by_kind[k][0]]

    def run_baseline_checks(self, routes_: list[Route]) -> list[Finding]:
        by_kind = _results(self.model)["by_kind"]
        return [f for k in self._reported() for f in by_kind[k][1]]

    def _entry_points(self) -> list[EntryPoint]:
        if _results(self.model)["owner"] not in self._reported():
            return []
        model = self.model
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
        peers = self.peer_frameworks
        if peers is not None and "spring" not in peers and not model.unavailable \
                and _results(model)["owner"] in self._reported():
            result.notes.append(_NOT_SPRING)
        return result


class SpringEngineAnalyzer(_EngineAnalyzer):
    framework = "spring"


@register("java", "webflux")
class WebFluxEngineAnalyzer(_EngineAnalyzer):
    framework = "webflux"


@register("java", "jaxrs")
class JaxRsEngineAnalyzer(_EngineAnalyzer):
    framework = "jaxrs"


@register("java", "servlet")
class ServletEngineAnalyzer(_EngineAnalyzer):
    framework = "servlet"


@register("java", "java")
class JavaEngineAnalyzer(_EngineAnalyzer):
    framework = "java"

    def analyze(self) -> ScanResult:
        result = super().analyze()
        if self.peer_frameworks == [self.framework] and not result.routes \
                and all(f.check_id.startswith("JAVA-SCA-") for f in result.findings):   # dependencies are not code
            # nothing to show is not the same as nothing wrong
            files = frameworks.java_sources(self.model) or [
                m.build_file for m in self.model.modules if m.build_file]
            result.findings.append(java_finding(
                "JAVA-FW-001", "low", "Routes not extracted: framework not recognised",
                "No web framework this scanner knows was found in this Java code, so no routes were "
                "listed, and the injection and other code checks run for Spring projects only. Review "
                "this code by hand.", files[0] if files else ".", 1, confidence="REVIEW"))
        return result
