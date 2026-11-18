"""Analyzer registrations for Express and Hono on the TypeScript-compiler JS engine.

Both analyzers share one ProjectModel (prepared once by the enumerator, so the Node
helper runs once per scan). Route discovery for both frameworks, the auth rules and the
project-wide rules run once per model; results are cached on `model.cache`. Findings
tied to a framework's routes (JS-AUTHZ-001, IDOR-001) go to that framework's analyzer.
Project-wide findings (JS-AUTHZ-002, JS-CFG-001, dangerous sinks) go to the owner: the
first of express, hono that the detector returned. Next.js stays on its own analyzer.
"""
from __future__ import annotations

from pathlib import Path

from checks import idor as idor_checks
from checks.jsengine import project, routes_express, routes_hono, rules_auth, rules_cors
from checks.jsengine.project import ProjectModel
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.javascript import detector
from languages.javascript.dangerous_sinks import detect_dangerous_sinks

_FRAMEWORKS = ("express", "hono")
_DISCOVER = {"express": routes_express.discover, "hono": routes_hono.discover}


def _owner(model: ProjectModel) -> str | None:
    """The framework that reports project-wide findings, cached on the model."""
    if "owner" not in model.cache:
        found = detector.detect_frameworks(model.root)
        model.cache["owner"] = next((f for f in _FRAMEWORKS if f in found), None)
    return model.cache["owner"]


def _guarded(model: ProjectModel, name: str, fn, default):
    # One crashing rule module must not hide the others; say so in the report.
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        note = f"{name} failed ({type(exc).__name__}: {exc}); its findings are missing"
        if note not in model.notes:
            model.notes.append(note)
        return default


def _results(model: ProjectModel, target: Path) -> dict:
    """{framework: (routes, findings), "project": findings}, computed once per model.
    "project" holds the findings only the owner reports."""
    cached = model.cache.get("js_results")
    if cached is not None:
        return cached
    out: dict = {}
    authz2: dict[tuple[str, int], Finding] = {}
    for fw in _FRAMEWORKS:
        routes, events = _guarded(model, f"routes_{fw}", lambda fw=fw: _DISCOVER[fw](model), ([], {}))
        auth_findings = _guarded(model, "rules_auth", lambda: rules_auth.check(model, routes, events), [])
        findings: list[Finding] = []
        for f in auth_findings:
            if f.check_id == "JS-AUTHZ-002":
                # Never-denying middleware is project-wide: one report per file+line.
                authz2.setdefault((f.file, f.line), f)
            else:
                findings.append(f)
        findings += _guarded(model, "idor", lambda: idor_checks.check_id_param_routes(routes), [])
        out[fw] = (routes, findings)
    shared = list(authz2.values())
    shared += _guarded(model, "rules_cors", lambda: rules_cors.check(model), [])
    shared += _guarded(model, "dangerous_sinks", lambda: detect_dangerous_sinks(target), [])
    out["project"] = shared
    model.cache["js_results"] = out
    return out


class _JsAnalyzer(BaseFrameworkAnalyzer):
    language = "javascript"

    def __init__(self, target_path: Path):
        super().__init__(target_path)
        self._model: ProjectModel | None = None

    @property
    def model(self) -> ProjectModel:
        if self._model is None:
            self._model = project.get_model(self.target_path)
        return self._model

    def _owns_project_findings(self) -> bool:
        owner = _owner(self.model)
        if owner is None:
            # Forced with --framework and nothing detected: the first analyzer to run takes them.
            taken = self.model.cache.setdefault("owner_taken", self.framework)
            return taken == self.framework
        return owner == self.framework

    def find_routes(self) -> list[Route]:
        return list(_results(self.model, self.target_path)[self.framework][0])

    def run_baseline_checks(self, routes_: list[Route]) -> list[Finding]:
        res = _results(self.model, self.target_path)
        findings = list(res[self.framework][1])
        if self._owns_project_findings():
            findings += res["project"]
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.degraded = self.model.degraded
        # Model notes describe the whole scan: the first analyzer to report takes them.
        # Rule-crash notes are added while results compute, so read them after analyze().
        notes = [] if self.model.cache.get("notes_taken") else list(self.model.notes)
        self.model.cache["notes_taken"] = True
        result.notes = notes
        return result


@register("javascript", "express")
class ExpressAnalyzer(_JsAnalyzer):
    framework = "express"


@register("javascript", "hono")
class HonoAnalyzer(_JsAnalyzer):
    framework = "hono"
