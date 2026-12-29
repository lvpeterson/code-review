"""Analyzer registrations for every JavaScript/TypeScript framework on the JS engine.

All analyzers share one ProjectModel (prepared once by the enumerator, so the Node
helper runs once per scan). `_FRAMEWORKS` names, for each framework, how its routes are
discovered, how one route's authentication is resolved and which of its middleware never
denies. The first analyzer that asks computes everything, once per model and always in the
order of that table: all discoveries first, then the resolutions, so no result depends on
which analyzer is asked first. Results are cached on `model.cache`.

Findings tied to a framework's routes (JS-AUTHZ-001, IDOR-001) go to that framework's
analyzer. Project-wide findings (JS-AUTHZ-002, JS-CFG-001, JS-NODE-001, dangerous sinks)
go to the owner, the first JS analyzer that runs in the scan, whatever the detector found,
so a forced `--framework` never drops them.

A crash never makes a route look safe: each discover, resolve and never call is guarded
on its own, and a route whose resolution crashed is `unknown`.
"""
from __future__ import annotations

from pathlib import Path

from checks import idor as idor_checks
from checks.jsengine import (auth, auth_fastify, auth_nestjs, auth_nextjs, project, routes_express, routes_fastify,
                             routes_hono, routes_koa, routes_nestjs, routes_nextjs, routes_node, rules_auth,
                             rules_cors, rules_node)
from checks.jsengine.project import ProjectModel
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register
from languages.javascript.dangerous_sinks import detect_dangerous_sinks

# name -> (discover(model) -> (routes, context), resolve(model, route, context), never(model, context))
_FRAMEWORKS = {
    "express": (routes_express.discover, auth.resolve, rules_auth.event_never_denies),
    "hono": (routes_hono.discover, auth.resolve, rules_auth.event_never_denies),
    "nextjs": (routes_nextjs.discover, auth_nextjs.resolve, auth_nextjs.never),
    "fastify": (routes_fastify.discover, auth_fastify.resolve, auth_fastify.never),
    "koa": (routes_koa.discover, auth.resolve, rules_auth.event_never_denies),
    "nestjs": (routes_nestjs.discover, auth_nestjs.resolve, auth_nestjs.never),
    "node": (routes_node.discover, routes_node.resolve, routes_node.never),
}


def _crash_note(model: ProjectModel, name: str, exc: Exception, effect: str) -> None:
    head = f"{name} failed ({type(exc).__name__}"
    if not any(n.startswith(head) for n in model.notes):
        model.notes.append(f"{head}: {exc}); {effect}")


def _guarded(model: ProjectModel, name: str, fn, default, effect: str = "its findings are missing"):
    # One crashing rule module must not hide the others; say so in the report.
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        _crash_note(model, name, exc, effect)
        return default


def _safe_resolve(framework: str, resolve):
    def run(model: ProjectModel, route: Route, context):
        try:
            return resolve(model, route, context)
        except Exception as exc:  # noqa: BLE001
            _crash_note(model, f"the authentication check of {framework} routes", exc,
                        "each route it failed on is REVIEW")
            why = f"the authentication check crashed ({type(exc).__name__}: {exc})"
            route.explicit_access = None  # nothing it may have declared public counts
            return auth.record(route, auth.AuthState("unknown", why, [why], [route.file]), [])
    return run


def _review(model: ProjectModel, findings: list[Finding]) -> list[Finding]:
    """Findings from helpers that bypass js_finding are REVIEW when the IR is degraded
    or approximate for their file."""
    for f in findings:
        if project.is_review(model, f.file):
            f.confidence = "REVIEW"
    return findings


def _fastify_starts(model: ProjectModel, routes: list[Route]) -> None:
    unproven = [(r.file, r.line) for r in routes if r.meta.get("start_unverified")]
    if unproven:
        file, line = min(unproven)
        many = "s are" if len(unproven) > 1 else " is"
        model.notes.append(
            f"{len(unproven)} Fastify route{many} in an exported plugin that no code registers; the plugin "
            f"is read as the start of the app, which is not proven (for example {file}:{line})")


def _results(model: ProjectModel, target: Path) -> dict:
    """{framework: (routes, findings), "project": findings}, computed once per model.
    "project" holds the findings only the owner reports."""
    cached = model.cache.get("js_results")
    if cached is not None:
        return cached
    found = {fw: _guarded(model, f"routes_{fw}", lambda d=discover: d(model), ([], None),
                          f"{fw} routes are missing from this scan and were not checked")
             for fw, (discover, _, _) in _FRAMEWORKS.items()}
    out: dict = {}
    authz2: dict[tuple[str, int], Finding] = {}
    for fw, (_, resolve, never) in _FRAMEWORKS.items():
        routes, context = found[fw]
        findings: list[Finding] = []
        if context is not None:
            guarded_never = lambda m, c, fw=fw, never=never: _guarded(
                m, f"the never-denying check of {fw}", lambda: never(m, c), [])
            for f in _guarded(model, f"rules_auth ({fw})", lambda: rules_auth.check(
                    model, routes, context, resolve=_safe_resolve(fw, resolve), never=guarded_never), []):
                if f.check_id == "JS-AUTHZ-002":
                    # Never-denying middleware is project-wide: one report per file+line.
                    authz2.setdefault((f.file, f.line), f)
                else:
                    findings.append(f)
        findings += _review(model, _guarded(
            model, "idor", lambda: idor_checks.check_id_param_routes(routes), []))
        out[fw] = (routes, findings)
    _fastify_starts(model, out["fastify"][0] if "fastify" in out else [])
    shared = list(authz2.values())
    shared += _guarded(model, "rules_cors", lambda: rules_cors.check(model), [])
    shared += _guarded(model, "rules_node", lambda: rules_node.check(model), [])
    shared += _review(model, _guarded(
        model, "dangerous_sinks", lambda: detect_dangerous_sinks(target), []))
    out["project"] = shared
    model.cache["js_results"] = out
    return out


def frameworks_with_routes(target: Path) -> set[str]:
    """The frameworks the engine found routes of, whatever the detector saw."""
    results = _results(project.get_model(target), target)
    return {fw for fw in _FRAMEWORKS if results[fw][0]}


def _left_out(model: ProjectModel, target: Path, running: list[str]) -> list[str]:
    """One note for each framework that has routes but does not run in this scan."""
    counts = {fw: len(_results(model, target)[fw][0]) for fw in _FRAMEWORKS if fw not in running}
    return [f"{n} {fw} route{'s' if n > 1 else ''} found, but not reported: only {', '.join(running)} was asked for"
            for fw, n in counts.items() if n]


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
        # The first JS engine analyzer to run in a scan takes the project-wide findings.
        taken = self.model.cache.setdefault("owner_taken", self.framework)
        return taken == self.framework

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
        if self.peer_frameworks is not None and not self.model.cache.get("notes_taken"):
            notes += _left_out(self.model, self.target_path, self.peer_frameworks)
        self.model.cache["notes_taken"] = True
        result.notes = notes
        return result


@register("javascript", "express")
class ExpressAnalyzer(_JsAnalyzer):
    framework = "express"


@register("javascript", "hono")
class HonoAnalyzer(_JsAnalyzer):
    framework = "hono"


@register("javascript", "nextjs")
class NextJSAnalyzer(_JsAnalyzer):
    framework = "nextjs"


@register("javascript", "fastify")
class FastifyAnalyzer(_JsAnalyzer):
    framework = "fastify"


@register("javascript", "koa")
class KoaAnalyzer(_JsAnalyzer):
    framework = "koa"


@register("javascript", "nestjs")
class NestJSAnalyzer(_JsAnalyzer):
    framework = "nestjs"


@register("javascript", "node")
class NodeAnalyzer(_JsAnalyzer):
    framework = "node"
