"""Analyzer registrations for every JavaScript/TypeScript framework on the JS engine.

All analyzers share one ProjectModel (prepared once by the enumerator, so the Node
helper runs once per scan). `_FRAMEWORKS` names, for each framework, how its routes are
discovered, how one route's authentication is resolved and which of its middleware never
denies. The first analyzer that asks computes everything, once per model and always in the
order of that table: all discoveries first, then the resolutions, so no result depends on
which analyzer is asked first. Results are cached on `model.cache`.

Findings tied to a framework's routes (JS-AUTHZ-001, IDOR-001) go to that framework's
analyzer. Project-wide findings (JS-AUTHZ-002, JS-AUTHZ-004 to -006, JS-CFG-001, JS-INJ-*, JS-PATH-001,
JS-SSRF-001, JS-REDIR-001, JS-XSS-*, JS-LOG-001, JS-PROTO-001, JS-RES-004, JS-DESER-001, JS-XXE-001,
JS-NODE-001)
go to the owner, the first JS analyzer that runs in the scan, whatever the detector found,
so a forced `--framework` never drops them.

A crash never makes a route look safe: each discover, resolve and never call is guarded
on its own, and a route whose resolution crashed is `unknown`.
"""
from __future__ import annotations

import re
from pathlib import Path

from checks import idor as idor_checks
from checks.jsengine import (auth, auth_fastify, auth_nestjs, auth_nextjs, project, routes_express, routes_fastify,
                             routes_hono, routes_koa, routes_nestjs, routes_nextjs, routes_node, rules_auth,
                             rules_cors, rules_injection, rules_node, rules_objects,
                             rules_output, rules_places, rules_records, taint)
from checks.jsengine.common import mark_test_routes, unrun
from checks.jsengine.exprs import is_test_file
from checks.jsengine.project import ProjectModel
from core import failures
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.registry import register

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


def _crashed(model: ProjectModel, framework: str, name: str, exc: Exception, effect: str) -> None:
    """Note a crash and keep it for `postprocess`, once for each step and kind of error. The error's own
    text stays out: it can hold scanned source."""
    if failures.RERAISE or isinstance(exc, MemoryError):
        raise exc
    note = f"{name} failed ({type(exc).__name__}); {effect}"
    if note not in model.notes:
        model.notes.append(note)
        model.cache.setdefault("js_crashes", []).append((framework, name, effect, exc))


def postprocess(results: list[ScanResult]) -> list[ScanResult]:
    """Add a failed part for each step that crashed inside an analyzer: what it did not check must not
    pass for clean."""
    models = {id(r.js_model): r.js_model for r in results if getattr(r, "js_model", None) is not None}
    return results + [failures.noted_failure("javascript", framework, name, effect, exc)
                      for model in models.values()
                      for framework, name, effect, exc in model.cache.get("js_crashes", [])]


def _guarded(model: ProjectModel, name: str, fn, default, effect: str = "its findings are missing",
             framework: str = "all frameworks"):
    # One crashing rule module must not hide the others; say so in the report.
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        _crashed(model, framework, name, exc, effect)
        return default


def _safe_resolve(framework: str, resolve):
    def run(model: ProjectModel, route: Route, context):
        try:
            return resolve(model, route, context)
        except Exception as exc:  # noqa: BLE001
            _crashed(model, framework, f"the authentication check of {framework} routes", exc,
                     "each route it failed on is REVIEW")
            why = f"the authentication check crashed ({type(exc).__name__})"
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
                          f"{fw} routes are missing from this scan and were not checked", fw)
             for fw, (discover, _, _) in _FRAMEWORKS.items()}
    out: dict = {}
    authz2: dict[tuple[str, int], Finding] = {}
    for fw, (_, resolve, never) in _FRAMEWORKS.items():
        routes, context = found[fw]
        findings: list[Finding] = []
        if context is not None:
            guarded_never = lambda m, c, fw=fw, never=never: _guarded(
                m, f"the never-denying check of {fw}", lambda: never(m, c), [], framework=fw)
            for f in _guarded(model, f"rules_auth ({fw})", lambda: rules_auth.check(
                    model, routes, context, resolve=_safe_resolve(fw, resolve), never=guarded_never), [], framework=fw):
                if f.check_id == "JS-AUTHZ-002":
                    # Never-denying middleware is project-wide: one report per file+line.
                    authz2.setdefault((f.file, f.line), f)
                else:
                    findings.append(f)
        findings += _review(model, _guarded(
            model, "idor", lambda: idor_checks.check_id_param_routes(routes), [], framework=fw))
        out[fw] = (routes, findings)
    _fastify_starts(model, out["fastify"][0] if "fastify" in out else [])
    shared = list(authz2.values())
    shared += _guarded(model, "rules_cors", lambda: rules_cors.check(model), [])
    shared += _guarded(model, "rules_node", lambda: rules_node.check(model), [])
    shared += _guarded(model, "rules_injection", lambda: rules_injection.check(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), [], "injection was not checked")
    shared += _guarded(model, "rules_places", lambda: rules_places.check(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), [],
        "paths, outbound addresses, redirects and headers were not checked")
    shared += _guarded(model, "rules_output", lambda: rules_output.check(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), [], "cross-site scripting and logs were not checked")
    shared += _guarded(model, "rules_objects", lambda: rules_objects.check(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), [],
        "prototype pollution, regular expressions, deserialization and XML entities were not checked")
    shared += _guarded(model, "rules_records", lambda: rules_records.check(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), [],
        "ownership of records, mass assignment and exposed fields were not checked")
    _guarded(model, "mark_test_routes", lambda: mark_test_routes(
        model, [r for fw in _FRAMEWORKS for r in out[fw][0]]), None)
    for fw in _FRAMEWORKS:
        out[fw][0].sort(key=lambda r: bool(r.meta.get("test_code")))
    out["project"] = shared
    model.cache["js_results"] = out
    return out


def _untraced(route: Route) -> bool:
    """Is the route on an object that was not traced to an app? Several frameworks may then list it,
    or it may be no route at all (`cache.get(key, load)`). Plain Node servers have only this kind,
    and no other framework claims them."""
    return bool(route.meta.get("router_unresolved")) and route.meta.get("framework") != "node"


def _spot(route: Route) -> tuple[str, int]:
    return route.file, route.line


def frameworks_with_routes(target: Path, named=()) -> set[str]:
    """The frameworks to run besides the `named` ones: those the engine traced a route of. Untraced
    routes alone run a framework only when no manifest or import names one and nothing was traced,
    and then only as far as it takes to list each place once."""
    results = _results(project.get_model(target), target)
    found = {fw for fw in _FRAMEWORKS if any(not _untraced(r) for r in results[fw][0])}
    if not (set(named) | found) - {"node"}:
        covered = {_spot(r) for fw in found | (set(named) & set(_FRAMEWORKS)) for r in results[fw][0]}
        for fw in _FRAMEWORKS:
            spots = {_spot(r) for r in results[fw][0]}
            if spots - covered:
                found.add(fw)
                covered |= spots
    return found


def _listed(model: ProjectModel, target: Path, running: list[str]) -> dict:
    """{framework: (routes, findings)} of the frameworks that run, with each untraced route listed by
    one of them: none where another traced a route on the same line, else one that does not call it
    protected, the first of the table."""
    results = _results(model, target)
    order = [fw for fw in _FRAMEWORKS if fw in running]
    owner: dict = {}
    for i, fw in enumerate(order):
        for r in results[fw][0]:
            protected = (r.meta.get("auth") or {}).get("state") == "protected"
            rank = (_untraced(r), protected, i)
            if _spot(r) not in owner or rank < owner[_spot(r)][0]:
                owner[_spot(r)] = (rank, fw)
    out = {}
    for fw in order:
        routes, findings = results[fw]
        kept = [r for r in routes if not _untraced(r) or owner[_spot(r)][1] == fw]
        gone = {_spot(r) for r in routes} - {_spot(r) for r in kept}
        out[fw] = (kept, [f for f in findings if (f.file, f.line) not in gone])
    return out


def _left_out(model: ProjectModel, target: Path, running: list[str]) -> list[str]:
    """One note for each framework that has routes but does not run in this scan, and one for the
    untraced routes that no framework of the scan lists."""
    results = _results(model, target)
    counts = {fw: sum(not _untraced(r) for r in results[fw][0]) for fw in _FRAMEWORKS if fw not in running}
    notes = [f"{n} {fw} route{'s' if n > 1 else ''} found, but not reported: only {', '.join(running)} was asked for"
             for fw, n in counts.items() if n]
    covered = {_spot(r) for fw in _FRAMEWORKS for r in results[fw][0] if fw in running or not _untraced(r)}
    lost = sorted({_spot(r) for fw in _FRAMEWORKS if fw not in running for r in results[fw][0]} - covered)
    if lost:
        where = ", ".join(f"{file}:{line}" for file, line in lost[:5]) + (", ..." if len(lost) > 5 else "")
        notes.append(f"{len(lost)} place{'s' if len(lost) > 1 else ''} that may register a route, not listed: "
                     f"the object was not traced to an app of a framework this scan runs ({where})")
    return notes


def _analysis_gaps(model: ProjectModel, notes: list[str]) -> list[tuple[str, int, str]]:
    """The places where routes may be missing from the list: those the engine kept, and each note that
    names one (test files the app cannot load are left out); and what the data-flow analysis did not
    follow. Test files come last."""
    gaps = dict(model.cache.get("js_route_gaps", {}))
    gaps.update(model.cache.get("js_unread", {}))
    for note in notes:
        m = re.match(r"(.+?):(\d+): (.*not (?:be )?listed.*)", note)
        if m and not unrun(model, m[1]):
            gaps.setdefault((m[1], int(m[2]), m[3]))
    found = set(gaps)
    found.update(_guarded(model, "data-flow gaps", lambda: taint.gaps(model), []))
    return sorted(found, key=lambda g: (is_test_file(g[0]), g))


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

    def _own(self) -> tuple[list[Route], list[Finding]]:
        """This framework's routes and findings; in a scan of several, without what another one lists."""
        if self.peer_frameworks is None:
            return _results(self.model, self.target_path)[self.framework]
        return _listed(self.model, self.target_path, [*self.peer_frameworks, self.framework])[self.framework]

    def find_routes(self) -> list[Route]:
        return list(self._own()[0])

    def run_baseline_checks(self, routes_: list[Route]) -> list[Finding]:
        findings = list(self._own()[1])
        if self._owns_project_findings():
            findings += _results(self.model, self.target_path)["project"]
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.degraded = self.model.degraded
        # Model notes describe the whole scan: the first analyzer to report takes them.
        # Rule-crash notes are added while results compute, so read them after analyze().
        notes = [] if self.model.cache.get("notes_taken") else list(self.model.notes)
        if self.peer_frameworks is not None and not self.model.cache.get("notes_taken"):
            notes += _left_out(self.model, self.target_path, self.peer_frameworks)
        if not self.model.cache.get("notes_taken"):
            result.analysis_gaps = _analysis_gaps(self.model, notes)
        self.model.cache["notes_taken"] = True
        result.notes = notes
        result.js_model = self.model  # for `postprocess`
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
