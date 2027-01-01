"""Shared plumbing for the Ruby analyzers (rails, sinatra, grape).

`config` and `deps` are analyzers with findings only (no routes; see ROUTELESS).

All of them run on one cached `RubyProject` and one eagerly computed engine:
the first Ruby analyzer that runs in a scan builds every framework's routes,
auth and findings once (`project.cache["rb_engine"]`). Afterwards each
analyzer only reads its slice:

  * route-bound findings go with their route's framework result;
  * ALL gaps and ALL route-less findings (and the notes) go to the first
    analyzer that runs, so each appears in exactly one result and nothing
    created later can be lost (nothing creates gaps after the engine ran);
  * routes of a framework whose analyzer does not run in this scan (forced
    `--framework`, or undetected) are not reported; a note says so;
  * a route-less result (`ROUTELESS`) holds its own findings and notes;
  * the non-HTTP entry points are listed with the first analyzer.

`begin_scan` (called by the enumerator once per scan) drops the cached project
and records which frameworks run and which one is first. Without it (direct
use, tests) the running set is the detected frameworks plus the caller.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

from core.base import BaseFrameworkAnalyzer
from core.models import EntryPoint, Finding, Route, ScanResult
from languages.ruby.detector import ROUTELESS, detect_frameworks
from languages.ruby.engine import entry_points, libraries, project as project_mod
from languages.ruby.engine import rules_idor, rules_taint
from languages.ruby.engine.auth import AuthInfo
from languages.ruby.engine.entries import taint_results
from languages.ruby.engine.project import RubyProject, get_project
from languages.ruby.engine.rails_actions import request_param_names
from languages.ruby.engine.rails_routes import RailsRoute, rails_routes
from languages.ruby.engine.rules_auth import auth_findings, csrf_findings
from languages.ruby.engine.rules_code import code_findings, code_notes
from languages.ruby.engine.rules_inventory import inventory_findings
from languages.ruby.engine.rules_routes import route_rule_findings
from languages.ruby.engine.sinatra_routes import SinatraApp, SinatraRoute, sinatra_apps

FRAMEWORKS = ("rails", "sinatra", "grape")


def cached_rails_routes(project: RubyProject) -> list[RailsRoute]:
    hit = project.cache.get("rb_rails_routes")
    if hit is None:
        hit = project.cache["rb_rails_routes"] = rails_routes(project)
    return hit


def cached_sinatra(project: RubyProject) -> tuple[list[SinatraApp], list[SinatraRoute]]:
    hit = project.cache.get("rb_sinatra")
    if hit is None:
        hit = project.cache["rb_sinatra"] = sinatra_apps(project)
    return hit


def apply_auth(route: Route, info: AuthInfo) -> None:
    route.meta["auth"] = info.as_meta()
    if info.state == "protected":
        route.auth_decorators = [info.source]
    elif info.state == "anonymous":
        route.explicit_access = "PermitAll"


def block_param_names(block) -> list[str]:
    return request_param_names(SimpleNamespace(body=block.body, defaults=block.defaults)) if block is not None else []


def unique(names: list[str]) -> list[str]:
    return list(dict.fromkeys(names))


@dataclass
class Engine:
    running: list[str]
    first: str
    routes: dict[str, list[Route]] = field(default_factory=dict)
    findings: dict[str, list[Finding]] = field(default_factory=dict)
    routeless: list[Finding] = field(default_factory=list)
    gaps: list[tuple[str, int, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    own_notes: dict[str, list[str]] = field(default_factory=dict)    # per route-less result
    entry_points: list[EntryPoint] = field(default_factory=list)


def _scan_state(project: RubyProject, caller: str) -> dict:
    st = project.cache.get("rb_scan")
    if st is None:
        running = list(detect_frameworks(project.root))
        if caller not in running:
            running.append(caller)
        st = project.cache["rb_scan"] = {"running": running, "first": caller}
    return st


def _compute(project: RubyProject, caller: str) -> Engine:
    from languages.ruby import (config_analyzer, deps_analyzer, grape_analyzer, rails_analyzer,
                                sinatra_analyzer)
    st = _scan_state(project, caller)
    running = st["running"]
    eng = Engine(running=running, first=st["first"])
    builders = {"rails": rails_analyzer.build, "sinatra": sinatra_analyzer.build, "grape": grape_analyzer.build}
    for fw in FRAMEWORKS:
        eng.routes[fw] = builders[fw](project, running)
    everything = [r for fw in FRAMEWORKS for r in eng.routes[fw]]
    for name in ROUTELESS:
        eng.routes[name] = []
    found: list[Finding] = []
    for name, rule in (("auth", auth_findings), ("csrf", csrf_findings), ("route", route_rule_findings),
                       ("inventory", inventory_findings)):
        try:
            found += rule(project, everything)
        except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
            project.gap(".", 1, f"ruby {name} rules failed: {type(e).__name__}: {e}")
    try:
        libraries.library_notes(project)
    except Exception as e:  # noqa: BLE001 -- a failed note is a gap, never silence
        project.gap(".", 1, f"ruby library notes failed ({type(e).__name__})")
    results, unreached = [], []
    try:
        results, unreached = taint_results(project, project.cache.get("rb_runs", []))
        found += rules_taint.taint_findings(project, results, unreached, running)
    except Exception as e:  # noqa: BLE001 -- a failed analysis is a gap, never a clean result
        project.gap(".", 1, f"ruby taint analysis failed ({type(e).__name__}): no injection, XSS, path, redirect, "
                            "SSRF, deserialization or log flow was checked")
    try:
        found += rules_idor.idor_findings(project, results, unreached, everything, running)
    except Exception as e:  # noqa: BLE001 -- every route with an id keeps a finding
        project.gap(".", 1, f"ruby IDOR analysis failed ({type(e).__name__}): record lookups were not checked")
        found += rules_idor.unproven_routes(everything, "the analysis failed")
    eng.findings = {fw: [] for fw in FRAMEWORKS}
    for name in ROUTELESS:
        eng.findings[name] = []
    for f in found:
        if f.route is None:
            eng.routeless.append(f)
        else:
            eng.findings[f.route.meta.get("framework", st["first"])].append(f)
    if "config" in running:                  # before the gaps are taken: these rules add their own
        eng.findings["config"], eng.own_notes["config"] = config_analyzer.build(project), list(config_analyzer.NOTES)
    try:                                     # a finding about one route goes with it, any other one to `config`
        for f in code_findings(project, everything):
            if f.route is not None:
                eng.findings[f.route.meta.get("framework", st["first"])].append(f)
            else:
                eng.findings["config"].append(f) if "config" in running else eng.routeless.append(f)
    except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
        project.gap(".", 1, f"ruby code rules failed: {type(e).__name__}: {e}")
    (eng.own_notes["config"] if "config" in running else eng.notes).extend(code_notes(project))
    eng.notes.extend(project.cache.get("rb_notes", []))
    if "deps" in running:
        eng.findings["deps"], eng.own_notes["deps"] = deps_analyzer.build(project)
    try:
        eng.entry_points = entry_points.find(project)
    except Exception as e:  # noqa: BLE001
        project.gap(".", 1, f"ruby entry points could not be listed: {type(e).__name__}: {e}")
    for fw in FRAMEWORKS:
        if fw not in running and eng.routes[fw]:
            eng.notes.append(f"ruby: {fw} code found but not analyzed in this run ({len(eng.routes[fw])} routes)")
    eng.gaps = [(g.file, g.line, g.reason) for g in project.gaps]
    return eng


def engine_for(project: RubyProject, caller: str) -> Engine:
    eng = project.cache.get("rb_engine")
    if eng is None:
        eng = project.cache["rb_engine"] = _compute(project, caller)
    return eng


class RubyAnalyzerBase(BaseFrameworkAnalyzer):
    version_attr: str | None = None
    version_label: str | None = None

    @classmethod
    def begin_scan(cls, target_path, frameworks: list[str]) -> None:
        """Start a fresh scan of `target_path`: rebuild the project and record
        which Ruby analyzers will run (the first one owns gaps/route-less
        findings)."""
        project_mod._PROJECTS.pop(Path(target_path).resolve(), None)
        project = get_project(target_path)
        running = [f for f in frameworks if f in FRAMEWORKS + ROUTELESS]
        if running:
            project.cache["rb_scan"] = {"running": running, "first": running[0]}

    def global_auth_source(self, project: RubyProject):
        return None

    def _engine(self) -> tuple[RubyProject, Engine]:
        project = get_project(self.target_path)
        return project, engine_for(project, self.framework)

    def find_routes(self) -> list[Route]:
        return self._engine()[1].routes[self.framework]

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        _, eng = self._engine()
        out = list(eng.findings[self.framework])
        if self.framework == eng.first:
            out += eng.routeless
        return out

    def analyze(self) -> ScanResult:
        project, eng = self._engine()
        first = self.framework == eng.first
        version = getattr(project.versions, self.version_attr) if self.version_attr else None
        result = ScanResult(
            language=self.language,
            framework=self.framework,
            routes=eng.routes[self.framework],
            findings=self.run_baseline_checks(eng.routes[self.framework]),
            notes=eng.own_notes.get(self.framework, []) + (eng.notes if first else []),
            entry_points=list(eng.entry_points) if first else [],
            global_auth_source=self.global_auth_source(project),
            framework_version=version,
            framework_version_label=self.version_label if version else None,
            framework_version_source=project.versions.sources.get(self.version_attr) if version else None,
            analysis_gaps=list(eng.gaps) if first else [],
        )
        if self.framework in ROUTELESS and any(r.meta.get("api_surface") for rs in eng.routes.values() for r in rs):
            result.api_surface = True        # app-wide settings of an app that serves an API
        return result
