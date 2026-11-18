"""Shared plumbing for the Ruby analyzers (rails, sinatra, grape).

All three run on one cached `RubyProject`. This module owns what they share:
the route-list cache, the file-to-framework classification that decides which
analyzer reports a project gap (or a route-less finding), the auth-to-Route
mapping and the common `analyze()`.

Ownership rule: a file is claimed by grape (a file holding a Grape API), else
sinatra (a file holding a Sinatra app, or `config.ru`), else rails
(`config/routes*`, `app/**`). A file that matches none, or whose framework was
not detected for this scan, goes to the first Ruby analyzer that runs
(`project.cache["first_fw"]`). `project.cache["gaps_owned"]` records every gap
handed out so none appears in two results.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

from checks import idor as idor_checks
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from languages.ruby.detector import detect_frameworks
from languages.ruby.engine.auth import AuthInfo
from languages.ruby.engine.project import RubyProject, get_project
from languages.ruby.engine.rails_actions import request_param_names
from languages.ruby.engine.rails_routes import RailsRoute, rails_routes
from languages.ruby.engine.rules_auth import auth_findings, csrf_findings
from languages.ruby.engine.sinatra_routes import SinatraApp, SinatraRoute, sinatra_apps

_SINATRA_BASES = ("Sinatra::Base", "Sinatra::Application")
_GRAPE_BASES = ("Grape::API", "Grape::API::Instance")
_RAILS_FILE = re.compile(r"(?:^|/)config/routes(?:\.rb|/)|(?:^|/)app/")
_CONFIG_RU = re.compile(r"(?:^|/)config\.ru$")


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


def _framework_files(project: RubyProject) -> dict[str, set[str]]:
    hit = project.cache.get("rb_fw_files")
    if hit is not None:
        return hit
    sinatra: set[str] = set()
    grape: set[str] = set()
    apps, routes = cached_sinatra(project)
    sinatra |= {a.file for a in apps} | {r.file for r in routes}
    for name, info in project.classes.items():
        if info.kind != "class":
            continue
        anc = project.ancestors(name)[1:]
        if any(a in _SINATRA_BASES for a in anc):
            sinatra |= {d.file for d in info.defs}
        if any(a in _GRAPE_BASES for a in anc):
            grape |= {d.file for d in info.defs}
    hit = project.cache["rb_fw_files"] = {"sinatra": sinatra, "grape": grape}
    return hit


def owner_of(project: RubyProject, file: str) -> str | None:
    """The framework that owns `file`, or None (first analyzer to run)."""
    files = _framework_files(project)
    owner = None
    if file in files["grape"]:
        owner = "grape"
    elif file in files["sinatra"] or _CONFIG_RU.search(file):
        owner = "sinatra"
    elif _RAILS_FILE.search(file):
        owner = "rails"
    if owner is None:
        return None
    detected = project.cache.get("rb_detected")
    if detected is None:
        detected = project.cache["rb_detected"] = detect_frameworks(project.root)
    return owner if owner in detected else None


def mine(project: RubyProject, framework: str, file: str) -> bool:
    owner = owner_of(project, file)
    return (owner or project.cache.setdefault("first_fw", framework)) == framework


def claim_gaps(project: RubyProject, framework: str) -> list[tuple[str, int, str]]:
    owned: dict = project.cache.setdefault("gaps_owned", {})
    out: list[tuple[str, int, str]] = []
    for g in project.gaps:
        key = (g.file, g.line, g.reason)
        if owned.get(key, framework) != framework:
            continue
        if mine(project, framework, g.file):
            owned[key] = framework
            out.append(key)
    return out


def apply_auth(route: Route, info: AuthInfo) -> None:
    route.meta["auth"] = info.as_meta()
    if info.state == "protected":
        route.auth_decorators = [info.source]
    elif info.state == "anonymous":
        route.explicit_access = "PermitAll"


def block_param_names(block) -> list[str]:
    return request_param_names(SimpleNamespace(body=block.body)) if block is not None else []


def unique(names: list[str]) -> list[str]:
    return list(dict.fromkeys(names))


class RubyAnalyzerBase(BaseFrameworkAnalyzer):
    version_attr: str | None = None
    version_label: str | None = None

    def build_routes(self, project: RubyProject) -> list[Route]:
        raise NotImplementedError

    def global_auth_source(self, project: RubyProject):
        return None

    def _project(self) -> RubyProject:
        project = get_project(self.target_path)
        project.cache.setdefault("first_fw", self.framework)
        return project

    def find_routes(self) -> list[Route]:
        return self.build_routes(self._project())

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        project = self._project()
        findings: list[Finding] = list(idor_checks.check_id_param_routes(routes))
        for name, rule in (("auth", auth_findings), ("csrf", csrf_findings)):
            try:
                got = rule(project, routes)
            except Exception as e:  # noqa: BLE001 -- a failed rule is a gap, never a clean result
                project.gap(".", 1, f"ruby {name} rules failed: {type(e).__name__}: {e}")
                continue
            # Route-less findings come from whole-project rules that every
            # analyzer calls; each is kept by the framework that owns its file.
            findings += [f for f in got if f.route is not None or mine(project, self.framework, f.file)]
        return findings

    def analyze(self) -> ScanResult:
        project = self._project()
        routes = self.find_routes()
        findings = self.run_baseline_checks(routes)
        version = getattr(project.versions, self.version_attr) if self.version_attr else None
        return ScanResult(
            language=self.language,
            framework=self.framework,
            routes=routes,
            findings=findings,
            global_auth_source=self.global_auth_source(project),
            framework_version=version,
            framework_version_label=self.version_label if version else None,
            analysis_gaps=claim_gaps(project, self.framework),
        )
