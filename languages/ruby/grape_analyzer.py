"""Grape analyzer on the shared Ruby engine.

APIs mounted from a Rails `config/routes.rb` are reported here (not in the
rails result): each Rails mount path prefixes their routes (an API mounted at
several paths yields its routes once per path) and the mount's route-level
auth context (`authenticate :user do mount ... end`) is inherited by every
route under that mount. Mounts are keyed by the resolved class, never by the
spelling of the constant.
"""
from __future__ import annotations

from core.models import Route
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase, apply_auth, block_param_names, cached_rails_routes
from languages.ruby.engine.auth import AuthInfo
from languages.ruby.engine.auth_rack import resolve_grape_safe
from languages.ruby.engine.entry_builders import record_grape
from languages.ruby.engine.grape_routes import grape_routes
from languages.ruby.engine.project import RubyProject


def _norm(path: str) -> str:
    return "/" + path.strip("/")


def _mounts(project: RubyProject) -> list[dict]:
    """Every Rails mount of a Grape API: {"cls", "path", "ctx"}, one per
    distinct (resolved class, path)."""
    out: list[dict] = []
    for rr in cached_rails_routes(project):
        target = rr.ctx.get("mount")
        if rr.kind != "engine" or not target:
            continue
        cls = project.resolve_const(target.lstrip(":"), []) or target.lstrip(":")
        if any(m["cls"] == cls and _norm(m["path"]) == _norm(rr.path) for m in out):
            continue
        out.append({"cls": cls, "path": rr.path, "ctx": rr.ctx})
    return out


def _mount_for(route_path: str, api: str, mounts: list[dict]) -> dict | None:
    """The mount a Grape route sits under: among mounts whose path prefixes the
    route (the root mount "/" prefixes only its own API's routes), the longest,
    preferring the route's own API class."""
    best = None
    for m in mounts:
        mp = _norm(m["path"])
        own = m["cls"] == api
        if mp == "/":
            ok = own
        else:
            ok = route_path == mp or route_path.startswith(mp + "/")
        if not ok:
            continue
        key = (len(mp), own)
        if best is None or key > best[0]:
            best = (key, m)
    return best[1] if best else None


def build(project: RubyProject, running: list[str]) -> list[Route]:
    mounts = _mounts(project)
    spec: dict[str, list[str]] = {}
    for m in mounts:
        spec.setdefault(m["cls"], []).append(m["path"])
    routes: list[Route] = []
    for gr in grape_routes(project, spec):
        mount = _mount_for(gr.path, gr.api, mounts)
        handler = f"{gr.api} {gr.verb} {gr.path}"
        try:
            auth = resolve_grape_safe(project, gr, mount_ctx=mount["ctx"] if mount else None)
        except Exception as e:  # noqa: BLE001 -- unresolved is unknown, never safe
            project.gap(gr.file, gr.line, f"route resolution failed: {type(e).__name__}: {e}")
            auth = AuthInfo("unknown", "none", [f"{type(e).__name__}: {e}"])
        route = Route(
            path=gr.path,
            methods=[gr.verb],
            handler_name=handler,
            file=gr.file,
            line=gr.line,
            raw_snippet=handler,
            extra_param_names=block_param_names(gr.block),
            source_file=gr.file,
            source_start_line=gr.line,
            source_end_line=gr.end_line,
            meta={"framework": "grape", "controller": gr.api, "action": None, "kind": "route",
                  "mount": _norm(mount["path"]) if mount else None, "api_surface": True},
        )
        apply_auth(route, auth)
        record_grape(project, route, gr)
        routes.append(route)
    return routes


@register("ruby", "grape")
class GrapeAnalyzer(RubyAnalyzerBase):
    version_attr = "grape"
    version_label = "Grape"
