"""Grape analyzer on the shared Ruby engine.

APIs mounted from a Rails `config/routes.rb` are reported here (not in the
rails result): the Rails mount path prefixes their routes and the mount's
route-level auth context (`authenticate :user do mount ... end`) is inherited
by every route under it.
"""
from __future__ import annotations

from core.models import Route
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase, apply_auth, block_param_names, cached_rails_routes
from languages.ruby.engine.auth import AuthInfo
from languages.ruby.engine.auth_rack import resolve_grape_safe
from languages.ruby.engine.grape_routes import grape_routes
from languages.ruby.engine.project import RubyProject


def _mounts(project: RubyProject) -> dict[str, dict]:
    """Grape API (as written in routes.rb) -> {"path", "ctx"} of its Rails mount."""
    out: dict[str, dict] = {}
    for rr in cached_rails_routes(project):
        target = rr.ctx.get("mount")
        if rr.kind != "engine" or not target:
            continue
        if target in out:
            project.gap(rr.file, rr.line, f"Grape API {target} mounted more than once: only the first mount path "
                                          "is evaluated")
            continue
        out[target] = {"path": rr.path, "ctx": rr.ctx}
    return out


def _mount_for(route_path: str, api: str, mounts: dict[str, dict], resolved: dict[str, str]) -> dict | None:
    """The Rails mount a Grape route sits under: its own API's mount, else the
    longest non-root mount path that prefixes the route."""
    own = [m for k, m in mounts.items() if resolved.get(k) == api]
    if own:
        return own[0]
    best = None
    for m in mounts.values():
        mp = "/" + m["path"].strip("/")
        if mp != "/" and (route_path == mp or route_path.startswith(mp + "/")):
            if best is None or len(mp) > len("/" + best["path"].strip("/")):
                best = m
    return best


@register("ruby", "grape")
class GrapeAnalyzer(RubyAnalyzerBase):
    version_attr = "grape"
    version_label = "Grape"

    def build_routes(self, project: RubyProject) -> list[Route]:
        mounts = _mounts(project)
        groutes = grape_routes(project, {k: m["path"] for k, m in mounts.items()})
        resolved = {k: project.resolve_const(k.lstrip(":"), []) or k.lstrip(":") for k in mounts}
        routes: list[Route] = []
        for gr in groutes:
            mount = _mount_for(gr.path, gr.api, mounts, resolved)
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
                      "mount": ("/" + mount["path"].strip("/")) if mount else None, "api_surface": True},
            )
            apply_auth(route, auth)
            routes.append(route)
        return routes
