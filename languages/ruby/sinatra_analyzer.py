"""Sinatra analyzer on the shared Ruby engine.

Classic and modular apps (and config.ru mount prefixes) are evaluated by
`sinatra_apps`; each route's handler is its own block, and its effective
authentication (filters, helpers, middleware, conditions) is resolved per
route into `Route.meta["auth"]`.
"""
from __future__ import annotations

from core.models import Route
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase, apply_auth, block_param_names, cached_sinatra
from languages.ruby.engine.auth import AuthInfo
from languages.ruby.engine.auth_rack import resolve_sinatra_safe
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.surface import sinatra_api_surface


@register("ruby", "sinatra")
class SinatraAnalyzer(RubyAnalyzerBase):
    version_attr = "sinatra"
    version_label = "Sinatra"

    def build_routes(self, project: RubyProject) -> list[Route]:
        apps, sroutes = cached_sinatra(project)
        by_name = {a.name: a for a in apps}
        routes: list[Route] = []
        for sr in sroutes:
            app = by_name.get(sr.app)
            handler = f"{sr.verb.lower()} '{sr.path}'"
            try:
                auth = resolve_sinatra_safe(project, app, sr)
                surface = sinatra_api_surface(project, app, sr)
            except Exception as e:  # noqa: BLE001 -- unresolved is unknown, never safe
                project.gap(sr.file, sr.line, f"route resolution failed: {type(e).__name__}: {e}")
                auth, surface = AuthInfo("unknown", "none", [f"{type(e).__name__}: {e}"]), None
            route = Route(
                path=sr.path,
                methods=[sr.verb],
                handler_name=handler,
                file=sr.file,
                line=sr.line,
                raw_snippet=handler,
                extra_param_names=block_param_names(sr.block),
                source_file=sr.file,
                source_start_line=sr.line,
                source_end_line=sr.end_line,
                meta={"framework": "sinatra", "controller": sr.app, "action": None, "kind": "route",
                      "mount": sr.prefix or None},
            )
            if surface is not None:
                route.meta["api_surface"] = surface
            apply_auth(route, auth)
            routes.append(route)
        return routes
