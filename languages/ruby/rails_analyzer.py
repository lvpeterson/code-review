"""Rails analyzer on the shared Ruby engine.

Routes come from the routing-DSL evaluator, each resolved to its controller
action (or implicit-render template), with the effective authentication of the
route in `Route.meta["auth"]`. A route that mounts a Grape API is not reported
here: its placeholder is dropped and the Grape routes of that mount appear in
the grape result.
"""
from __future__ import annotations

from core.models import Route
from core.registry import register
from languages.ruby._base import RubyAnalyzerBase, apply_auth, cached_rails_routes, unique
from languages.ruby.engine.auth import AuthInfo, class_events, replay, rails_auth_note, resolve_rails_safe
from languages.ruby.engine.entry_builders import record_rails
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.rails_actions import ResolvedAction, request_param_names, resolve_action
from languages.ruby.engine.rails_routes import RailsRoute
from languages.ruby.engine.surface import rails_api_surface


def _handler(rr: RailsRoute) -> str:
    if rr.controller and rr.action:
        return f"{rr.controller}#{rr.action}"
    if rr.kind in ("mounted-app", "engine"):
        return f"mount {rr.ctx.get('mount') or 'app'}"
    return rr.kind


def _param_names(project: RubyProject, rr: RailsRoute, action: ResolvedAction) -> list[str]:
    names = request_param_names(action.method)
    if action.cls is not None:
        evs, _ = class_events(project, action.cls)
        active, _, _ = replay(evs, rr.action)
        for cb in active:
            m = project.find_method(action.cls, cb.name) if cb.name else None
            names += request_param_names(m)
    return unique(names)


def _route(project: RubyProject, rr: RailsRoute) -> Route:
    try:
        action = resolve_action(project, rr)
        auth = resolve_rails_safe(project, rr, action)
        params = _param_names(project, rr, action)
        try:
            surface = rails_api_surface(project, rr, action)
        except Exception as e:  # noqa: BLE001 -- undecidable surface is not stamped
            project.gap(rr.file, rr.line, f"api surface not determined: {type(e).__name__}: {e}")
            surface = None
    except Exception as e:  # noqa: BLE001 -- unresolved is unknown, never safe
        project.gap(rr.file, rr.line, f"route resolution failed: {type(e).__name__}: {e}")
        action = ResolvedAction(None, None, None, None, None, None)
        auth = AuthInfo("unknown", "none", [f"{type(e).__name__}: {e}"])
        params, surface = [], None
    handler = _handler(rr)
    route = Route(
        path=rr.path if rr.path.startswith("/") else "/" + rr.path,
        methods=[rr.verb],
        handler_name=handler,
        file=rr.file,
        line=rr.line,
        raw_snippet=f"{rr.verb} {rr.path} -> {handler}",
        extra_param_names=params,
        source_file=action.file,
        source_start_line=action.start,
        source_end_line=action.end,
        meta={"framework": "rails", "controller": rr.controller, "action": rr.action, "kind": rr.kind,
              "mount": rr.ctx.get("mount")},
    )
    if surface is not None:
        route.meta["api_surface"] = surface
    if rr.ctx.get("devise"):
        route.meta["devise"] = True
        route.meta["devise_model"] = rr.ctx.get("devise_model")
    if getattr(action, "framework", None) == "devise":
        route.meta["devise_stock"] = True
    apply_auth(route, auth)
    record_rails(project, route, rr, action)
    return route


def _unanalyzed_mount(project: RubyProject, rr: RailsRoute) -> Route:
    """A Grape mount whose grape analyzer does not run in this scan: kept as an
    opaque mounted app with unknown auth, never dropped."""
    target = rr.ctx.get("mount") or "?"
    project.gap(rr.file, rr.line, f"grape api {target} mounted but grape analyzer not run")
    route = Route(path=rr.path if rr.path.startswith("/") else "/" + rr.path, methods=[rr.verb],
                  handler_name=_handler(rr), file=rr.file, line=rr.line,
                  raw_snippet=f"{rr.verb} {rr.path} -> {_handler(rr)}",
                  meta={"framework": "rails", "controller": None, "action": None, "kind": "mounted-app",
                        "mount": target})
    apply_auth(route, AuthInfo("unknown", "none", [f"Grape API {target} is not analyzed in this run"]))
    return route


def build(project: RubyProject, running: list[str]) -> list[Route]:
    out: list[Route] = []
    for rr in cached_rails_routes(project):
        if rr.kind != "engine":
            out.append(_route(project, rr))
        elif "grape" not in running:
            out.append(_unanalyzed_mount(project, rr))
    return out


@register("ruby", "rails")
class RailsAnalyzer(RubyAnalyzerBase):
    version_attr = "rails"
    version_label = "Rails"

    def global_auth_source(self, project: RubyProject):
        return rails_auth_note(project)
