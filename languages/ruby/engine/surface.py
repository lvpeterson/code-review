"""API-surface decision for Ruby routes (feeds `Route.meta["api_surface"]`).

`rails_api_surface` returns True (an API endpoint), False (a page) or None
(cannot tell; the caller must not stamp the route). Sinatra is never guessed
(`sinatra_api_surface` is always None in this plan); Grape routes are always
API surfaces and are stamped by the caller.
"""
from __future__ import annotations

from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.rails_actions import ResolvedAction, _ACTION_NAME, _view_roots

_API_KEYS = ("json", "xml")
_HTML_KEYS = ("html", "template", "action", "partial", "inline", "file", "layout", "body_template")
_NEUTRAL_KEYS = ("plain", "body", "status", "text", "nothing", "content_type", "location", "head")


def _is_json(v) -> bool:
    return isinstance(v, str) and v.lstrip(":").strip().lower() == "json"


def _templates(project: RubyProject, cls: str, ref: str | None, action: str | None) -> list[str]:
    """Every `app/views/<controller>/<action>.*` file."""
    if not ref or not action or not _ACTION_NAME.fullmatch(action) or "{" in ref or ".." in ref.split("/"):
        return []
    out: list[str] = []
    for root in _view_roots(project, cls):
        d = project.root / root / ref.strip("/")
        try:
            if d.is_dir():
                out += sorted(p.name for p in d.glob(f"{action}.*") if p.is_file())
        except OSError:
            pass
    return out


def _template_kind(name: str) -> str:
    parts = name.split(".")[1:]
    if any(p in _API_KEYS or p == "jbuilder" for p in parts):
        return "api"
    return "html"


def _render_kind(e: Expr) -> str:
    """api | html | other for one `render` call."""
    keys = set(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            keys |= set(a.kwargs)
    if any(k.startswith("<") for k in keys):
        return "other"
    if keys & set(_HTML_KEYS):
        return "html"
    if keys & set(_API_KEYS):
        return "api"
    pos = [a for a in e.args if a.kind != "hash"]
    if pos and all(a.kind in ("sym", "str") for a in pos):
        return "html"          # render :show / render "posts/index"
    return "other"             # render @record / render some_var: not decidable


def _action_kinds(method) -> tuple[list[str], bool]:
    """-> (kinds of every render call, whether the body does anything that
    could produce a non-API response: respond_to / redirect_to / format.html)."""
    kinds: list[str] = []
    other = False
    for s in walk_stmts(method.body):
        for top in stmt_exprs(s):
            for e in expr_tree(top):
                if e.kind != "call":
                    continue
                if e.receiver is None and e.name == "render":
                    kinds.append(_render_kind(e))
                elif e.receiver is None and e.name in ("respond_to", "respond_with", "redirect_to", "redirect_back",
                                                       "send_file", "send_data"):
                    other = True
                elif e.name == "html" and e.receiver is not None:
                    other = True
    return kinds, other


def rails_api_surface(project: RubyProject, route, action: ResolvedAction) -> bool | None:
    cls = action.cls
    ctx = getattr(route, "ctx", None) or {}
    if cls is not None and "ActionController::API" in project.ancestors(cls):
        return True
    if _is_json((ctx.get("defaults") or {}).get("format")):
        return True
    for c in ctx.get("constraints", []):
        if c.get("kind") == "hash" and _is_json((c.get("values") or {}).get("format")):
            return True
    if cls is None:
        return None
    templates = _templates(project, cls, getattr(route, "controller", None), getattr(route, "action", None))
    if any(_template_kind(t) == "html" for t in templates):
        return False
    method = action.method
    if method is None:
        return None            # implicit render of a non-html template, or nothing resolved
    if method.partial:
        return None
    kinds, other = _action_kinds(method)
    if "html" in kinds:
        return False
    if kinds and all(k == "api" for k in kinds) and not templates and not other:
        return True
    return None


def sinatra_api_surface(project: RubyProject, app, route) -> bool | None:
    return None
