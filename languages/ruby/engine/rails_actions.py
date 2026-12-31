"""Resolve a Rails route to the controller action's source.

`resolve_action` maps `RailsRoute.controller` / `.action` to a controller
class (`RubyProject.controller_for` + `resolve_const`), then to its public
method (`find_method`; a private or protected method of that name is not an
action). With no method, the first `app/views/<controller>/<action>.*` file
is the implicit-render template. Anything unresolved is a project gap and
never a clean negative:

  * class missing, or no method and no template -> gap
    "route target <ref>#<action> not found" and an all-None result;
  * class partial (syntax errors) or dynamic (`method_missing`,
    `define_method`) and the method not found -> the class is returned with
    gap "route target <ref>#<action> in a partially analyzed class"; callers
    must treat the action as unknown.

`request_param_names` lists the literal keys of `params[...]`,
`params.fetch/require/dig(...)` reads in a method body (first key only for
`dig`; `params[:a][:b]` yields `a`), in order of first appearance.

This module does not import `rails_routes` at runtime (it re-exports from
here), so `RailsRoute` is only a type here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from core.fsutil import read_text_safe
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, kw_exprs, default_stmts
from languages.ruby.engine.project import RubyProject

if TYPE_CHECKING:  # pragma: no cover
    from languages.ruby.engine.rails_routes import RailsRoute

_ACTION_NAME = re.compile(r"[\w\-]+")


@dataclass
class ResolvedAction:
    cls: str | None
    method: MethodIR | None
    template: str | None
    file: str | None
    start: int | None
    end: int | None
    framework: str | None = None     # "devise": stock framework controller, no project source


_NONE = (None, None, None, None, None, None)


def _view_roots(project: RubyProject, cls: str) -> list[str]:
    """`app/views` directories (relative to the scan root) to search: the
    one beside the controller's own `app/controllers`, then the app's."""
    roots: list[str] = []
    info = project.classes.get(cls)
    for d in (info.defs if info is not None else []):
        if "/app/controllers/" in d.file:
            roots.append(d.file.rsplit("/app/controllers/", 1)[0] + "/app/views")
    roots.append("app/views")
    return list(dict.fromkeys(roots))


def _find_template(project: RubyProject, cls: str, ref: str, action: str) -> str | None:
    if not _ACTION_NAME.fullmatch(action) or "{" in ref or ".." in ref.split("/"):
        return None
    for root in _view_roots(project, cls):
        d = project.root / root / ref.strip("/")
        try:
            hits = sorted(p.name for p in d.glob(f"{action}.*") if p.is_file()) if d.is_dir() else []
        except OSError:
            hits = []
        if hits:
            return f"{root}/{ref.strip('/')}/{hits[0]}"
    return None


def resolve_action(project: RubyProject, route: "RailsRoute") -> ResolvedAction:
    ref, action = route.controller, route.action
    if route.kind != "action" or ref is None or action is None:
        return ResolvedAction(*_NONE)       # redirect / mounted app / dynamic target (gapped by the walker)
    target = f"{ref}#{action}"
    cls = None if "{" in ref else project.resolve_const(project.controller_for(ref), [])
    if cls is None and route.ctx.get("devise") and ref.startswith("devise/"):
        return ResolvedAction(*_NONE, framework="devise")
    if cls is None:
        project.gap(route.file, route.line, f"route target {target} not found")
        return ResolvedAction(*_NONE)
    m = project.find_method(cls, action)
    if m is not None and m.visibility in ("public", "unknown"):
        if m.visibility == "unknown":
            project.gap(route.file, route.line, f"visibility of {cls}#{action} not determined")
        if m.partial:
            project.gap(route.file, route.line, f"route target {target} method partially analyzed")
        return ResolvedAction(cls, m, None, m.file, m.line, m.end_line)
    template = _find_template(project, cls, ref, action)
    tfile = tstart = tend = None
    if template is not None:
        text = read_text_safe(project.root / template)
        tfile, tstart, tend = template, 1, max(1, len(text.splitlines()))
    if project.classes[cls].partial or project.is_dynamic(cls):
        project.gap(route.file, route.line, f"route target {target} in a partially analyzed class")
        return ResolvedAction(cls, None, template, tfile, tstart, tend)
    if template is None:
        project.gap(route.file, route.line, f"route target {target} not found")
        return ResolvedAction(*_NONE)
    return ResolvedAction(cls, None, template, tfile, tstart, tend)


# ---- request params ----
def _is_params(e: Expr | None) -> bool:
    if e is None or e.kind != "call" or e.name != "params" or e.args:
        return False
    r = e.receiver
    return r is None or r.kind == "self" or (r.kind == "call" and r.name == "request" and r.receiver is None)


def _key(e: Expr) -> str | None:
    return str(e.value) if e.kind in ("str", "sym") and e.value is not None else None


def request_param_names(method: MethodIR | None) -> list[str]:
    if method is None:
        return []
    out: list[str] = []

    def ex(e: Expr | None) -> None:
        if e is None:
            return
        if e.kind == "call" and e.args and _is_params(e.receiver) and e.name in ("[]", "fetch", "require", "dig"):
            k = _key(e.args[0])
            if k is not None and k not in out:
                out.append(k)
        ex(e.receiver)
        for a in e.args:
            ex(a)
        for a in kw_exprs(e):
            ex(a)
        for a in e.parts:
            ex(a)
        ex(e.block_pass)
        if e.block is not None:
            for s in default_stmts(e.block) + e.block.body:
                st(s)

    def st(s: Stmt) -> None:
        ex(s.target)
        ex(s.expr)
        ex(s.cond)
        for x in (*s.then, *s.orelse):
            st(x)
        for r in s.rescues:
            for x in r.body:
                st(x)
        for x in s.ensure:
            st(x)

    for s in default_stmts(method) + method.body:
        st(s)
    return out
