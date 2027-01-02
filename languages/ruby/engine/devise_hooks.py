"""Devise redirects to what a path hook of a controller returns: each returned value is a `redirect_to` target.

The hook is evaluated with every returned value marked as a redirect; its parameters are records, so a column of
one is stored data (REVIEW). It is certain
only where Devise is known to call it: in a subclass of a Devise controller, and for sign in and sign out in what
`ApplicationController` has. Devise's other controllers define the other hooks themselves, over the parent's."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace

from languages.ruby.engine.ir import Expr, Stmt, default_stmts
from languages.ruby.engine.libraries import controller_class, gems
from languages.ruby.engine.route_names import _project_names
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint import Env, Frame, Hit, evaluate, mentioned
from languages.ruby.engine.taint_values import Value

MARK = "__devise_redirect__"
HOOKS = frozenset(f"after_{n}_path_for" for n in (
    "sign_in", "sign_out", "sign_up", "inactive_sign_up", "update", "resetting_password", "confirmation",
    "omniauth_failure", "accept", "invite"))
# the hooks no controller of Devise defines: the application's own is the one called
APP_HOOKS = frozenset({"after_sign_in_path_for", "after_sign_out_path_for"})
# these are given the name of a scope, not a record
SCOPE_HOOKS = frozenset({"after_sign_out_path_for", "after_omniauth_failure_path_for"})
UNKNOWN_CALLER = "Devise is not known to call this hook of this controller"
# these hand a full URL they are given back as it is
_ASSET_PATHS = frozenset(f"{n}_path" for n in "asset image javascript stylesheet video audio font".split())


def _marked(e: Expr | None, hook: str) -> Expr | None:
    """`e` with each value it may give marked, so that each is judged by itself."""
    if e is None or e.kind == "call" and e.name == MARK:
        return e
    if e.kind == "call" and e.receiver is not None and len(e.args) == 1:
        if e.name in ("||", "or"):
            return replace(e, receiver=_marked(e.receiver, hook), args=[_marked(e.args[0], hook)])
        if e.name in ("&&", "and"):
            return replace(e, args=[_marked(e.args[0], hook)])
    if e.kind == "other":
        if e.value == "conditional" and len(e.args) == 3:
            return replace(e, args=[e.args[0], *(_marked(a, hook) for a in e.args[1:])])
        if e.value in ("if_modifier", "unless_modifier") and len(e.args) == 2:
            return replace(e, args=[_marked(e.args[0], hook), e.args[1]])
        if e.value in ("return", "parenthesized_statements") and e.args:
            return replace(e, args=[*e.args[:-1], _marked(e.args[-1], hook)])
    return Expr("call", e.line, name=MARK, args=[e], value=hook)


def _tail(stmts: list, hook: str) -> None:
    """Mark the value of the last statement, in place."""
    if not stmts:
        return
    s = stmts[-1]
    if s.kind in ("expr", "return"):
        s.expr = _marked(s.expr, hook)
    elif s.kind in ("assign", "opassign") and s.target is not None and s.target.kind in ("lvar", "ivar"):
        stmts.append(Stmt("expr", s.line, expr=Expr("call", s.line, name=MARK, args=[s.target], value=hook)))
    elif s.kind == "if":
        _tail(s.then, hook)
        _tail(s.orelse, hook)
    elif s.kind == "case":
        for clause in s.then:
            _tail(clause.then, hook)
        _tail(s.orelse, hook)
    elif s.kind == "begin":
        _tail(s.orelse or s.then, hook)
        for r in s.rescues:
            _tail(r.body, hook)


def _returns(stmts: list, hook: str) -> None:
    """Mark every `return` under `stmts`, those inside blocks too."""
    todo = list(stmts)
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            if x.kind == "return":
                x.expr = _marked(x.expr, hook)
            todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
            todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
            continue
        if x.kind == "other" and x.value == "return":
            x.args = [_marked(a, hook) for a in x.args]
        todo += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        todo += x.block.body if x.block is not None else []


def _in_app(project, stmts: list) -> None:
    """What a route helper `x_path(..)` is given only fills a route of this application: it cannot name another target.
    Empty those calls, unless the project gives that name a meaning of its own."""
    own = _project_names(get_resolver(project))
    todo = list(stmts)
    while todo:
        x = todo.pop()
        if isinstance(x, Stmt):
            todo += [y for y in (x.target, x.expr, x.cond) if y is not None]
            todo += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
            continue
        if x.kind == "call" and x.receiver is None and x.name.endswith("_path") and x.name not in _ASSET_PATHS \
                and x.name not in own:
            x.args, x.kwargs = [], {}
        todo += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        todo += x.block.body if x.block is not None else []


def _variables(project, m) -> None:
    """A variable the hook reads and does not set is filled elsewhere, which is not followed."""
    found = mentioned(m.body)
    stmts = list(m.body)
    written: set = set()
    while stmts:
        s = stmts.pop()
        if s.kind in ("assign", "opassign") and s.target is not None and s.target.kind == "ivar":
            written.add(str(s.target.value))
        stmts += [*s.then, *s.orelse, *s.ensure, *(x for r in s.rescues for x in r.body)]
    other = sorted({str(x.value) for x in found if x.kind == "ivar"} - written)
    if other:
        project.gap(m.file, m.line, f"taint: `{m.name}` reads {', '.join(other[:3])}, set elsewhere; what Devise "
                                    "redirects to is not followed there")


def _hooks(project) -> list:
    """[(method, class it runs in, certain)] for each hook a controller has, once per definition."""
    app = "ApplicationController"
    found: dict = {}
    for cls in sorted(project.classes):
        info = project.classes[cls]
        if info.kind != "class" or not controller_class(project, cls, info.defs[0].file):
            continue
        devise = any(a.startswith("Devise::") or a == "DeviseController" for a in project.ancestors(cls))
        for name in sorted(HOOKS):
            m = project.find_method(cls, name)
            if m is None:
                continue
            certain = devise or name in APP_HOOKS and app in project.classes and project.find_method(app, name) is m
            at = (m.file, m.line)
            if at not in found or certain and not found[at][2]:
                found[at] = (m, cls, certain)
    return [found[at] for at in sorted(found)]


def _records(project, m) -> Env:
    """The hook's parameters as records; of the one model that uses `devise`, where there is just one."""
    if m.name in SCOPE_HOOKS:
        return Env()
    models = [c for c in project.classes
              if any(s.expr is not None and s.expr.kind == "call" and s.expr.name == "devise"
                     for _, s in project.class_body(c))]
    record = Value({}, "record", models[0] if len(models) == 1 else None)
    return Env({p.lstrip("*&").rstrip(":"): record for p in m.params})


def hook_hits(project) -> list[Hit]:
    from languages.ruby.engine.entries import REQUEST_KINDS, entry_solver
    if not gems(project) & {"devise", "devise_invitable"}:
        return []
    solver = entry_solver(project)
    out: list = []
    for m, cls, certain in _hooks(project):
        if solver.budget.spent():
            project.gap(m.file, m.line, f"ruby taint: the time budget ran out before `{m.name}` was analyzed")
            continue
        _variables(project, m)
        body = deepcopy(m.body)
        _returns(body, m.name)
        _tail(body, m.name)
        inside = deepcopy(body)
        _in_app(project, inside)
        frame = Frame(project, cls, False, m.file, "rails", {}, solver.hook, solver.guard, m.partial)
        try:
            result = evaluate(default_stmts(m) + body, frame, _records(project, m))
            kept = evaluate(default_stmts(m) + inside, frame, _records(project, m))
        except Exception as e:  # noqa: BLE001 -- one hook lost is a gap; the others go on
            project.gap(m.file, m.line, f"taint analysis failed ({type(e).__name__}): `{m.name}` was not checked")
            continue
        solver.budget.spend(result.steps + kept.steps)
        # what the visitor sends counts wherever it goes, a column only outside a route helper
        for h in [*(h for h in result.hits if h.origin.kind != "stored"),
                  *(h for h in kept.hits if h.origin.kind == "stored")]:
            if h.kind != "redirect" or h.label != m.name or h.origin.kind not in (*REQUEST_KINDS, "stored"):
                continue
            if not certain:
                h = replace(h, review=True, why=h.why or UNKNOWN_CALLER)
            out.append(replace(h, rooted=True))
    return out
