"""Taint over entry points: every route's callbacks and handler in the order the framework runs them, then the code
no route reaches (`entry_unreached.py`).

Instance variables, and the checks made of `params` keys, carry from one body of a run to the next. Routes that run
the same bodies share one evaluation. Whatever is not followed is one gap per cause, with the number of routes."""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field, replace

from core.fsutil import _SKIP_DIRS
from languages.ruby.engine.guards import PATTERN_KINDS
from languages.ruby.engine.entry_ir import after_yield, always_halts, until_yield
from languages.ruby.engine.project import RUBY_SKIP_DIRS
from languages.ruby.engine.taint import NOT_CHECKED, Env, Frame, Hit, evaluate, matches_checked, merge
from languages.ruby.engine.taint_values import CLEAN, Flow, Origin, Value, weaken

TAINT_BUDGET_S = 240
MAY_SKIP = "a callback or filter that may not run is on the way"
HALTED = "a callback before this always ends the request"
UNREAD = "part of what runs for this route was not read"
# library callbacks that only decide who goes on: missing from the project, they do not put a value in doubt
_AUTH_CALLBACK = re.compile(r"callback :(authenticate_\w+!|verify_authenticity_token) is not in the project")
REQUEST_KINDS = frozenset({"source", "external", "stored"})


@dataclass
class Body:
    stmts: list
    file: str
    method: object          # MethodIR, or None for a block
    role: str               # "callback" | "around" | "filter" | "action" | "after"
    maybe: bool = False     # may or may not run
    src: object = None      # the method or block it came from: what two runs share
    pattern: str | None = None      # the Sinatra route or filter pattern a block's parameters capture from
    unresolved: str = ""    # why the body could not be read


@dataclass
class RouteRun:
    route: object
    framework: str
    cls: str | None
    bodies: list
    helpers: dict
    action: object          # ResolvedAction (Rails)
    complete: bool = True
    safe: frozenset = frozenset()       # `params[:key]` names the route itself makes harmless
    notes: list = field(default_factory=list)
    doubted: frozenset = frozenset()    # `params[:key]` names that a route or a write leaves in doubt
    changed: bool = False               # `params` is written, or handed to code that may write it
    doubt: str = ""                     # why nothing on this route is certain
    patterned: frozenset = frozenset()  # `params[..]` names an anchored pattern narrows
    validated: frozenset = frozenset()  # `params[..]` names under a validator that was not read


@dataclass
class RunResult:
    run: RouteRun
    hits: list
    env: Env
    ret: Value
    complete: bool
    unread: str = ""        # why none of the hits is certain
    checked: frozenset = frozenset()    # what a condition of a body asked about
    halted: bool = False                # a callback before the action always ends the request
    renders: list = field(default_factory=list)     # the render calls the bodies made
    dev: bool = False                   # part of the run is for development or test only


def entry_solver(project):
    """The project's solver for entry runs (`taint_results` installs one with the pass's clock)."""
    from languages.ruby.engine.entry_solver import EntrySolver
    if "rb_solver" not in project.cache:
        project.cache["rb_solver"] = EntrySolver(project)
    return project.cache["rb_solver"]


# -- Sinatra captures ----------------------------------------------------------------------------------------------------

def _groups(source: str) -> list:
    """The text of each capture group of a regex, in order; [] when it cannot be told."""
    found: list = []
    stack: list = []
    i, in_class = 0, False
    while i < len(source):
        c = source[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            captures = source[i + 1:i + 2] != "?"
            stack.append((i + 1, len(found) if captures else None))
            if captures:
                found.append(None)
        elif c == ")":
            if not stack:
                return []
            start, at = stack.pop()
            if at is not None:
                found[at] = source[start:i]
        i += 1
    return found if not stack else []


def _captures(body: Body) -> dict:
    """What a route or filter block's parameters hold: the path segments of the request."""
    params = getattr(body.src, "params", [])
    if body.method is not None or not params:
        return {}
    pattern = body.pattern or ""
    if pattern.startswith("regex:"):
        from languages.ruby.engine.entry_builders import _HARMLESS
        names = [None if g is not None and _HARMLESS.fullmatch(g) else "captures" for g in _groups(pattern[6:])]
        rest = "captures"
    else:
        names = [m or "splat" for m in re.findall(r":(\w+)|\*", pattern)]
        rest = "splat" if names else "captures"
    out: dict = {}
    for i, p in enumerate(params):
        name = names[i] if i < len(names) else rest
        if name is None:
            out[p.lstrip("*&")] = CLEAN
        else:
            origin = Origin("source", f"params[:{name}]", body.file, body.src.line)
            out[p.lstrip("*&")] = Value({origin: Flow()})
    return out


# -- one run -------------------------------------------------------------------------------------------------------------

def _key_local(name: str) -> bool:
    return name.startswith("params[")


def _carried(env: Env) -> Env:
    """What one body of a run hands to the next: instance variables and the checked `params` keys."""
    return Env({k: v for k, v in env.locals.items() if _key_local(k)}, dict(env.ivars),
               {k: v for k, v in env.aliases.items() if k.startswith("@")},
               {k: v for k, v in env.mutations.items() if k.startswith("@")},
               {k: v for k, v in env.lambdas.items() if k.startswith("@")})


class _Chain:
    def __init__(self, project, run: RouteRun):
        self.project, self.run = project, run
        self.solver = entry_solver(project)
        self.hits: dict = {}
        self.ret = CLEAN
        self.complete = True
        self.unsure = ""
        self.checked: set = set()       # what a condition of an earlier body asked about
        self.halted = False
        self.renders: list = []
        self.dev = False
        self.env = Env({name: CLEAN for name in run.safe})
        route = run.route
        for name in run.patterned:
            origin = Origin("source", name, route.file, route.line)
            self.env.locals[name] = Value({origin: Flow(PATTERN_KINDS)}, "params")

    def body(self, b: Body, stmts: list, env: Env, own: dict | None = None):
        """(the state after `b`, the outcome). `own`: an around callback's locals."""
        frame = Frame(self.project, self.run.cls, False, b.file, self.run.framework, self.run.helpers,
                      self.solver.hook, self.solver.guard, bool(b.method is not None and b.method.partial),
                      renders=self.renders)
        start = env.copy()
        start.locals.update(_captures(b))
        start.locals.update(own or {})
        out = evaluate(stmts, frame, start)
        self.project.cache["rb_taint_statements"] = self.project.cache.get("rb_taint_statements", 0) + out.steps
        self.solver.budget.spend(out.steps)
        for h in out.hits:
            if h.origin.kind not in REQUEST_KINDS or h.origin.kind == "source" and h.kind != "lookup" \
                    and h.origin.detail in self.run.safe:
                continue
            if matches_checked(h.origin, self.checked):
                h = replace(h, review=True, why=NOT_CHECKED)
            if b.maybe:
                h = replace(h, review=True, why=MAY_SKIP)
            if self.halted:
                h = replace(h, review=True, why=HALTED)
            key = (h.kind, h.file, h.line, h.origin)
            if key not in self.hits or self.hits[key].review and not h.review:
                self.hits[key] = h
        self.checked |= out.checked
        self.dev = self.dev or out.dev
        state = _carried(out.env)
        if b.maybe:
            state.ivars = {k: v if env.ivars.get(k) is v else weaken(v) for k, v in state.ivars.items()}
            joined = env.copy()
            joined.absorb(state)
            state = joined
        return state, out

    @staticmethod
    def later(bodies: list) -> bool:
        return any(b.role == "action" for b in bodies)

    def unread(self) -> None:
        """A body that cannot be read may set anything: nothing it could touch stays certain, or checked."""
        self.complete = False
        self.env.ivars = {k: weaken(v) for k, v in self.env.ivars.items()}
        for name in [n for n in self.env.locals if n not in self.run.safe]:
            del self.env.locals[name]

    def go(self, bodies: list) -> None:
        for i, b in enumerate(bodies):
            if b.unresolved:
                self.unread()
                if not _AUTH_CALLBACK.fullmatch(b.unresolved):
                    self.unsure = UNREAD
            elif b.role == "around":
                self.env, before = self.body(b, until_yield(b.stmts), self.env)
                own = {k: v for k, v in before.env.locals.items() if not _key_local(k)}
                self.go(bodies[i + 1:])
                self.env, _ = self.body(b, after_yield(b.stmts), self.env, own)
                return
            else:
                self.env, out = self.body(b, b.stmts, self.env)
                if b.role in ("callback", "filter") and not b.maybe and not self.halted \
                        and always_halts(b.stmts, self.run.framework) and self.later(bodies[i + 1:]):
                    self.halted = True
                if b.role == "action":
                    self.ret = merge(out.ret)


def run_route(project, run: RouteRun) -> RunResult:
    chain = _Chain(project, run)
    try:
        chain.go(run.bodies)
    except Exception as e:  # noqa: BLE001 -- one run lost is a gap; the others go on
        chain.complete, chain.unsure = False, "the analysis of this route failed"
        route = run.route
        project.gap(route.file, route.line, f"taint analysis failed ({type(e).__name__}): {_name(route)} was not "
                                            "checked")
    return RunResult(run, list(chain.hits.values()), chain.env, chain.ret, chain.complete and run.complete,
                     chain.unsure, frozenset(chain.checked), chain.halted, chain.renders, chain.dev)


def _name(route) -> str:
    return f"{'/'.join(route.methods)} {route.path}"


def _run_key(run: RouteRun) -> tuple:
    bodies = tuple((id(b.src), b.role, b.maybe, b.unresolved, b.pattern if getattr(b.src, "params", None) else None)
                   for b in run.bodies)
    helpers = tuple(sorted((n, id(m)) for n, m in run.helpers.items()))
    return run.framework, run.cls, bodies, run.safe, run.patterned, helpers


def _rake_files(project) -> int:
    """Rake files under the root: they are not analyzed."""
    rake = 0
    for _, dirs, files in os.walk(project.root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and d not in RUBY_SKIP_DIRS]
        rake += sum(f.endswith(".rake") for f in files)
    return rake


def _notes(project, runs: list) -> None:
    causes: dict = {}
    for run in runs:
        for cause in {*run.notes, *(b.unresolved for b in run.bodies if b.unresolved)}:
            causes[cause] = causes.get(cause, 0) + 1
    for cause, n in sorted(causes.items()):
        project.gap(".", 1, f"ruby taint: {cause} ({n} route(s))")
    rake = _rake_files(project)
    if rake:
        project.gap(".", 1, f"ruby taint: {rake} rake file(s) are not read")


def run_unreached(project, runs: list, routed: frozenset = frozenset()) -> list[Hit]:
    from languages.ruby.engine.entry_unreached import unreached
    return unreached(project, runs, routed)


def taint_results(project, runs: list, clock=time.monotonic) -> tuple[list[RunResult], list[Hit]]:
    """(one result per run, the hits of code no run reaches), computed once per project."""
    if "rb_taint" in project.cache:
        return project.cache["rb_taint"]
    from languages.ruby.engine.entry_solver import EntrySolver, TimedBudget
    deadline = clock() + TAINT_BUDGET_S
    project.cache["rb_solver"] = EntrySolver(project, TimedBudget(clock, deadline))
    results: list = []
    done: dict = {}
    skipped: list = []
    for run in runs:
        if not run.bodies:
            results.append(RunResult(run, [], Env(), CLEAN, not run.notes and run.complete))
            continue
        key = _run_key(run)
        if key in done:
            results.append(replace(done[key], run=run))
        elif clock() >= deadline:
            skipped.append(_name(run.route))
            results.append(RunResult(run, [], Env(), CLEAN, False, UNREAD))
        else:
            project.cache["rb_taint_evaluated"] = project.cache.get("rb_taint_evaluated", 0) + 1
            done[key] = run_route(project, run)
            results.append(done[key])
    _notes(project, runs)
    from languages.ruby.engine.devise_hooks import hook_hits
    from languages.ruby.engine.view_flow import other_views, run_views
    results = run_views(project, results, clock, deadline)
    routed = frozenset((h.kind, h.file, h.line) for r in results for h in r.hits)
    hits = run_unreached(project, runs, routed) + hook_hits(project)
    hits = hits + [h for h in other_views(project, runs) if (h.kind, h.file, h.line) not in routed]
    methods = project.cache.get("rb_taint_skipped", 0)
    if skipped or methods:
        named = f": {', '.join(skipped[:3])}{', ...' if len(skipped) > 3 else ''}" if skipped else ""
        project.gap(".", 1, f"ruby taint: the time budget ran out; {len(skipped)} route(s) and {methods} method(s) "
                            f"or bodies were not analyzed{named}")
    project.cache["rb_taint"] = results, hits
    return results, hits
