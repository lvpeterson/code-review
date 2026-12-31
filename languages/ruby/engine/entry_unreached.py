"""The code no route run reaches: every method, class body and top-level body that was not evaluated.

Request data read there is reported (REVIEW outside controllers, helpers and Sinatra or Grape classes). A dangerous
call fed by a parameter or instance variable that nothing here sets is only counted, in one gap."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

from languages.ruby.engine.entry_ir import without_run
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint import Env, Frame, Hit, evaluate
from languages.ruby.engine.taint_values import RECORD

_JOBLIKE = ("Job", "Worker", "Channel", "Mailbox", "Resolver", "Mutation")


def _mid(m) -> tuple:
    return m.file, m.line, m.end_line, m.owner, m.name, m.singleton, len(m.params)


class _Pass:
    def __init__(self, project, routed: frozenset):
        from languages.ruby.engine.entries import entry_solver
        self.project, self.routed = project, routed
        self.solver = entry_solver(project)
        self.hits: dict = {}
        self.unfed: set = set()         # (kind, file, line) of sinks only parameters or instance variables reach
        self.holders: set = set()       # the methods those were found in
        self.skipped = 0

    def take(self, hits, served: bool, holder) -> None:
        from languages.ruby.engine.entries import REQUEST_KINDS
        for h in hits:
            at = (h.kind, h.file, h.line)
            if at in self.routed or h.origin.detail == RECORD:
                continue
            if h.origin.kind not in REQUEST_KINDS:
                if h.kind == "lookup":
                    continue
                if at not in self.unfed:
                    self.unfed.add(at)
                    self.holders.add(holder)
                continue
            if not served and not h.review:
                h = replace(h, review=True, why="no route reaches this code")
            key = (*at, h.origin)
            if key not in self.hits or self.hits[key].review and not h.review:
                self.hits[key] = h

    def method(self, m, cls, framework: str | None = None) -> None:
        if self.solver.budget.spent():
            self.skipped += 1
            return
        if framework is not None:
            self.solver._frameworks[(m.file, cls)] = framework
        summary = self.solver.summary(m, cls)
        self.take(summary.hits, bool(self.solver.framework(m, cls)), _mid(m))

    def body(self, stmts: list, cls, file: str, framework: str) -> None:
        if not stmts:
            return
        if self.solver.budget.spent():
            self.skipped += 1
            return
        frame = Frame(self.project, cls, True, file, framework, {}, self.solver.hook, self.solver.guard)
        try:
            out = evaluate(stmts, frame, Env())
        except Exception as e:  # noqa: BLE001 -- one body lost is a gap; the others go on
            self.project.gap(file, stmts[0].line, f"taint analysis failed ({type(e).__name__})")
            return
        self.solver.budget.spend(out.steps)
        self.take(out.hits, bool(framework), (file, stmts[0].line))


def unreached(project, runs: list, routed: frozenset) -> list[Hit]:
    p = _Pass(project, routed)
    reached = {_mid(b.method) for run in runs for b in run.bodies if b.method is not None}
    reached |= {key[0] for key in p.solver.units}
    blocks = {id(b.src) for run in runs for b in run.bodies if b.method is None and b.src is not None}
    seen = set(reached)

    def method(m, cls, framework=None) -> None:
        if _mid(m) not in seen:
            seen.add(_mid(m))
            p.method(m, cls, framework)

    # helpers first: they run in their framework, whatever their file says
    apps, _ = project.cache.get("rb_sinatra") or ([], [])
    for app in apps:
        for m in app.helpers:
            method(m, app.name if app.name in project.classes else None, "sinatra")
    for run in runs:
        for m in run.helpers.values():
            method(m, run.cls, run.framework)
    resolver = get_resolver(project)
    for name in sorted(project.classes):
        members = resolver.members(name)
        for table in (members.inst, members.sing):
            for key in sorted(table):
                for m in table[key]:
                    method(m, name)
    for rel in sorted(project.files):
        fir = project.files[rel]
        for m in fir.top_methods:
            method(m, None)
        p.body(without_run(fir.top, blocks), None, rel, "")
        for c in fir.classes:
            served = p.solver.framework(SimpleNamespace(file=rel), c.name)
            p.body(without_run(c.body + c.concern_included, blocks), c.name, rel, served)
    named = project.cache.get("rb_named_calls", set())
    tied = {h for h in p.holders if len(h) > 3 and h[4] in named}
    if tied:
        project.gap(".", 1, f"ruby taint: {', '.join(sorted({h[4] for h in tied})[:8])}: called on a relation or "
                            "association and not tied to one method; what those calls send is not known")
        p.holders -= tied
    if p.unfed and p.holders:
        jobs = sum(1 for h in p.holders if len(h) > 3 and str(h[3]).endswith(_JOBLIKE))
        extra = f"; {jobs} of the methods are in jobs, channels, mailboxes or resolvers" if jobs else ""
        project.gap(".", 1, f"ruby taint: {len(p.unfed)} dangerous call(s) in {len(p.holders)} method(s) that no entry "
                            f"point reaches take values nothing here sends; they are not reported{extra}")
    project.cache["rb_taint_skipped"] = p.skipped
    return sorted(p.hits.values(), key=lambda h: (h.file, h.line, h.kind, h.origin))
