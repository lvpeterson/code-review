"""The solver the entry runs use: data handed to a job reaches its `perform`, and the call analysis also stops at
the wall-clock budget of the whole pass."""
from __future__ import annotations

from languages.ruby.engine import exposures
from languages.ruby.engine.ir import Expr
from languages.ruby.engine.solver import _PENDING, Budget, Solver
from languages.ruby.engine.solver_resolve import Found
from languages.ruby.engine.taint import CallResult, Env, Frame
from languages.ruby.engine.taint_values import CLEAN, Value

# enqueueing call -> how many leading arguments are not the job's (the delay or the time)
_ENQUEUE = {"perform_later": 0, "perform_now": 0, "perform_async": 0, "perform_sync": 0, "perform_inline": 0,
            "perform_in": 1, "perform_at": 1}


class TimedBudget(Budget):
    def __init__(self, clock, deadline: float):
        super().__init__()
        self.clock, self.deadline = clock, deadline

    def spent(self) -> bool:
        return super().spent() or self.clock() >= self.deadline


class EntrySolver(Solver):
    def hook(self, frame: Frame, e: Expr, recv: Value, args: list, kwargs: dict, env: Env) -> CallResult | None:
        if self._current is None and e.receiver is not None:
            sent = self._mailed(frame, e, args, kwargs, env)
            if sent is not None:
                return sent
        if e.name in _ENQUEUE and not (self._current is not None and any(
                _PENDING in v.flows for v in [*args, *kwargs.values()])):
            sent = self._enqueued(frame, e, args, kwargs, env)
            if sent is not None:
                return sent
        return super().hook(frame, e, recv, args, kwargs, env)

    def _combine(self, results: list, certain: bool) -> CallResult:
        return exposures.united(self.project, results, Solver._combine(results, certain))

    def _mailed(self, frame: Frame, e: Expr, args: list, kwargs: dict, env: Env) -> CallResult | None:
        """`UserMailer.hello(x)`, also after `.with(..)`: what the method sets is what the mail's template sees."""
        r = e.receiver
        while r.kind == "call" and r.name == "with" and r.receiver is not None:
            r = r.receiver
        cls = self.resolver.const(str(r.value), frame.cls) if r.kind == "const" else None
        if cls is None or "ActionMailer::Base" not in self.project.ancestors(cls) \
                and "ApplicationMailer" not in self.project.ancestors(cls):
            return None
        hit = self.resolver.lookup(cls, e.name, False, len(e.args))
        if hit is None:
            return None
        found = Found([(m, cls, False) for m in hit[1]], len(hit[1]) == 1, "new")
        out = self._combine([self._call(frame, e, t, found, e.args, CLEAN, args, kwargs, env)
                             for t in found.targets], found.certain)
        self.project.cache.setdefault("rb_mailed", []).append((cls, e.name, out.ivars_out))
        return CallResult(hits=out.hits, checked=out.checked)

    def _job(self, frame: Frame, r: Expr | None) -> str | None:
        while r is not None and r.kind == "call" and r.name == "set" and r.receiver is not None:
            r = r.receiver
        if r is None or r.kind == "self":
            return frame.cls if frame.singleton else None
        if r.kind == "call" and r.name == "class" and (r.receiver is None or r.receiver.kind == "self"):
            return frame.cls
        return self.resolver.const(str(r.value), frame.cls) if r.kind == "const" else None

    def _enqueued(self, frame: Frame, e: Expr, args: list, kwargs: dict, env: Env) -> CallResult | None:
        cls, skip = self._job(frame, e.receiver), _ENQUEUE[e.name]
        if cls is None or self.resolver.lookup(cls, e.name, True, len(args)) is not None:
            return None
        hit = self.resolver.lookup(cls, "perform", False, len(args) - skip)
        if hit is None:
            return None
        owner, defs = hit
        found = Found([(m, cls, False) for m in defs],
                      len(defs) == 1 and self.resolver.clear(cls, owner, "perform"), "class")
        results = [self._call(frame, e, t, found, e.args[skip:], CLEAN, args[skip:], kwargs, env)
                   for t in found.targets]
        out = self._combine(results, found.certain)
        # the arguments are serialised: nothing the job does to them comes back
        return CallResult(hits=out.hits, checked=out.checked)
