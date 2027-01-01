"""Walks the calls of a settings file, leaving out what production does not run."""
from __future__ import annotations

from languages.ruby.engine.config_values import truth
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.project import RubyProject


def iter_calls(project: RubyProject, stmts: list[Stmt], certain: bool = True):
    """(call, certain) for every call statement in `stmts`, blocks included; branches the environment rules out
    in production are left out."""
    for s in stmts:
        if s.kind == "if":
            got = truth(project, s.cond)
            if got is None:
                yield from iter_calls(project, s.then + s.orelse, False)
            else:
                yield from iter_calls(project, s.then if got != s.negated else s.orelse, certain)
        elif s.kind == "expr":
            yield from _expr_calls(project, s.expr, certain)
        elif s.kind in ("assign", "opassign", "return"):
            yield from _expr_calls(project, s.expr, certain)
        else:
            yield from iter_calls(project, s.then + s.orelse + s.ensure, False)
            for r in s.rescues:
                yield from iter_calls(project, r.body, False)


def _expr_calls(project: RubyProject, e: Expr | None, certain: bool):
    if e is None:
        return
    if e.kind == "call":
        yield e, certain
        yield from _expr_calls(project, e.receiver, certain)
        for a in e.args:
            yield from _expr_calls(project, a, certain)
        if e.block is not None:
            yield from iter_calls(project, e.block.body, certain)
    elif e.kind == "other":
        for a in e.args:
            yield from _expr_calls(project, a, False)
