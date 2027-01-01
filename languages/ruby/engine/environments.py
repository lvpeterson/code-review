"""Which code production reaches: `Rails.env` conditions, `case Rails.env` and guard clauses.

Every answer is three-valued: True (production), False (development / test only), None (cannot be told).
"""
from __future__ import annotations

import re

from languages.ruby.engine.ir import Expr, Stmt

DEV_ENVS = {"development", "test"}
_DEV_PREDICATE = re.compile(r"^(development|test|local)\?$")
_EXITS = ("return", "next", "break")


def _is_env(e: Expr | None) -> bool:
    return e is not None and e.kind == "call" and e.name == "env" and e.receiver is not None \
        and e.receiver.kind == "const" and str(e.receiver.value).lstrip(":") == "Rails"


def environment(cond: Expr | None) -> bool | None:
    """Whether `cond` holds in production."""
    if cond is None or cond.kind != "call":
        return None
    if cond.name in ("!", "not"):
        inner = environment(cond.receiver)
        return None if inner is None else not inner
    r = cond.receiver
    if _is_env(r):
        if _DEV_PREDICATE.match(cond.name):
            return False
        if cond.name == "production?":
            return True
        if cond.name in ("==", "!=") and cond.args and cond.args[0].kind in ("str", "sym"):
            name = str(cond.args[0].value)
            if name in DEV_ENVS or name == "production":
                return (name == "production") is (cond.name == "==")
    if cond.name in ("||", "&&") and cond.args:
        a, b = environment(r), environment(cond.args[0])
        if cond.name == "||":
            return False if a is False and b is False else (True if a or b else None)
        return False if a is False or b is False else (True if a and b else None)
    return None


def env_file(rel: str) -> str:
    """The environment of `config/environments/<name>.rb` when it is not production, else ''."""
    m = re.search(r"(?:^|/)config/environments/(\w+)\.rb$", rel)
    return m.group(1) if m and m.group(1) != "production" else ""


def case_branches(s: Stmt) -> list[tuple[list[Stmt], bool | None, str]] | None:
    """For `case Rails.env`: (body, production reaches it, the only environment named) per branch."""
    if not _is_env(s.expr):
        return None
    out = []
    production_taken = False
    for clause in s.then:
        args = clause.cond.args if clause.cond is not None else []
        names = [str(a.value) for a in args if a.kind in ("str", "sym")]
        if not names or len(names) != len(args):
            out.append((clause.then, None, ""))
        elif set(names) <= DEV_ENVS:
            out.append((clause.then, False, ""))
        elif "production" in names:
            production_taken = True
            out.append((clause.then, True, ""))
        else:
            out.append((clause.then, None, next(n for n in names if n not in DEV_ENVS)))
    out.append((s.orelse, None if production_taken else True, ""))
    return out


def exits(stmts: list[Stmt]) -> bool:
    return any(s.kind in _EXITS or (s.kind == "expr" and s.expr is not None and s.expr.kind == "call"
                                    and s.expr.receiver is None and s.expr.name in _EXITS) for s in stmts)


def after_guard(s: Stmt) -> bool | None:
    """Whether production goes on past `s`: False after `return unless Rails.env.development?`."""
    if s.kind != "if":
        return True
    then, other = exits(s.then), exits(s.orelse)
    if then == other:
        return True
    prod = environment(s.cond)
    if prod is None:
        return None
    if s.negated:
        prod = not prod
    return not prod if then else prod
