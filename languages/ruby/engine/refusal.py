"""An action that turns someone away because of the user (`return head(:not_found) unless @post.changeable_by?(@user)`).
This is no login check the engine can prove, but "no check at all" would be wrong too: such a route reads `unknown`
instead of `unprotected`. It never makes a route `protected`."""
from __future__ import annotations

import re

from languages.ruby.engine.deny import _status, _user_value_atom, expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.ir import Expr, MethodIR, Stmt

_JOINS = ("&&", "||", "and", "or")
# What has changed data or sent something before the check is not undone by it
_CHANGES = re.compile(r"^(?:destroy|delete|update|save|create|insert|upsert|touch|increment|decrement|toggle|deliver|perform|"
                      r"send_|enqueue|publish|write|execute)(?:_|!|$)")


def _refuses(stmts: list[Stmt]) -> bool:
    """A redirect, an error, or an answer with a 4xx status. 422 is what a form that failed validation gets."""
    for st in walk_stmts(stmts):
        for e in stmt_exprs(st):
            if e.kind != "call" or e.receiver is not None:
                continue
            if e.name in ("raise", "fail", "redirect_to"):
                return True
            status = _status(e.args[0]) if e.name == "head" and e.args else \
                _status(e.kwargs.get("status")) if e.name == "render" else None
            if status in ("bad_request", "unauthorized", "forbidden", "not_found") \
                    or isinstance(status, int) and 400 <= status < 500 and status != 422:
                return True
    return False


def _needs(e: Expr | None, users: set[str], want: bool = True) -> set[bool]:
    """The outcomes of condition `e` that a visitor who is not logged in gets because of it: {False} for `@user`, {True}
    for `!@user`. Empty when the condition does not ask about the user."""
    def user(x: Expr) -> bool:
        return x.kind == "ivar" and x.value in users or _user_value_atom(x)

    if e is None:
        return set()
    if user(e):
        return {not want}
    if e.kind != "call":
        return set()
    if e.name in ("!", "not", "nil?", "blank?") and e.receiver is not None:
        return _needs(e.receiver, users, not want)
    if e.name in _JOINS:
        return set().union(*(_needs(x, users, want) for x in (e.receiver, *e.args) if x is not None))
    if e.name.endswith("?") and any(user(x) for x in expr_tree(e)):
        return {not want}
    return set()


def refuses_by_user(method: MethodIR, users: set[str]) -> int | None:
    """The line where the action turns someone away because of the user. `users`: the ivars that earlier callbacks load
    from the login session; one that the action assigns itself is somebody else's record. A check that comes after a change
    of data does not count."""
    own = {t.value for st in walk_stmts(method.body) for t in [st.target, *(
        x.args[0] for x in stmt_exprs(st) if x.kind == "other" and x.value in ("assignment", "operator_assignment") and x.args)]
        if t is not None and t.kind == "ivar"}
    for top in method.body:
        for st in walk_stmts([top]):
            if st.kind == "if" and any(_refuses(st.then if outcome != st.negated else st.orelse)
                                       for outcome in _needs(st.cond, users - own)):
                return st.line
        if any(e.kind == "call" and _CHANGES.match(e.name or "") for st in walk_stmts([top]) for e in stmt_exprs(st)):
            return None
    return None
