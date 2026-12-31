"""A captcha whose answer stops the request.

Read as a limit: `verify_recaptcha` as the condition of an `if` / `unless` / `&&` around or before the action's work,
in the action or a callback, directly or through one project helper that returns it; and `invisible_captcha` whose
`only:` / `except:` cover the action. An answer that is stored, or used any other way, is not.
"""
from __future__ import annotations

import re

from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.project import RubyProject

_CAPTCHA = re.compile(r"(?i)^(verify|valid|validate|check)_?\w*(captcha|turnstile)|^(captcha|turnstile)_(valid|verified)")
_NOT_A_CHECK = re.compile(r"(?i)config|setting|enabled|disabled|required|_key|secret|tag|script|option|site|html|widget|"
                          r"param|field")
_CHECKS = ("verify_recaptcha", "verify_recaptcha!")
_REFUSALS = {"render", "redirect_to", "redirect", "head", "raise", "fail", "halt", "error!", "throw"}
_STOPS = {"raise", "fail", "halt", "error!", "throw"}       # leave the method by themselves
_WORK = re.compile(r"^(save|create|update|destroy|delete|deliver|authenticate|sign_in|charge|redeem|insert|upsert|"
                   r"perform|send_|find_or_create|increment|decrement)")


def is_captcha_name(name: str) -> bool:
    return bool(_CAPTCHA.match(name)) and not _NOT_A_CHECK.search(name)


def _calls(stmts: list[Stmt]):
    for s in walk_stmts(stmts):
        for e in stmt_exprs(s):
            if e.kind == "call":
                yield e


def _quiet(stmts: list[Stmt]) -> bool:
    return not any(_WORK.match(e.name) for e in _calls(stmts))


def _leaves(stmts: list[Stmt]) -> bool:
    return any(s.kind == "return" or (s.kind == "expr" and s.expr is not None and s.expr.kind == "call"
                                      and s.expr.receiver is None and s.expr.name in _STOPS) for s in stmts)


class _Gate:
    def __init__(self, project: RubyProject, cls: str | None):
        self.project, self.cls = project, cls

    def method(self, name: str):
        return self.project.find_method(self.cls, name) if self.cls else None

    def answer(self, e: Expr | None, helpers: bool = True) -> bool:
        """Whether `e` being true means the captcha was passed."""
        if e is None or e.kind != "call":
            return False
        if e.name in ("&&", "and"):
            return self.answer(e.receiver, helpers) or (bool(e.args) and self.answer(e.args[0], helpers))
        if e.receiver is not None:
            return False
        own = self.method(e.name)
        if own is None:
            return e.name in _CHECKS
        body = own.body
        return helpers and bool(body) and body[-1].kind in ("expr", "return") and self.answer(body[-1].expr, False) \
            and not any(s.kind == "return" for s in walk_stmts(body[:-1]))

    def stops(self, stmts: list[Stmt], callback: bool) -> bool:
        """Whether nothing of `stmts` runs on, or after, a failed captcha."""
        for i, s in enumerate(stmts):
            last = i == len(stmts) - 1
            e = s.expr
            if s.kind == "if":
                cond, negated = s.cond, s.negated
                while cond is not None and cond.kind == "call" and cond.name in ("!", "not"):
                    cond, negated = cond.receiver, not negated
                if self.answer(cond):
                    fail = s.then if negated else s.orelse
                    # in a callback only a refusal keeps the action from running; `return` or a note does not
                    ends = any(c.name in _REFUSALS for c in _calls(fail)) if callback else _leaves(fail) or last
                    if _quiet(fail) and ends:
                        return True
                if not (_leaves(s.then + s.orelse) and _quiet(s.then + s.orelse)):
                    return False            # something else happens before a captcha is asked
                continue
            if s.kind == "expr" and e is not None and e.kind == "call":
                if e.receiver is None and e.name == "verify_recaptcha!" and self.method(e.name) is None:
                    return True
                if last and e.name in ("&&", "and") and self.answer(e.receiver):
                    return True
            if s.kind != "assign" or not _quiet([s]):
                return False
        return False


def captcha(project: RubyProject, cls: str | None, method, callbacks: list[tuple[str, str]]) -> bool:
    """`callbacks`: (name, why it may not run) of the callbacks of the action."""
    gate = _Gate(project, cls)
    if method is not None and gate.stops(method.body, False):
        return True
    for name, doubt in callbacks:
        if doubt:
            continue
        own = gate.method(name)
        if (own is None and name == "verify_recaptcha!") or (own is not None and gate.stops(own.body, True)):
            return True
    return False


def invisible_captcha(project: RubyProject, cls: str, action: str, symbols) -> tuple[bool, list[str]]:
    """(an `invisible_captcha` of the class covers the action, why one does not)."""
    reasons: list[str] = []
    for owner, s in project.class_body(cls):
        direct = s.kind == "expr" and s.expr is not None and s.expr.kind == "call" and s.expr.receiver is None \
            and s.expr.name == "invisible_captcha"
        if not direct:
            if any(e.kind == "call" and e.name == "invisible_captcha" for root in (s.target, s.expr, s.cond)
                   for e in expr_tree(root)) or any(c.name == "invisible_captcha" for c in _calls(s.then + s.orelse)):
                reasons.append(f"`invisible_captcha` in {owner} is inside a condition or a block")
            continue
        kw = s.expr.kwargs
        only, skipped = symbols(kw.get("only")), symbols(kw.get("except"))
        if "if" in kw or "unless" in kw or only is None or skipped is None:
            reasons.append(f"`invisible_captcha` in {owner} has a condition or actions that are not written out")
        elif ("only" not in kw or action in only) and action not in skipped:
            return True, []
        else:
            reasons.append(f"`invisible_captcha` in {owner} does not cover this action")
    return False, reasons
