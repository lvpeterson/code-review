"""Which values are certainly the user of the current session: the strict rule behind a project's own login check
(`if @user ... else redirect`, F7 in proven.py). A looser rule (`_Walker._trusted` in identity.py) decides whether a write
taints a check at all; a write that passes only the looser one is recorded under `loose(name)`, which F7 alone reads."""
from __future__ import annotations

from languages.ruby.engine.deny import _index, _is_store_read, _trusted_store_read, expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.ir import Expr, Stmt
from languages.ruby.engine.outside import outside_methods
from languages.ruby.engine.project import RubyProject

# Columns other than `id` that hold a random secret. A typed value (an e-mail address) may be in the session before login.
_AND = ("&&", "and")
_OR = ("||", "or")
# The session keys that name a user who has logged in. Any other key may hold one who has not (a password reset, a second
# factor still to come, a record the visitor picked).
_LOGIN_KEYS = frozenset({
    "u", "uid", "user", "user_id", "userid", "current_user", "current_user_id", "logged_in_user_id", "admin", "admin_id",
    "admin_user_id", "member_id", "customer_id", "employee_id", "staff_id"})
_SECRET_KEYS = frozenset({"session_token", "user_token", "auth_token", "remember_token", "token"})
# Columns other than `id` that hold a secret made at login. A reset or invitation token names someone who has not logged in,
# and a typed value (an e-mail address) may be in the session before login.
_SECRET_COLUMNS = _SECRET_KEYS | {"uuid", "authentication_token", "api_token"}
_USER_MODELS = ("User", "Admin", "Member", "Customer", "Employee", "Staff", "Operator", "Account", "Person")
_PREDICATES = ("present?", "blank?", "nil?")
# Expressions that run no code of their own
_INERT = frozenset({"str", "sym", "int", "float", "true", "false", "nil", "self", "ivar", "lvar", "cvar", "gvar", "const",
                    "array", "hash", "interp", "regex", "range"})
_VARIABLES = ("lvar", "ivar", "cvar", "gvar")


def loose(name: str) -> str:
    return "loose:" + name


def certain(name: str) -> str:
    """A write of the session's user; it taints nothing, it is the setter a check on that ivar needs."""
    return "certain:" + name


def session_key(e: Expr | None) -> tuple | None:
    """`session[:k]` or `cookies.signed / encrypted[:k]` (also `.fetch(:k)`), as (store, key)."""
    if e is None or e.kind != "call" or e.name not in ("[]", "fetch") or e.safe_nav or not _is_store_read(e) \
            or not _trusted_store_read(e):
        return None
    return e.receiver.name, str(e.args[0].value)


def _pure_read(e: Expr) -> bool:
    """A read of the session or a signed cookie, or `present?` / `blank?` / `nil?` / `to_s` / `to_i` of one: it cannot
    remove a key."""
    if session_key(e) is not None:
        return True
    return (e.kind == "call" and e.name in (*_PREDICATES, "to_s", "to_i") and not e.args and not e.kwargs
            and e.block is None and e.block_pass is None and session_key(e.receiver) is not None)


def _assignable(t: Expr | None) -> bool:
    """A variable, or several: storing into anything else calls a method (`session[:u] = nil`)."""
    if t is None:
        return True
    if t.kind == "array":
        return all(map(_assignable, t.args))
    return t.kind in _VARIABLES


def guarded_lookups(stmts: list[Stmt]) -> dict[int, tuple[Expr, frozenset]]:
    """id -> (call, session keys that are certainly there when it runs) for the calls in `stmts`. A guard lasts up to the
    first call after it other than a pure read: any other code may remove the key. Blocks are not entered: a call in one
    has no entry."""
    out: dict[int, tuple[Expr, frozenset]] = {}

    def ex(e: Expr | None, have: frozenset) -> tuple[frozenset, frozenset]:
        """(keys left after `e`, keys certainly there when `e` is true)."""
        if e is None:
            return have, have
        if _pure_read(e):
            out[id(e)] = (e, have)
            key = session_key(e) or (session_key(e.receiver) if e.name == "present?" else None)
            return have, have | {key} if key else have
        if e.kind == "call" and e.name in _AND + _OR and e.receiver is not None and len(e.args) == 1 and e.block is None:
            left, left_true = ex(e.receiver, have)
            both = e.name in _AND
            right, right_true = ex(e.args[0], left_true if both else left)
            after = have if have <= left and have <= right else frozenset()
            return after, right_true if both else after
        if e.kind == "other" and e.value in ("assignment", "operator_assignment") and len(e.args) == 2 \
                and _assignable(e.args[0]):
            after, true = ex(e.args[1], have)
            # `x ||= v` is true whenever `x` already was: it proves nothing about `v`
            return after, after if e.value == "operator_assignment" else true
        left = have
        # not the dynamic keys: a lookup written there is not recorded, so it stays unguarded
        for x in (e.receiver, *e.args, *e.parts, *e.kwargs.values(), e.block_pass):
            if x is not None:
                left = ex(x, left)[0]
        if e.kind == "call":
            out[id(e)] = (e, left)
        if e.kind not in _INERT and not (e.kind == "other" and e.value in ("conditional", "splat", "hash_splat")):
            left = frozenset()
        return left, left

    def st(lst: list[Stmt], have: frozenset) -> frozenset:
        """The keys left after `lst`."""
        for s in lst:
            have = one(s, have)
        return have

    def one(s: Stmt, have: frozenset) -> frozenset:
        if s.kind == "if":
            after, true = ex(s.cond, have)
            ends = [(lst, st(lst, keys)) for lst, keys in ((s.then, after if s.negated else true),
                                                           (s.orelse, true if s.negated else after))]
            # a branch that returns does not reach the next statement (`return unless session[:k]`)
            left = [end for lst, end in ends if not (lst and lst[-1].kind == "return")]
            return frozenset.intersection(*left) if left else frozenset()
        if s.kind == "begin":
            end = st(s.orelse, st(s.then, have))
            for r in s.rescues:
                st(r.body, frozenset())
            st(s.ensure, frozenset())
            return frozenset() if s.rescues or s.ensure else end
        before = have
        for root in (s.target, s.expr) if s.kind in ("assign", "opassign") else (s.expr, s.target, s.cond):
            if root is s.target and s.kind in ("assign", "opassign"):
                continue
            have = ex(root, have)[0]
        if s.kind in ("assign", "opassign"):
            return have if _assignable(s.target) else frozenset()
        if s.kind == "loop" and not before <= st(s.then, have):
            ex(s.cond, frozenset())             # a later round runs after the condition's and the body's own calls
            st(s.then, frozenset())
            return frozenset()
        if s.kind == "case":
            for end in [st(s.then, have), st(s.orelse, have)]:
                have = have & end
        return have

    st(stmts, frozenset())
    # `retry` runs the `begin` body again after the rescue's code, past the guards before it
    if any(x.kind == "other" and x.value == "retry" for s in walk_stmts(stmts) for e in stmt_exprs(s)
           for x in expr_tree(e)):
        return {i: (call, frozenset()) for i, (call, _) in out.items()}
    return out


def _plain_finder(project: RubyProject, model: str, name: str) -> bool:
    """The model is the project's own, readable, and the finder is Rails'."""
    idx = _index(project)
    return (not any(project.classes[a].partial for a in project.ancestors(model) if a in project.classes)
            and not project.is_dynamic(model) and not idx.wild and name not in idx.tricky and not idx.defs.get(name)
            and not outside_methods(project, model, name))


def session_lookup(project: RubyProject, e: Expr, guards: dict) -> bool:
    """`M.find(S)`, `M.find_by_id(S)`, `M.find_by(id: S)`, or `M.find_by(<secret column>: S)` where `S` is known to be
    there: without that, no session at all finds a user whose column is empty. `M` is a model of users and `S` a key that
    names a logged-in one."""
    if (e.kind != "call" or e.receiver is None or e.receiver.kind != "const" or e.safe_nav or e.block is not None
            or e.block_pass is not None):
        return False
    model = project.resolve_const(str(e.receiver.value).lstrip(":"), [])
    if model is None or not model.split("::")[-1].endswith(_USER_MODELS) or not _plain_finder(project, model, e.name):
        return False
    if e.name in ("find", "find_by_id") and len(e.args) == 1 and not e.kwargs:
        column, value = "id", e.args[0]
    elif e.name == "find_by" and not e.args and len(e.kwargs) == 1:
        column, value = next(iter(e.kwargs.items()))
    else:
        return False
    if value.kind == "call" and value.name in ("to_s", "to_i") and not value.args and not value.safe_nav and value.block is None:
        value = value.receiver
    key = session_key(value)
    if key is None:
        return False
    name = key[1].lower()
    if column == "id":
        return name in _LOGIN_KEYS
    if name not in _LOGIN_KEYS | _SECRET_KEYS:
        return False
    call, have = guards.get(id(e), (None, frozenset()))
    return column in _SECRET_COLUMNS and call is e and key in have
