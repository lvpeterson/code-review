"""The gate on "protected": a route stays PROTECTED only when one of its trusted authenticators is a plain, proven
form (F1-F6, see the README). The resolvers decide as before; this module only looks at the authenticator they chose
and at the IR of its definition, and `gate` can only demote PROTECTED to UNKNOWN. Anything not recognised here is not
proven. Used by the Rails, Sinatra and Grape resolvers."""
from __future__ import annotations

import re

from languages.ruby.engine.deny import (_index, _is_deny_status, _is_store_read, _Run, _status, _stmt_exits,
                                        _trusted_store_read, expr_tree, stmt_exprs, walk_stmts)
from languages.ruby.engine.identity import engine
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import AUTHENTICATE_SCOPE_RE, USER_VALUE_RE

NOT_PROVEN = "authenticator form not on the proven list"

_HTTP_AUTH = {"authenticate_or_request_with_http_basic", "authenticate_or_request_with_http_token"}
_EQUALS = {"==", "eql?", "equal?"}
_SECURE_COMPARE = {"secure_compare", "fixed_length_secure_compare"}
_REQUEST_DATA = {"params", "request", "headers", "cookies", "session", "env"}
_DECLARERS = {"delegate", "attr", "attr_reader", "attr_accessor", "mattr_reader", "mattr_accessor", "cattr_reader",
              "cattr_accessor", "thread_mattr_reader", "thread_mattr_accessor", "def_delegator", "def_delegators",
              "def_instance_delegator", "def_instance_delegators", "attribute"}
_LITERALS = {"sym", "str", "true", "false", "nil"}
# `authenticate_user_from_token!` and friends are not Devise's per-scope helper (many of them never deny)
_NOT_A_SCOPE = re.compile(r"_(?:from|with|by|if|unless)_")


def _declared_names(project: RubyProject) -> frozenset:
    """Names a class-level macro may define (`delegate`, `attr_reader` ...)."""
    hit = project.cache.get("proven_declared")
    if hit is None:
        out: set[str] = set()
        for f in project.files.values():
            stmts = list(f.top)
            for c in f.classes:
                stmts += c.body + c.concern_included
            for st in walk_stmts(stmts):
                for e in stmt_exprs(st):
                    for x in expr_tree(e):
                        if x.kind == "call" and x.name in _DECLARERS:
                            out.update(str(a.value).lstrip(":@") for a in x.args if a.kind in ("sym", "str"))
        hit = project.cache["proven_declared"] = frozenset(out)
    return hit


def _bare(e: Expr | None, name: str | None = None) -> bool:
    """A receiver-less call with no block (and the given name)."""
    return (e is not None and e.kind == "call" and e.receiver is None and e.block is None and e.block_pass is None
            and not e.safe_nav and (name is None or e.name == name))


def _no_args(e: Expr) -> bool:
    return not e.args and not e.kwargs


def _literal_args(e: Expr) -> bool:
    vals = [x for a in e.args for x in (list(a.kwargs.values()) if a.kind == "hash" else [a])]
    return all(a.kind in _LITERALS for a in vals + list(e.kwargs.values()))


def _options(e: Expr) -> dict:
    out = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            out.update(a.kwargs)
    return out


def _value(s: Stmt) -> Expr | None:
    """The expression of a plain statement, with or without a leading `return`."""
    return s.expr if s.kind in ("expr", "return") else None


def _single_if(s: Stmt) -> Stmt | None:
    """The one statement of an `if` / `unless` that has nothing else in it."""
    if s.kind == "if" and s.cond is not None and len(s.then) == 1 and not s.orelse and not s.ensure and not s.rescues:
        return s.then[0]
    return None


def _const_rooted(e: Expr) -> bool:
    while e.kind == "call" and e.receiver is not None:
        e = e.receiver
    return e.kind == "const"


class Forms:
    def __init__(self, project: RubyProject, cls: str | None, framework: str, helpers: dict | None = None):
        self.project, self.cls, self.framework, self.helpers = project, cls, framework, helpers
        self.run = _Run(project, cls, 0, "", helpers)

    # -- names --------------------------------------------------------------------------------------------------------
    def lookup(self, name: str):
        """The MethodIR `name` resolves to here, None when the project does not define it anywhere, or False when it
        is defined or redefined in a way that cannot be followed."""
        idx = _index(self.project)
        if self.run._tricky(name) or name in _declared_names(self.project) or name in engine(self.project).aliases:
            return False
        if self.helpers is not None:
            if name in self.helpers:
                return False if self.run._helper_conflict(name) else self.helpers[name]
            if name in idx.helper_names:
                return False
        m = self.project.find_method(self.cls, name) if self.cls else None
        if m is not None:
            return m
        return False if idx.defs.get(name) or idx.wild else None

    def gem(self, name: str) -> bool:
        return self.lookup(name) is None

    def devise(self, name: str) -> bool:
        return self.run._has_devise() and self.gem(name)

    # -- F1 -----------------------------------------------------------------------------------------------------------
    def devise_helper(self, name: str) -> bool:
        return bool(AUTHENTICATE_SCOPE_RE.match(name)) and not _NOT_A_SCOPE.search(name) and self.devise(name)

    # -- F2 -----------------------------------------------------------------------------------------------------------
    def warden_object(self, r: Expr | None) -> bool:
        if _bare(r, "warden"):
            return _no_args(r) and self.gem("warden")
        if r is None or r.kind != "call" or r.name != "[]" or len(r.args) != 1 or r.args[0].value != "warden":
            return False
        env = r.receiver
        if env is None or env.kind != "call" or env.name != "env" or not _no_args(env):
            return False
        if env.receiver is None:
            return self.gem("env")
        return _bare(env.receiver, "request") and self.gem("request")

    def warden_call(self, e: Expr) -> bool:
        return (e.kind == "call" and e.name == "authenticate!" and e.block is None and e.block_pass is None
                and not e.safe_nav and _literal_args(e) and self.warden_object(e.receiver))

    # -- F5 -----------------------------------------------------------------------------------------------------------
    def block_compares(self, b: Block | None) -> bool:
        """The last expression is a comparison, or `&&` of comparisons, of a block parameter with something the client
        does not choose; the block cannot leave early and never reassigns a parameter."""
        if b is None or not b.body or b.defaults:
            return False
        params = {p for p in b.params if p and p[0] not in "*&" and not p.endswith(":")}
        if not params:
            return False
        for st in walk_stmts(b.body):
            if _stmt_exits(st) and not (st is b.body[-1] and st.kind == "expr"):
                return False
            if st.target is not None and str(st.target.value) in params:
                return False
        last = b.body[-1]
        if last.kind != "expr" or last.expr is None or _stmt_exits(last):
            return False

        def mentions(x: Expr) -> bool:
            return any(t.kind == "lvar" and t.value in params for t in expr_tree(x))

        def supplied(x: Expr) -> bool:       # a parameter, or `Const.digest(param)`
            if x.kind == "lvar":
                return x.value in params
            return x.kind == "call" and not x.name.endswith("?") and x.name != "!" and _const_rooted(x) \
                and any(a.kind == "lvar" and a.value in params for a in x.args)

        def expected(x: Expr) -> bool:       # a literal, a constant or a call on one; never request data
            if mentions(x) or x.kind in ("nil", "true", "false"):
                return False
            if any(t.kind == "call" and t.receiver is None and t.name in _REQUEST_DATA for t in expr_tree(x)):
                return False
            return x.kind == "str" or _const_rooted(x)

        def compares(x: Expr | None) -> bool:
            if x is None or x.kind != "call" or x.block is not None or x.safe_nav:
                return False
            if x.name in ("&&", "and"):
                return len(x.args) == 1 and compares(x.receiver) and compares(x.args[0])
            if x.name in _SECURE_COMPARE:
                if x.receiver is None and not self.gem(x.name):
                    return False
                sides = list(x.args)
            elif x.name in _EQUALS and x.receiver is not None:
                sides = [x.receiver, *x.args]
            else:
                return False
            if len(sides) != 2:
                return False
            a, c = sides
            return (supplied(a) and expected(c)) or (supplied(c) and expected(a))

        return compares(last.expr)

    def http_call(self, e: Expr) -> bool:
        return (e.kind == "call" and e.receiver is None and e.name in _HTTP_AUTH and self.gem(e.name)
                and self.block_compares(e.block))

    def basic_macro(self, kw: dict) -> bool:
        """`http_basic_authenticate_with name:, password:` with literal strings or constants."""
        return self.gem("http_basic_authenticate_with") and all(
            k in kw and kw[k].kind in ("str", "const") for k in ("name", "password"))

    # -- F4 -----------------------------------------------------------------------------------------------------------
    def trusted_key(self, e: Expr | None) -> bool:
        """`session[:lit]`, `cookies.signed / encrypted[:lit]` or a warden read, as deny.py trusts them."""
        if e is None or e.kind != "call" or e.safe_nav or not _is_store_read(e) or not _trusted_store_read(e):
            return False
        root = e.receiver
        while root.receiver is not None:
            root = root.receiver
        return self.gem(root.name)

    def lookup_value(self, e: Expr | None) -> bool:
        """`M.find_by(id: S)`, `M.find(S)` or `M.find_by_id(S)`."""
        if (e is None or e.kind != "call" or e.receiver is None or e.receiver.kind != "const" or e.block is not None
                or e.block_pass is not None):
            return False
        model = self.project.resolve_const(str(e.receiver.value).lstrip(":"), [])
        if model is not None and self.project.find_method(model, e.name, True) is not None:
            return False
        if e.name == "find_by":
            kw = _options(e)
            return set(kw) == {"id"} and all(a.kind == "hash" for a in e.args) and self.trusted_key(kw["id"])
        return e.name in ("find", "find_by_id") and not e.kwargs and len(e.args) == 1 and self.trusted_key(e.args[0])

    def assignment(self, s: Stmt, ops: tuple[str, ...]) -> str | None:
        """The `@current_x` a single F4 assignment sets (`||=` / `=`, optionally under `if S`), else None."""
        if s.kind == "if":
            inner = _single_if(s)
            if inner is None or s.negated or not self.trusted_key(s.cond):
                return None
            s = inner
        if s.kind not in ("assign", "opassign") or s.target is None or s.target.kind != "ivar":
            return None
        op = s.op if s.kind == "opassign" else "="
        name = str(s.target.value)
        if op not in ops or not USER_VALUE_RE.match(name.lstrip("@")) or not self.lookup_value(s.expr):
            return None
        return name

    def reader(self, name: str) -> bool:
        m = self.lookup(name)
        return isinstance(m, MethodIR) and self._plain(m) and self.assignment(m.body[0], ("||=",)) == "@" + name

    @staticmethod
    def _plain(m: MethodIR) -> bool:
        return not m.partial and not m.params and not m.defaults and len(m.body) == 1

    # -- F3 -----------------------------------------------------------------------------------------------------------
    def deny(self, e: Expr | None) -> bool:
        if not _bare(e) or not self.gem(e.name):
            return False
        n, first = e.name, e.args[0] if e.args else None
        rails = self.framework == "rails"
        if n == "redirect_to":
            return first is not None
        if n == "head":
            return rails and _is_deny_status(_status(first if first is not None and first.kind != "hash"
                                                     else _options(e).get("status")))
        if n == "render":
            return rails and _is_deny_status(_status(_options(e).get("status")))
        if n == "raise":
            return first is not None and first.kind == "const" and len(e.args) <= 2
        if n == "halt":
            return self.framework == "sinatra" and _is_deny_status(_status(first))
        if n == "error!":
            return self.framework == "grape" and len(e.args) >= 2 and _is_deny_status(_status(e.args[1]))
        if n == "throw":
            return first is not None and first.kind == "sym" and first.value == "warden"
        return rails and n == "request_http_basic_authentication"

    def present(self, e: Expr | None, setters: set) -> bool:
        """`P`: truthy only for a signed-in caller."""
        if e is None:
            return False
        if e.kind == "ivar":
            return e.value in setters
        if e.kind != "call" or e.safe_nav or e.block is not None or e.block_pass is not None:
            return False
        r, n = e.receiver, e.name
        if r is None and _no_args(e):
            if USER_VALUE_RE.match(n):
                return self.devise(n) or self.reader(n)
            if n == "signed_in?":
                return self.devise(n)
            if n.endswith("_signed_in?"):
                user = "current_" + n[:-len("_signed_in?")]
                return self.devise(n) and (self.gem(user) or self.reader(user))
            return False
        if n == "[]":
            return (_bare(r, "session") and _no_args(r) and self.gem("session") and len(e.args) == 1
                    and e.args[0].kind in ("sym", "str") and isinstance(e.args[0].value, str) and not e.kwargs)
        if not (_bare(r, "warden") and _no_args(r) and self.gem("warden") and _literal_args(e)):
            return False
        return n == "authenticated?" or (n == "user" and _no_args(e))

    def guard(self, s: Stmt, setters: set) -> bool:
        """`DENY unless P`, `DENY if !P`, `DENY if P.nil?` / `P.blank?`."""
        inner = _single_if(s)
        if inner is None or not self.deny(_value(inner)):
            return False
        c = s.cond
        if s.negated:
            return self.present(c, setters)
        if c.kind != "call" or c.name not in ("!", "not", "nil?", "blank?") or c.safe_nav or c.args:
            return False
        return self.present(c.receiver, setters)

    # -- the authenticators ---------------------------------------------------------------------------------------------
    def body(self, stmts: list[Stmt], setters: set, depth: int = 0) -> bool:
        """A method or filter block of exactly one statement: an F2, F3 or F5 form, or (depth 0 only, F6) one call
        to an F1 helper or to a method that is itself an F2, F3 or F5 form."""
        if len(stmts) != 1:
            return False
        s = stmts[0]
        if self.guard(s, setters):
            return True
        e = _value(s)
        if e is None or e.kind != "call":
            return False
        if self.warden_call(e) or self.http_call(e):
            return True
        if depth or e.block is not None or e.block_pass is not None or e.safe_nav \
                or not (e.receiver is None or e.receiver.kind == "self"):
            return False
        m = self.lookup(e.name)
        if m is None:
            return _literal_args(e) and self.devise_helper(e.name)
        return m is not False and _no_args(e) and self.method(m, setters, 1)

    def method(self, m: MethodIR, setters: set, depth: int = 0) -> bool:
        return not m.partial and not m.params and not m.defaults and self.body(m.body, setters, depth)

    def callback(self, name: str, setters: set) -> bool:
        m = self.lookup(name)
        if m is None:
            return self.devise_helper(name)
        return m is not False and self.method(m, setters)

    def block(self, b: Block, setters: set) -> bool:
        return not b.defaults and self.body(b.body, setters)

    def sets(self, stmts: list[Stmt]) -> set:
        """The `@current_x` an earlier callback of this body certainly sets: an F4 assignment, or a call of an F4
        reader."""
        if len(stmts) != 1:
            return set()
        e = _value(stmts[0])
        if _bare(e) and _no_args(e) and USER_VALUE_RE.match(e.name) and self.reader(e.name):
            return {"@" + e.name}
        name = self.assignment(stmts[0], ("||=", "="))
        return {name} if name else set()

    def callback_sets(self, name: str) -> set:
        if USER_VALUE_RE.match(name) and self.reader(name):
            return {"@" + name}
        m = self.lookup(name)
        return self.sets(m.body) if isinstance(m, MethodIR) and not m.partial else set()


def gate(project: RubyProject, route, info, proven: bool):
    """Demote a PROTECTED result none of whose trusted authenticators is a proven form. Never anything else."""
    if info.state != "protected" or proven:
        return info
    info.reasons = [f"{NOT_PROVEN}: {info.source}"]
    info.state, info.source = "unknown", "none"
    project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {info.reasons[0]}")
    return info
