"""One rule for Rails, Sinatra and Grape: code that runs BEFORE a check and may set the identity makes that check
untrusted.

A route is only PROTECTED when an authenticator provably applies. If something that runs earlier on the same
request may establish who the caller is (a session write, `sign_in`, a Warden `set_user`, an identity ivar ...),
the check that follows only tests what the earlier code put there, so the route is UNKNOWN. The resolvers
(`auth.resolve_rails`, `auth_rack.resolve_sinatra`, `auth_rack.resolve_grape`) keep one running `taint` while they
walk the code in the order the framework runs it, and refuse to trust a check once it is set. Code that runs after
the check never taints it.

What counts, wherever it appears (a statement, an expression, a parameter default, a block or lambda body, and
every project method or helper it calls, at any depth):
  * an assignment to an identity target: an identity ivar, an identity setter (`self.user = x`), `session[:uid]`
    (also through `request.session`, `env['rack.session']` or a local alias of the session), `env['warden']`;
    nested, splat and multiple-assignment targets included; as a statement or inside an expression;
  * a call that sets the identity: `sign_in`, `login`, `set_user` ..., `session.store(:uid, x)`,
    `session.merge!(uid: x)`;
  * a call to a project method that is only partially analysed, or to an unresolved identity-family name.
Harmless code does not count: reading the session, `session[:locale] = ...`, a non-identity ivar, logging, an
ordinary default.

Not readable: a callback or filter whose source cannot be found (no project definition, a non-literal callback)
is not read; the resolvers keep their earlier result for it, except for the identity-family names above.
"""
from __future__ import annotations

import re

from languages.ruby.engine.deny import expr_tree, stmt_exprs, walk_stmts
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, default_stmts
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import (AUTHENTICATE_SCOPE_RE, IDENTITY_IVARS, IDENTITY_SETTERS, KNOWN_AUTHENTICATORS,
                                          SESSION_USER_KEYS, auth_like)

IDENTITY_FAMILY_RE = re.compile(
    r"(?:sign_?in|log_?in|login|impersonat|become|switch_user|as_user|set_user|set_current|authenticate_from|"
    r"from_token|from_session|from_cookie|remember_me|restore_user)")

_SESSION_WRITERS = {"store", "update", "merge!", "replace", "[]="}
_DISPATCH = {"send", "public_send", "__send__", "try", "try!"}
_ENV_KEY_RE = re.compile(r"warden|rack\.session|remote_user|user|auth|session|identity|token|login", re.I)
_REQUEST_NAMES = {"request", "req"}


def _lit(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("sym", "str") and isinstance(e.value, str) else None


def _bare(e: Expr | None) -> str | None:
    """The name of a local variable or a receiver-less call without arguments (`env` may be either)."""
    if e is None:
        return None
    if e.kind == "lvar":
        return str(e.value)
    if e.kind == "call" and e.receiver is None and not e.args and e.block is None:
        return e.name
    return None


def _is_request(e: Expr | None) -> bool:
    return e is not None and (e.kind == "self" or _bare(e) in _REQUEST_NAMES)


def _is_env(e: Expr | None) -> bool:
    """`env`, `request.env` or `req.env`."""
    if e is None:
        return False
    if _bare(e) == "env":
        return True
    return e.kind == "call" and e.name == "env" and not e.args and _is_request(e.receiver)


def _name_of(e: Expr | None) -> str | None:
    if e is None:
        return None
    if e.kind in ("lvar", "ivar", "cvar", "gvar"):
        return str(e.value)
    return None


def is_session(e: Expr | None, aliases: frozenset[str] = frozenset()) -> bool:
    """The session, however it is reached: `session`, `request.session`, `env['rack.session']`, or a name that was
    assigned one of those."""
    if e is None:
        return False
    n = _name_of(e)
    if n is not None:
        return n in aliases
    if e.kind == "call" and e.name == "session" and not e.args:
        return e.receiver is None or _is_request(e.receiver)
    if e.kind == "call" and e.name == "[]" and len(e.args) == 1 and _is_env(e.receiver):
        return _lit(e.args[0]) == "rack.session"
    return False


def _session_key_identity(k: Expr | None) -> bool:
    """A session key that may hold the identity: a non-literal key, one of the known keys, or one whose text is
    auth-like (`:logged_in`, `:is_admin`). `:locale` is not."""
    s = _lit(k)
    if s is None:
        return True
    return s in SESSION_USER_KEYS or s.lower() in SESSION_USER_KEYS or auth_like(s)


def _env_key_identity(k: Expr | None) -> bool:
    s = _lit(k)
    return s is None or bool(_ENV_KEY_RE.search(s))


def _session_aliases(stmts: list[Stmt]) -> frozenset[str]:
    """Names that hold the session (`s = session`), found by a fixpoint over the statements' assignments."""
    found: set[str] = set()
    while True:
        before = len(found)
        for st in walk_stmts(stmts):
            if st.kind in ("assign", "opassign") and st.target is not None and st.expr is not None:
                n = _name_of(st.target)
                if n is not None and is_session(st.expr, frozenset(found)):
                    found.add(n)
        if len(found) == before:
            return frozenset(found)


def target_identity(t: Expr | None, aliases: frozenset[str] = frozenset(),
                    ivars: frozenset[str] | set[str] = IDENTITY_IVARS) -> bool:
    """Does assigning to target `t` (any depth, any kind) write the identity? Targets of a kind that is not
    recognised are looked through: every sub-expression of an unknown node is tested."""
    if t is None:
        return False
    if t.kind == "ivar":
        return t.value in ivars
    if t.kind in ("lvar", "cvar", "gvar", "const"):
        return False
    if t.kind == "call":
        if t.name in IDENTITY_SETTERS or t.name + "=" in IDENTITY_SETTERS:
            return True
        k = t.args[0] if t.args else None
        if t.name == "[]" and t.receiver is not None:
            if is_session(t.receiver, aliases):
                return _session_key_identity(k)
            if _is_env(t.receiver):
                return _env_key_identity(k)
            return False
        return False
    # array / splat / any lowered node of another kind: every part may be a target
    return any(target_identity(x, aliases, ivars) for x in t.args)


def _hash_keys_identity(e: Expr) -> bool:
    """Do the arguments of `session.merge!(...)` / `update` / `replace` carry an identity key (or an opaque one)?"""
    parts = list(e.args) + [e]
    for p in parts:
        if p is e:
            if any(_session_key_identity(Expr("sym", e.line, value=k)) for k in e.kwargs):
                return True
        elif p.kind == "hash":
            if any(_session_key_identity(Expr("sym", e.line, value=k)) for k in p.kwargs):
                return True
        else:
            return True        # not a literal hash: anything may be in it
    return False


def _expr_identity(e: Expr, aliases: frozenset[str], ivars=IDENTITY_IVARS) -> str | None:
    """Why this single expression node sets the identity (None when it does not)."""
    if e.kind == "other" and "assign" in str(e.value) and e.args:
        # an assignment used as a value: the first lowered child is the target
        if target_identity(e.args[0], aliases, ivars):
            return "assigns the signed-in identity"
        return None
    if e.kind != "call":
        return None
    if e.name in IDENTITY_SETTERS:
        return f"sets the signed-in identity ({e.name})"
    if e.name in _SESSION_WRITERS and is_session(e.receiver, aliases):
        if e.name in ("[]=", "store"):
            hit = _session_key_identity(e.args[0] if e.args else None)
        else:
            hit = _hash_keys_identity(e)
        if hit:
            return f"sets the signed-in identity (session.{e.name})"
    elif e.name == "[]=" and _is_env(e.receiver):
        if _env_key_identity(e.args[0] if e.args else None):
            return "sets the signed-in identity (env[]=)"
    return None


class _Query:
    """One question ("does this code taint?") over the code and every project method it calls. Each method is read
    once (a visited set), so the cost is linear in the size of the code, whatever the call graph looks like."""

    def __init__(self, project: RubyProject, cls: str | None, helpers: dict[str, MethodIR] | None, follow: bool = True):
        self.project, self.cls, self.helpers, self.follow = project, cls, helpers or {}, follow
        self.seen: list[object] = []          # methods read in full
        self.seen_defaults: list[object] = []  # methods whose defaults were read (guard mode)
        # the identity ivars: the fixed list, and every ivar the project's identity methods (`current_user`) read
        self.ivars = frozenset(IDENTITY_IVARS) | frozenset(_project_identity_ivars(project))

    def _callees(self, name: str) -> list[MethodIR]:
        out: list[MethodIR] = []
        h = self.helpers.get(name)
        if h is not None:
            out.append(h)
        if self.cls is not None:
            m = self.project.find_method(self.cls, name)
            if m is not None and not any(m is x for x in out):
                out.append(m)
        return out

    def _targets(self, e: Expr) -> tuple[str | None, list[MethodIR], bool]:
        """(name, project methods it may run, name is a bare call) for a call expression; name None when `e` is not a
        call to something that can be followed. A receiver-less or `self.` call (also through `send(:name)`), or a
        call on a project class (`Helper.setup`), is followed."""
        if e.kind != "call":
            return None, [], False
        name = e.name
        recv = e.receiver
        bare = recv is None or recv.kind == "self"
        if name in _DISPATCH and bare and e.args and _lit(e.args[0]) is not None:
            name = _lit(e.args[0])
        if bare:
            return name, self._callees(name), True
        if recv is not None and recv.kind == "const":
            full = self.project.resolve_const(str(recv.value).lstrip(":"), [])
            if full is not None and full in self.project.classes:
                m = self.project.find_method(full, name, singleton=True)
                if m is not None:
                    return f"{full}.{name}", [m], False
        return None, [], False

    def stmts(self, stmts: list[Stmt], who: str) -> str | None:
        aliases = _session_aliases(stmts)
        queue: list[tuple[str, MethodIR]] = []
        for st in walk_stmts(stmts):
            why = None
            if st.target is not None and target_identity(st.target, aliases, self.ivars):
                why = "assigns the signed-in identity"
            if why is None:
                for e in stmt_exprs(st):
                    why = _expr_identity(e, aliases, self.ivars)
                    if why is not None:
                        break
            if why is not None:
                return f"{who} {why}"
            if not self.follow:
                continue
            for e in stmt_exprs(st):
                name, callees, readable = self._targets(e)
                if name is None:
                    continue
                if not callees:
                    if (readable and IDENTITY_FAMILY_RE.search(name) and name not in KNOWN_AUTHENTICATORS
                            and not AUTHENTICATE_SCOPE_RE.match(name)):
                        return f"{who} -> {name} is an unresolved identity-family callback"
                    continue
                for m in callees:
                    if not any(m is x for x in self.seen):
                        self.seen.append(m)
                        queue.append((f"{who} -> {name}", m))
        for label, m in queue:
            if m.partial:
                return f"{label} is partially analyzed"
            why = self.stmts(default_stmts(m) + m.body, label)
            if why:
                return why
        return None


    def defaults(self, stmts: list[Stmt], who: str) -> str | None:
        """Guard mode: only the parameter defaults of the methods and blocks `stmts` reach. The check's own code is
        judged by deny.py (a check may memoise the user it looks up), but a default runs before the check's body and
        is not covered there. A default is read in full, with everything it calls."""
        queue: list[tuple[str, MethodIR]] = []
        for st in walk_stmts(stmts):
            for e in stmt_exprs(st):
                if e.block is not None:
                    why = self.stmts(default_stmts(e.block), who)
                    if why:
                        return why
                name, callees, _readable = self._targets(e)
                if name is None:
                    continue
                for m in callees:
                    if not any(m is x for x in self.seen_defaults):
                        self.seen_defaults.append(m)
                        queue.append((f"{who} -> {name}", m))
        for label, m in queue:
            why = self.stmts(default_stmts(m), label) or self.defaults(m.body, label)
            if why:
                return why
        return None


def _project_identity_ivars(project: RubyProject) -> set[str]:
    from languages.ruby.engine.deny import _index
    return set(_index(project).identity_ivars)


def check_taint(project: RubyProject, cls: str | None, owner, who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    """Why the defaults that run before a CHECK may set the identity: the defaults of the method or block that is the
    check, and of every project method / helper it calls. Used for the check itself; code that runs before it is
    read by `stmts_taint`."""
    q = _Query(project, cls, helpers)
    return q.stmts(default_stmts(owner), who) or q.defaults(owner.body, who)


def guard_taint(project: RubyProject, cls: str | None, stmts: list[Stmt], who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    """The same for one inline guard statement: a direct write in it, and the defaults of what it calls."""
    q = _Query(project, cls, helpers, follow=False)
    return q.stmts(stmts, who) or _Query(project, cls, helpers).defaults(stmts, who)


def stmts_taint(project: RubyProject, cls: str | None, stmts: list[Stmt], who: str,
                helpers: dict[str, MethodIR] | None = None, follow: bool = True) -> str | None:
    """Why `stmts` (and, with `follow`, every project method / helper they call) may set the identity."""
    return _Query(project, cls, helpers, follow).stmts(stmts, who)


def owner_taint(project: RubyProject, cls: str | None, owner, who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    """The same for a method or a block: its defaults (they run before the body) and its body."""
    return stmts_taint(project, cls, default_stmts(owner) + owner.body, who, helpers)


def method_taint(project: RubyProject, cls: str, name: str, helpers: dict[str, MethodIR] | None = None) -> str | None:
    """Why callback `name` may establish an identity from client input (None when it provably does not, or when it
    cannot be read: an unresolved name is only tainted when it belongs to the identity family)."""
    meth = project.find_method(cls, name)
    if meth is None:
        h = (helpers or {}).get(name)
        if h is None:
            if name in KNOWN_AUTHENTICATORS or AUTHENTICATE_SCOPE_RE.match(name):
                return None
            if IDENTITY_FAMILY_RE.search(name):
                return f"{name} is an unresolved identity-family callback"
            return None
        meth = h
    if meth.partial:
        return f"{name} is partially analyzed"
    q = _Query(project, cls, helpers)
    q.seen.append(meth)
    return q.stmts(default_stmts(meth) + meth.body, name)


# -- project middleware ------------------------------------------------------------------------------------------
_MW_CALLS = {"use", "insert_before", "insert_after", "insert", "swap", "unshift"}


def middleware_taint(project: RubyProject, names: list[str]) -> str | None:
    """Why a project-defined middleware among `names` writes the identity (env['warden'], env['rack.session'],
    the session ...). A middleware that is not a project class (Rack::Auth::Basic, Rack::Deflater) is not read:
    it does not write the session."""
    for raw in names:
        full = project.resolve_const(raw.lstrip(":"), []) or (raw.lstrip(":") if raw.lstrip(":") in project.classes else None)
        if full is None or full not in project.classes:
            continue
        for a in project.ancestors(full):
            info = project.classes.get(a)
            if info is None:
                continue
            ms = list(info.methods.values()) + list(info.singleton_methods.values())
            for m in ms:
                if m.partial:
                    return f"project middleware {a}#{m.name} is partially analyzed"
                q = _Query(project, a, None)
                why = q.stmts(default_stmts(m) + m.body, f"project middleware {a}#{m.name}")
                if why:
                    return why
            for d in info.defs:
                why = stmts_taint(project, a, d.body, f"project middleware {a}")
                if why:
                    return why
    return None


def rails_middleware_names(project: RubyProject) -> list[str]:
    """Constants given to `config.middleware.use / insert_before / insert_after / swap` anywhere in the project."""
    key = "rails_middleware_names"
    hit = project.cache.get(key)
    if hit is not None:
        return hit
    out: list[str] = []
    for fir in project.files.values():
        stmts = list(fir.top)
        for c in fir.classes:
            stmts += c.body + c.concern_included
            for m in c.methods + c.concern_class_methods:
                stmts += default_stmts(m) + m.body
        for m in fir.top_methods:
            stmts += default_stmts(m) + m.body
        for st in walk_stmts(stmts):
            for e in stmt_exprs(st):
                for x in expr_tree(e):
                    if (x.kind == "call" and x.name in _MW_CALLS and x.receiver is not None
                            and x.receiver.kind == "call" and x.receiver.name == "middleware"):
                        out += [str(a.value).lstrip(":") for a in x.args if a.kind == "const"]
    project.cache[key] = out
    return out
