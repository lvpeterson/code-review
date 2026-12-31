"""Effective authentication state of a Rails route.

States (the shape every language shares): "protected" | "anonymous" |
"unprotected" | "unknown". A route wrongly marked protected is a false safe,
so anything uncertain is unknown.

Pipeline (`resolve_rails`):
  1. Replay the controller's class-level callbacks (`project.class_body`,
     root first) for the route's action: before/around callbacks, `prepend_`
     / `append_` forms, `*_filter` aliases, `only:` / `except:`, and
     `skip_*` removals. `if:` / `unless:` anywhere makes a callback or a
     skip an unknown candidate, never an authenticator.
  2. Classify each surviving callback (deny.py): a known authenticator the
     project does not redefine, or a project method that DENIES, is an
     authenticator; a lambda / block / unresolved name is unknown.
  3. Inline guard in the action body before its first render / respond_to /
     redirect_to / model call, route-level Devise `authenticate` blocks and
     lambda constraints.
  4. State: PROTECTED when an authenticator applies; else ANONYMOUS when an
     authenticator was skipped; else UNKNOWN with any unknown candidate;
     else UNPROTECTED.

Stricter than a plain "any authenticator wins": a callback authenticator is
only trusted when nothing can hide a later `skip_*` -- a partial class in the
ancestry, an opaque (non-project, non-framework) ancestor, or a callback
declaration nested in a block / conditional / `with_options` in a class body
-- those make the route UNKNOWN. Route-level (Devise block) and inline
authenticators are not affected by class-level skips.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from types import SimpleNamespace

from languages.ruby.engine.deny import (DENIES, NEVER, UNKNOWN as V_UNKNOWN, Reasons, SoftReason, classify_block,
                                        default_problem,
                                        classify_method, expr_tree, exprs_hard, is_weak, stmt_exprs, tri, walk_stmts)
from languages.ruby.engine.conditions import FORGERY_MACROS, Harmless, placed_macros
from languages.ruby.engine.explain import why_unknown
from languages.ruby.engine.identity import (Running, check_taint, block_summary, engine, exprs_summary, guard_defaults_summary,
                                            method_summary, slots_of, stmts_summary)
from languages.ruby.engine.identity_sources import hook_taint, middleware_running, rails_middleware_names
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.outside import _sent, class_code, in_page_cache, other_hook, with_owner
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.proven import Forms, entry_gate, gate
from languages.ruby.engine.refusal import refuses_by_user
from languages.ruby.engine.session_user import certain
from languages.ruby.engine.tables import (AUTHENTICATE_SCOPE_RE, DYNAMIC_DISPATCH, IDENTITY_SETTERS,
                                          KNOWN_AUTHENTICATORS, KNOWN_AUTHORIZERS, PURE_METHODS, SIGNED_IN_PRED_RE, USER_VALUE_RE,
                                          auth_like)

PROTECTED, ANONYMOUS, UNPROTECTED, UNKNOWN = "protected", "anonymous", "unprotected", "unknown"

# Callback rule: a SoftReason among the unknown reasons of a route does not block "unprotected" (see
# `resolve_rails`); each one is reported with this prefix so the finding can name it.
ASSUMED_NOT_AUTH = "assumed not to authenticate (unresolved, nothing auth-like): "


def split_soft(reasons: list[str]) -> tuple[list[str], list[str]]:
    """(hard reasons, soft reasons): a reason blocks unless it is typed SoftReason."""
    return ([r for r in reasons if not isinstance(r, SoftReason)], [r for r in reasons if isinstance(r, SoftReason)])

# Ancestors with no ClassInfo that are known not to declare or skip callbacks.
_BENIGN_OPAQUE = {
    "ActionController::Base", "ActionController::API", "ActionController::Metal",
    "Pundit", "Pundit::Authorization", "CanCan::ControllerAdditions",
    "Devise::Controllers::Helpers", "Devise::Controllers::UrlHelpers",
}

_ADD_RE = re.compile(r"^(?:(prepend|append)_)?(before|around)_(?:action|filter)$")
_SKIP_RE = re.compile(r"^skip_(?:(before|around)_)?(?:action|filter)$|^skip_action_callback$")
_SKIP_AFTER_RE = re.compile(r"^skip_after_(?:action|filter)$")
_AFTER_RE = re.compile(r"^(?:(?:prepend|append)_)?after_(?:action|filter)$")
_CALLBACKISH_RE = re.compile(
    r"^(?:(?:prepend|append)_)?(?:before|around|after)_(?:action|filter)$|^skip_(?:(?:before|around|after)_)?"
    r"(?:action|filter)$|^skip_action_callback$|^(?:set|skip)_callback$|^with_options$|^skip_authorization_check$"
    r"|^http_basic_authenticate_with$")
_AUTHZ_MACROS = {"load_and_authorize_resource", "authorize_resource", "check_authorization"}
_VERIFY = {"verify_authorized", "verify_policy_scoped"}
_ROLE_PREDS = {"admin?", "is_admin?", "superadmin?", "staff?", "moderator?", "has_role?", "can?", "cannot?"}
_ROLE_NAMES = {"role", "roles"}
_ROUTE_DEVISE_RE = re.compile(r"^route authenticated? :(\w+) ")
_UNK = object()   # an only: / except: option that is not a literal symbol list


@dataclass
class AuthInfo:
    state: str
    source: str
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    authorization: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    assumed: list[str] = field(default_factory=list)    # callback rule: the callbacks assumed not to authenticate
    set_aside: str = ""     # the authenticator that `entry_gate` set aside (only used to explain an `unknown`)

    def as_meta(self) -> dict:
        out = {"state": self.state, "source": self.source, "reasons": list(self.reasons),
                "notes": list(self.notes) + [f"skipped: {s}" for s in self.skipped],
                "authorization": list(self.authorization), "assumed": list(self.assumed)}
        if self.state == UNKNOWN:
            out["why_unknown"] = why_unknown(self.reasons, self.set_aside)      # text only: the verdict is already final
        return out


@dataclass
class _Ev:
    op: str                      # "add" | "skip" | "skipafter" | "after" | "macro"
    macro: str                   # the call name as written
    kind: str                    # add: before|around; skip: before|around|any
    prepend: bool
    names: list[str]
    odd: bool                    # a non-literal argument (lambda, class, method(...))
    block: bool
    only: object
    exc: object
    cond: bool                   # if: / unless: (or unparseable options)
    file: str
    line: int
    odd_name: bool = False       # a non-literal argument that may be a callback NAME (not a lambda / proc)
    argexprs: list = field(default_factory=list)  # the macro's arguments, option keys and blocks (callback rule)
    optnames: list = field(default_factory=list)  # method names given in `if:` / `unless:` options
    blocks: list = field(default_factory=list)   # literal block / lambda / proc callbacks
    opaque: bool = False         # a non-name argument that is not a literal block or lambda
    creds: dict = field(default_factory=dict)      # the options of `http_basic_authenticate_with`


@dataclass
class _Cb:
    name: str | None
    macro: str
    kind: str
    uncertain: str               # non-empty: why this callback may or may not apply
    file: str
    line: int
    argexprs: list = field(default_factory=list)
    optnames: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    opaque: bool = False
    creds: dict = field(default_factory=dict)
    conds: list = field(default_factory=list)      # conditions to prove (`_other_conditions`)


def _sym(e: Expr) -> str | None:
    return e.value if e.kind in ("sym", "str") and isinstance(e.value, str) else None


def _name_set(e: Expr | None):
    if e is None:
        return None
    s = _sym(e)
    if s is not None:
        return {s}
    if e.kind == "array":
        out = set()
        for a in e.args:
            v = _sym(a)
            if v is None:
                return _UNK
            out.add(v)
        return out
    return _UNK


def _stmt_file(project: RubyProject, owner: str, s: Stmt) -> str:
    info = project.classes.get(owner)
    if info is None:
        return ""
    for d in info.defs:
        if any(x is s for x in d.body) or any(x is s for x in d.concern_included):
            return d.file
    return info.defs[0].file if info.defs else ""


def is_skip_callback_after(e: Expr) -> bool:
    """skip_callback :process_action, :after, :name"""
    if e.name != "skip_callback" or e.receiver is not None and e.receiver.kind != "self":
        return False
    pos = [a for a in e.args if a.kind != "hash"]
    return (len(pos) >= 2 and (_sym(pos[0]) or "").lstrip(":") == "process_action"
            and (_sym(pos[1]) or "").lstrip(":") == "after")


def _option_names(kw: dict[str, Expr]) -> list[str]:
    """Method names given in `if:` / `unless:` as a symbol, a string or an array of them."""
    out: list[str] = []
    for k in ("if", "unless"):
        v = kw.get(k)
        if v is None:
            continue
        for x in (v.args if v.kind == "array" else [v]):
            if x.kind in ("sym", "str") and isinstance(x.value, str):
                out.append(x.value.lstrip(":"))
    return out


def _parse_basic_macro(e: Expr, file: str) -> _Ev:
    """`http_basic_authenticate_with name:, password:[, only:, except:, if:, unless:]` is an add-before
    authenticator. Without both name: and password: (or with a splat) it is not understood."""
    kw = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            kw.update(a.kwargs)
    pos = [a for a in e.args if a.kind != "hash"]
    odd = bool(pos) or not ("name" in kw and "password" in kw) or any(k.startswith("<") or k.startswith("*") for k in kw)
    cond = any(k in kw for k in ("if", "unless"))
    return _Ev("add", e.name, "before", False, [e.name], odd, False,
               _name_set(kw.get("only")), _name_set(kw.get("except")), cond or odd, file, e.line, creds=kw, optnames=_option_names(kw))


def _parse(e: Expr, file: str) -> _Ev | None:
    if e.name == "http_basic_authenticate_with":
        return _parse_basic_macro(e, file)
    m = _ADD_RE.match(e.name)
    skip = _SKIP_RE.match(e.name)
    after = _AFTER_RE.match(e.name)
    skip_after = bool(_SKIP_AFTER_RE.match(e.name)) or is_skip_callback_after(e)
    if not (m or skip or after or skip_after or e.name in _AUTHZ_MACROS or e.name == "skip_authorization_check"):
        return None
    kw = dict(e.kwargs)
    pos: list[Expr] = []
    for a in e.args:
        if a.kind == "hash":
            kw.update(a.kwargs)
        else:
            pos.append(a)
    names, odd, odd_name = [], False, False
    blocks: list[Block] = [e.block] if e.block is not None else []
    opaque = False
    for a in pos:
        s = _sym(a)
        if s is None:
            odd = True
            if not (a.kind == "lambda" or (a.kind == "call" and a.name in ("lambda", "proc") and a.receiver is None)):
                odd_name = True
            if (a.kind == "lambda" or (a.kind == "call" and a.name in ("lambda", "proc") and a.receiver is None)) \
                    and a.block is not None:
                blocks.append(a.block)
            else:
                opaque = True
        else:
            names.append(s)
    # everything the callback rule must judge: positional arguments, option keys and values, block-pass and the
    # blocks themselves (wrapped in a call so their statements are read)
    argexprs = (list(e.args) + [Expr("hash", e.line, kwargs=dict(e.kwargs), dyn_keys=e.dyn_keys)] + ([e.block_pass] if e.block_pass else [])
                + [Expr("call", b.line, block=b) for b in blocks])
    optnames = _option_names(kw)
    cond = any(k in kw for k in ("if", "unless")) or any(k.startswith("<") for k in kw)
    prepend = bool(m and m.group(1) == "prepend") or (kw.get("prepend") is not None and kw["prepend"].kind == "true")
    if skip_after:
        # After-kind skips never remove or hide before/around callbacks; they only feed RB-AUTHZ-003.
        op, kind = "skipafter", "after"
        if e.name == "skip_callback":
            pos = pos[2:]
            names, odd = [], False
            for a in pos:
                sy = _sym(a)
                if sy is None:
                    odd = True
                else:
                    names.append(sy)
    elif m:
        op, kind = "add", m.group(2)
    elif skip:
        op, kind = "skip", skip.group(1) or "any"
        if e.name == "skip_action_callback":
            kind = "before"
    elif after:
        op, kind = "after", "after"
    else:
        op, kind = "macro", "any"
    return _Ev(op, e.name, kind, prepend, names, odd, e.block is not None,
               _name_set(kw.get("only")), _name_set(kw.get("except")), cond, file, e.line, odd_name,
               argexprs, optnames, blocks, opaque)


def _applies(ev: _Ev, action: str | None):
    """True / False / None (cannot tell: a non-literal only: / except:)."""
    if action is None:
        return None
    res = True
    for opt, want in ((ev.only, True), (ev.exc, False)):
        if opt is None:
            continue
        if opt is _UNK:
            return None
        if (action in opt) != want:
            res = False
    return res


def _hidden_callbacks(s: Stmt, direct: Expr | None) -> bool:
    """A callback-ish call anywhere in `s` other than the direct statement."""
    for st in walk_stmts([s]):
        for e in stmt_exprs(st):
            if e is direct:
                continue
            if e.kind == "call" and _CALLBACKISH_RE.match(e.name):
                return True
    return False


_HOOKS = {"included", "prepended", "extended", "inherited"}


def _hook_hiding(project: RubyProject, cls: str) -> list[str]:
    """Module / superclass hooks (`self.included` ...) that declare or skip callbacks."""
    names: list[str] = []
    for a in project.ancestors(cls):
        names.append(a)
        info = project.classes.get(a)
        if info is not None:
            for ext in info.extends:
                names.extend(project.ancestors(ext))
    out: list[str] = []
    for n in dict.fromkeys(names):
        info = project.classes.get(n)
        if info is None:
            continue
        for hook in _HOOKS:
            m = info.singleton_methods.get(hook)
            if m is None:
                continue
            bad = m.partial or any(
                e.kind == "call" and _CALLBACKISH_RE.match(e.name)
                for st in walk_stmts(default_stmts(m) + m.body) for e in stmt_exprs(st))
            if bad:
                out.append(f"{m.file}:{m.line} {n}.{hook} hook may declare or skip callbacks")
    return out


def _changes_callbacks(e: Expr) -> bool:
    """The call declares or skips a callback that runs before the action; a skip of Rails' forgery check does not count."""
    name, args = _sent(e)
    if not _CALLBACKISH_RE.match(name or "") or _AFTER_RE.match(name) or _SKIP_AFTER_RE.match(name):
        return False
    skipped = [_sym(a) for a in args if a.kind != "hash"]
    return not (_SKIP_RE.match(name) and skipped and all(n == "verify_authenticity_token" for n in skipped))


def _macro_hiding(project: RubyProject, cls: str) -> list[str]:
    """Class macros of the project (`def self.open_up`) that declare or skip callbacks, when class-level code of the
    ancestry, or code of another file that runs on it, calls them. The replay does not follow such a call."""
    line = project.ancestors(cls)
    elsewhere = class_code(project)
    todo = [s for _, s in project.class_body(cls)]
    todo += [s for target in line + ["*controller"] for _, code in elsewhere.get(target, ()) for s in code]
    out, seen = [], set()
    while todo:
        for st in walk_stmts([todo.pop()]):
            for e in stmt_exprs(st):
                if e.kind != "call" or e.receiver is not None and e.receiver.kind != "self":
                    continue
                name = _sent(e)[0]
                if not name or name in seen:
                    continue
                seen.add(name)
                for m in {id(m): m for n in engine(project).alias_names(name)
                          if (m := project.find_method(cls, n, singleton=True)) is not None}.values():
                    if m.partial or any(x.kind == "call" and _changes_callbacks(x) for t in walk_stmts(m.body) for x in stmt_exprs(t)):
                        out.append(f"{m.file}:{m.line} class macro {m.name} may declare or skip callbacks")
                    todo += m.body
    return out


# -- callbacks changed from outside the class body ----------------------------
_ALL = "*"
_EVAL_NAMES = {"class_eval", "module_eval", "class_exec", "module_exec", "instance_eval", "instance_exec",
               "to_prepare", "after_initialize", "before_initialize", "on_load"}
_SEND_NAMES = {"send", "public_send", "__send__"}
_INCLUDE_NAMES = {"include", "prepend", "extend"}


def _callback_call(e: Expr) -> bool:
    """A callback declaration / skip, directly or through send(:name, ...)."""
    name, args = e.name, list(e.args)
    if name in _SEND_NAMES and args and _sym(args[0]) is not None:
        name, args = _sym(args[0]), args[1:]
    if not _CALLBACKISH_RE.match(name):
        return False
    if name in ("set_callback", "skip_callback"):
        first = args[0] if args else None
        if first is not None and _sym(first) is not None and _sym(first).lstrip(":") != "process_action":
            return False        # a model callback chain
    return True


def _callback_target(project: RubyProject, recv: Expr | None) -> str | None:
    """None: no explicit receiver. Else a project class name, or _ALL when it is unresolved / a framework base."""
    if recv is None or recv.kind == "self":
        return None
    if recv.kind == "const":
        text = str(recv.value).lstrip(":")
        if not text.startswith("ActionController::"):
            r = project.resolve_const(text, [])
            if r is not None and r in project.classes:
                return r
    return _ALL


def _module_declares_callbacks(project: RubyProject, name: str) -> bool:
    info = project.classes.get(name)
    if info is None:
        return name not in _BENIGN_OPAQUE
    if info.partial:
        return True
    for d in info.defs:
        for st in walk_stmts(d.body + d.concern_included):
            if any(e.kind == "call" and _callback_call(e) for e in stmt_exprs(st)):
                return True
    for hook in _HOOKS:
        m = info.singleton_methods.get(hook)
        if m is not None and (m.partial or any(e.kind == "call" and _callback_call(e)
                                               for st in walk_stmts(default_stmts(m) + m.body) for e in stmt_exprs(st))):
            return True
    return False


def _include_hiding(project: RubyProject, target: str, rel: str, line: int, name: str, args: list[Expr],
                    add) -> None:
    """include / prepend / extend of a module that may declare or skip callbacks (or cannot be inspected)."""
    for a in args:
        if a.kind in ("str", "interp", "sym", "int", "float", "array", "hash", "nil", "true", "false"):
            continue            # `text.prepend("x")`, `list.prepend(:a)`: a literal is no module
        mod = str(a.value).lstrip(":") if a.kind == "const" else None
        r = project.resolve_const(mod, []) if mod else None
        if mod is None or _module_declares_callbacks(project, r or mod):
            add(target, rel, line, f"{name} of a module that may declare or skip callbacks, outside the class body")
            return


def _nested_eval_exprs(stmts: list[Stmt]):
    """Every expression inside an eval-style block nested in `stmts` (judged on its own by the caller's walk)."""
    for st in walk_stmts(stmts):
        for e in stmt_exprs(st):
            if e.kind == "call" and e.name in _EVAL_NAMES and e.block is not None:
                for s2 in walk_stmts(e.block.body):
                    yield from stmt_exprs(s2)


def _external_hiding(project: RubyProject) -> dict[str, list[str]]:
    """Callback changes made outside the class body (explicit-receiver skips, class_eval / to_prepare blocks,
    `X.include(Mod)` of a module that declares callbacks). Keyed by the affected project class (its subclasses
    are affected too) or _ALL when the receiver is unresolved or an ActionController base."""
    hit = project.cache.get("auth_external_hiding")
    if hit is not None:
        return hit
    out: dict[str, list[str]] = {}

    def add(target: str, file: str, line: int, what: str) -> None:
        out.setdefault(target, []).append(f"{file}:{line} {what}")

    for rel in sorted(project.files):
        fir = project.files[rel]
        roots: list[Stmt] = list(fir.top)
        for m in fir.top_methods:
            roots += default_stmts(m) + m.body
        for c in fir.classes:
            roots += c.body + c.concern_included
            for m in c.methods + c.concern_class_methods:
                if m.singleton and m.name in _HOOKS:
                    continue            # hooks are judged by _hook_hiding on the including class
                roots += default_stmts(m) + m.body
        for st in walk_stmts(roots):
            for e in stmt_exprs(st):
                if e.kind != "call":
                    continue
                tgt = _callback_target(project, e.receiver)
                if tgt is not None and _callback_call(e):
                    add(tgt, rel, e.line, f"{e.name} called with an explicit receiver outside the class body")
                if e.name in _EVAL_NAMES and e.block is not None:
                    inner = any(x.kind == "call" and _callback_call(x) and _callback_target(project, x.receiver) is None
                                for s2 in walk_stmts(e.block.body) for x in stmt_exprs(s2))
                    if inner:
                        add(_callback_target(project, e.receiver) or _ALL, rel, e.line,
                            f"{e.name} block declares or skips callbacks outside the class body")
                elif e.name in _EVAL_NAMES and any(a.kind == "str" and isinstance(a.value, str)
                                                   and re.search(r"_action|_filter|_callback", a.value) for a in e.args):
                    add(_callback_target(project, e.receiver) or _ALL, rel, e.line,
                        f"{e.name} with a string body that may declare or skip callbacks")
                name, args = e.name, list(e.args)
                if name in _SEND_NAMES and args and _sym(args[0]) is not None:
                    name, args = _sym(args[0]), args[1:]
                if name in _INCLUDE_NAMES and tgt is not None:
                    _include_hiding(project, tgt, rel, e.line, name, args, add)
                if e.name in _EVAL_NAMES and e.block is not None:
                    # a bare `include Mod` inside the block applies to the block's target class
                    # the objects themselves are kept (ids of temporaries could be reused) and compared with `is`
                    inner = {id(x): x for x in _nested_eval_exprs(e.block.body)}
                    owners = {id(x): (x, own) for x, own in with_owner(e.block.body)}
                    for s2 in walk_stmts(e.block.body):
                        for x in stmt_exprs(s2):
                            if x.kind != "call" or x.receiver is not None or inner.get(id(x)) is x:
                                continue
                            kept, own = owners.get(id(x), (None, "?"))
                            own = own if kept is x else "?"
                            if in_page_cache(own) or (not own and other_hook(e)):
                                continue        # it changes that class, not the block's controller
                            n2, a2 = x.name, list(x.args)
                            if n2 in _SEND_NAMES and a2 and _sym(a2[0]) is not None:
                                n2, a2 = _sym(a2[0]), a2[1:]
                            if n2 in _INCLUDE_NAMES:
                                _include_hiding(project, _callback_target(project, e.receiver) or _ALL, rel,
                                                x.line, n2, a2, add)
    project.cache["auth_external_hiding"] = out
    return out


def _multi_include_hiding(project: RubyProject, cls: str) -> list[str]:
    """`include A, mod_expr`: the order of the modules cannot be established."""
    out: list[str] = []
    for owner, s in project.class_body(cls):
        e = s.expr if s.kind == "expr" else None
        if (e is not None and e.kind == "call" and e.receiver is None and e.name in ("include", "prepend")
                and len(e.args) > 1 and any(a.kind != "const" for a in e.args)):
            out.append(f"{_stmt_file(project, owner, s)}:{s.line} {e.name} with several modules, not all constants: "
                       "their callback order cannot be established")
    return out


def _soft_module(project: RubyProject, cls: str, name: str) -> bool:
    """An opaque ancestor that is only ever included / prepended (never a superclass) and whose full name is
    not auth-like."""
    if auth_like(name):
        return False
    chain = [project.classes[x] for x in project.ancestors(cls) if x in project.classes]
    if any(i.superclass == name for i in chain):
        return False
    return any(name in i.includes or name in i.prepends for i in chain)


def _class_events(project: RubyProject, cls: str) -> tuple[list[_Ev], list[str]]:
    """Ordered class-level callback events (root first) and the reasons the
    replay cannot be trusted to be complete."""
    key = ("auth_events", cls)
    hit = project.cache.get(key)
    if hit is not None:
        return hit
    evs: list[_Ev] = []
    hiding: list[str] = []
    for a in project.ancestors(cls):
        info = project.classes.get(a)
        if info is None:
            if a not in _BENIGN_OPAQUE:
                msg = f"ancestor {a} is not in the project: its callbacks and skips are not visible"
                # Callback rule: an included / prepended module with nothing auth-like in its name is soft.
                hiding.append(SoftReason(msg, f"module {a} (not in the project)")
                              if _soft_module(project, cls, a) else msg)
        elif info.partial:
            hiding.append(f"class {a} is partial (syntax error): callbacks may be missing")
    for owner, s in project.class_body(cls):
        e = s.expr if s.kind == "expr" else None
        direct = e if e is not None and e.kind == "call" and (e.receiver is None or e.receiver.kind == "self") else None
        file = _stmt_file(project, owner, s)
        if direct is not None:
            ev = _parse(direct, file)
            if ev is not None:
                evs.append(ev)
        if _hidden_callbacks(s, direct if direct is not None and _parse(direct, file) is not None else None):
            hiding.append(f"{file}:{s.line} callback declared inside a block / conditional / with_options")
    for ev in evs:
        if ev.macro in ("set_callback", "skip_callback") and ev.op != "skipafter":
            hiding.append(f"{ev.file}:{ev.line} {ev.macro}")
        if ev.op == "skip" and ev.odd:
            hiding.append(f"{ev.file}:{ev.line} {ev.macro} with a non-literal callback name")
        if ev.op == "add" and ev.odd_name:
            hiding.append(f"{ev.file}:{ev.line} {ev.macro} callback with non-literal name may replace "
                          f"{ev.kind} callbacks")
    hiding += _hook_hiding(project, cls)
    hiding += _macro_hiding(project, cls)
    hiding += _multi_include_hiding(project, cls)
    ext = _external_hiding(project)
    for a in project.ancestors(cls):
        hiding += ext.get(a, [])
    hiding += ext.get(_ALL, [])
    project.cache[key] = (evs, hiding)
    return evs, hiding


def _compat(skip_kind: str, cb_kind: str) -> bool:
    return skip_kind == "any" or skip_kind == cb_kind


def _replay(evs: list[_Ev], action: str | None):
    """-> (active callbacks, removed [(cb, skip_ev)], unknown notes)."""
    active: list[_Cb] = []
    removed: list[tuple[_Cb, _Ev]] = []
    unknowns: list[str] = []
    for ev in evs:
        ap = _applies(ev, action)
        if ev.op == "add":
            # Rails removes an earlier callback of the same name and kind on re-declaration,
            # for every action, before considering the new one.
            for n in ev.names:
                active[:] = [c for c in active if not (c.name == n and c.kind == ev.kind)]
            if ap is False:
                continue
            why = ""
            if ev.cond:
                why = "if: / unless: option"
            elif ap is None:
                why = "non-literal only: / except:"
            cbs = [_Cb(n, ev.macro, ev.kind, why, ev.file, ev.line, ev.argexprs, ev.optnames, creds=ev.creds)
                   for n in ev.names]
            if ev.odd or ev.block:
                cbs.append(_Cb(None, ev.macro, ev.kind, why, ev.file, ev.line, ev.argexprs, ev.optnames, ev.blocks,
                               ev.opaque))
            if ev.prepend:
                active[0:0] = cbs
            else:
                active.extend(cbs)
        elif ev.op == "skip":
            if ap is False and not ev.cond:
                continue
            hit = [c for c in active if c.name is not None and c.name in ev.names and _compat(ev.kind, c.kind)]
            if ev.odd and not ev.names:
                unknowns.append(f"{ev.file}:{ev.line} {ev.macro} with a non-literal callback name")
            if ev.cond or ap is None:
                if hit:
                    unknowns.append(f"{ev.file}:{ev.line} conditional {ev.macro} of "
                                    f"{', '.join(sorted({c.name for c in hit}))}")
                # it may still run. Rails skips it when `only:` or the `if:` holds, so other actions are not safe either
                active[:] = [replace(c, uncertain=c.uncertain or f"may be skipped at {ev.file}:{ev.line}")
                             if any(c is h for h in hit) else c for c in active]
                continue
            for c in hit:
                active.remove(c)
                removed.append((c, ev))
    return active, removed, unknowns


def _is_known_auth_name(name: str) -> bool:
    return name in KNOWN_AUTHENTICATORS or bool(AUTHENTICATE_SCOPE_RE.match(name))


def _cb_verdict(project: RubyProject, cls: str, name: str, file: str, line: int) -> tuple[str, list[str]]:
    """("auth" | "none" | "unknown", reasons) for a named callback."""
    key = ("auth_cb", cls, name)
    hit = project.cache.get(key)
    if hit is not None:
        return hit
    meth = project.find_method(cls, name)
    if meth is not None:
        v, rs = classify_method(project, cls, meth)
    elif _is_known_auth_name(name):
        call = Stmt("expr", line, expr=Expr("call", line, name=name))
        v, rs = classify_block(project, cls, [call], file=file)
    else:
        # soft (the caller still checks the name and the macro arguments for auth-like text)
        v, rs = "unknown", Reasons([SoftReason(
            f"{file}:{line} callback {name} has no project definition and is not a known authenticator")])
        rs.weak, rs.soft = 1, True
    own = Forms(project, cls, "rails").own_login(name) if meth is not None and (v != DENIES or is_weak(rs)) else None
    if own is not None:
        v, rs = DENIES, Reasons([f"{meth.file}:{meth.line} {name} turns away a caller without {own}"])
        rs.own = True
    if v == DENIES and is_weak(rs):
        v, rs = "unknown", [f"{file}:{line} callback {name} denies without testing who the caller is"]
    elif v == DENIES and meth is not None:
        # a default value runs before the check's body: one that may set the identity makes the check meaningless
        why = check_taint(project, cls, meth, name)
        if why:
            v, rs = "unknown", [f"{file}:{line} callback {name} is not trusted: a default value may set the identity ({why})"]
    out = ("auth" if v == DENIES else "none" if v == NEVER else "unknown", rs)
    project.cache[key] = out
    return out


def _why_of(project: RubyProject, s, slots) -> str | None:
    r = Running(project)
    r.add(s, "inline guard")
    return r.why(slots)


def _identity_taint(project: RubyProject, cls: str, name: str, depth: int = 0) -> str | None:
    """Why callback `name` may establish an identity from client input (None when it provably does not): the
    rule lives in identity.py and is shared with the Sinatra and Grape resolvers. Used for the soft-callback decision
    only; the order rule below uses the summary."""
    s = method_summary(project, cls, name)
    if s is None:
        return None
    r = Running(project)
    r.add(s, name)
    return r.why(slots_of(project))


def _soft_named(project: RubyProject, cls: str, c: _Cb, v: str, rs, ctaint: str) -> bool:
    """A named callback that does not block the callback rule: nothing auth-like in its name or macro
    arguments, it does not establish an identity, and its verdict is "none" or soft-unknown (never "auth")."""
    if ctaint or auth_like(c.name or "") or exprs_hard(project, cls, c.argexprs, c.optnames):
        return False
    return v == "none" or (v == "unknown" and bool(getattr(rs, "soft", False)))


def _unread_callback(project: RubyProject, cls: str, c: _Cb) -> str:
    """Why an ivar may hold anything after callback `c`: it is a gem's, other than a known login or Rails' own."""
    if _is_known_auth_name(c.name) or c.name in ("verify_authenticity_token", "verify_same_origin_request") \
            or project.find_method(cls, c.name) is not None:
        return ""
    return f"{c.macro} {c.name} ({c.file}:{c.line}) is not in the project and may set it"


def _takes_argument(b) -> bool:
    """A lambda or block with a parameter, named or `it` / `_1`."""
    return bool(b.params) or any(x.kind in ("call", "lvar") and (x.name or x.value) in ("it", "_1")
                                 and x.receiver is None for s in walk_stmts(b.body) for e in stmt_exprs(s)
                                 for x in expr_tree(e))


def _unread_code(forms: Forms, c: _Cb) -> str:
    """Why an ivar may hold anything after callback `c`: code of it that cannot be read."""
    where = f"{c.macro} ({c.file}:{c.line})"
    if c.name is None and c.opaque:
        return f"{where} passes a callback that cannot be read and may set it"
    if any(x.block is not None and _takes_argument(x.block) for e in c.argexprs for x in expr_tree(e)):
        return f"{where} passes a lambda that takes an argument, and calls on it are not followed"
    names = ([] if c.name is None else [c.name]) + c.optnames
    if c.name == "verify_authenticity_token":
        names.append("handle_unverified_request")
    methods = [m for n in names if (m := forms.project.find_method(forms.cls, n)) is not None]
    why = forms.unread_code(methods, [Stmt("expr", c.line, expr=x) for x in c.argexprs],
                            c.optnames, c.line)
    return f"{where}: {why}" if why else ""


# The methods of Rails' forgery check that a project may write itself; the check is on by default
_FORGERY_CHECK = ("verify_authenticity_token", "verified_request?", "handle_unverified_request", "protect_against_forgery?",
                  "any_authenticity_token_valid?", "valid_authenticity_token?", "request_authenticity_tokens",
                  "valid_request_origin?")


def _options(e: Expr) -> dict[str, Expr]:
    kw = dict(e.kwargs)
    for a in e.args:
        if a.kind == "hash":
            kw.update(a.kwargs)
    return kw


def _has_method(project: RubyProject, cls: str, name: str) -> bool:
    return any(project.find_method(cls, n) is not None for n in engine(project).alias_names(name))


def _conditions(kw: dict[str, Expr], keys: tuple = ("if", "unless")) -> list[Expr | None]:
    """The conditions among the options of a macro. None stands for one that cannot be read (`**options`)."""
    return [kw[k] for k in keys if k in kw] + [None for k in kw if k.startswith(("<", "*"))]


def _asked(e: Expr, action: str | None, direct: bool) -> list[Expr | None]:
    """The conditions Rails asks for `action` because of the macro call `e`, before the action's own login check. `direct`:
    a line of the class body, whose callbacks are replayed; only what the replay leaves out is given here."""
    kw = _options(e)
    ev = _parse(e, "")
    if ev is not None and ev.op in ("after", "skipafter"):
        return []
    if ev is not None and ev.op == "add" or e.name == "rate_limit":
        keys = ("if", "unless") if ev is not None else ("if", "unless", "by", "with")
        only, exc = _name_set(kw.get("only")), _name_set(kw.get("except"))
        applies = _applies(replace(ev, only=only, exc=exc) if ev is not None else
                           _Ev("add", e.name, "before", False, [], False, False, only, exc, False, "", e.line), action)
        if applies is False:                # every `if:` is asked before the `except:`, but after the `only:`
            return _conditions(kw, ("if",)) if exc is not None else []
        if direct and ev is not None:
            return []
        extra = [] if direct else [None for a in e.args if a.kind in ("lvar", "ivar", "other")]     # an options hash?
        return _conditions(kw, keys) + extra
    out = _conditions(kw)
    if e.name in FORGERY_MACROS:
        out += [None for a in e.args if a.kind != "hash"]
        out += [None for k in ("with",) if k in kw and kw[k].kind != "sym"]        # a strategy of the project's own
    return out


def _other_conditions(project: RubyProject, cls: str, action: str | None) -> list[_Cb]:
    """The conditions that run before a check although no replayed callback of the action holds them, one nameless callback
    for each macro call: those of `protect_from_forgery` and `skip_before_action`, and of any macro that stands somewhere
    else than in the class body, or that belongs to no certain class."""
    key = ("auth_other_macros", cls)
    calls = project.cache.get(key)
    if calls is None:
        calls = project.cache[key] = []
        for owner, s in project.class_body(cls):
            e = s.expr if s.kind == "expr" else None
            if e is not None and e.kind == "call" and (e.receiver is None or e.receiver.kind == "self"):
                calls.append((_stmt_file(project, owner, s), e, True))
        direct = {(f, e.line, e.name) for f, e, _ in calls}
        line = set(project.ancestors(cls))
        calls += [(file, e, False) for owner, file, e in placed_macros(project)
                  if (owner is None or owner in line) and (file, e.line, e.name) not in direct]
    out = []
    for file, e, direct in calls:
        asked = _asked(e, action, direct)
        if asked:
            out.append(_Cb(None, e.name, "before", "", file, e.line, conds=asked))
    return out


def _add_conditions(harmless: Harmless, run: Running, c: _Cb, conds: list) -> None:
    """A condition that is not proven harmless may set the user: no check after it is trusted."""
    if not all(map(harmless.condition, conds)):
        run.add_reason(f"{c.macro} ({c.file}:{c.line})", "its condition is not proven harmless and may set the user")


def _callback_conditions(c: _Cb) -> list[Expr | None]:
    out = _conditions(c.creds)
    for x in c.argexprs:
        if x.kind == "hash":
            out += _conditions(x.kwargs)
    return out


def _soft_block(project: RubyProject, cls: str, c: _Cb) -> bool:
    """A literal block / lambda callback that never denies (or only through soft unresolved calls)."""
    if c.opaque or not c.blocks or exprs_hard(project, cls, c.argexprs, c.optnames):
        return False
    for b in c.blocks:
        v, rs = classify_block(project, cls, b, file=c.file)
        if not (v == NEVER or (v == V_UNKNOWN and bool(getattr(rs, "soft", False)))):
            return False
    return True


def _has_effect(s: Stmt) -> bool:
    for st in walk_stmts([s]):
        for e in stmt_exprs(st):
            if e.kind != "call":
                continue
            if e.receiver is None and e.name in ("render", "respond_to", "redirect_to", "redirect"):
                return True
            if e.receiver is not None and e.receiver.kind == "const":
                return True
    return False


MAX_INLINE = 120            # statements of a method in which an inline login check is looked for


def _inline(project: RubyProject, cls: str | None, m: MethodIR) -> tuple[str, int, int] | None:
    """(file, line, index) of the statement after which every absent-user path has denied."""
    stmts = m.body
    for j in range(1, len(stmts) + 1):
        if j > MAX_INLINE:      # each prefix is read whole: a very long body would take minutes
            project.gap(m.file, m.line, f"an inline login check was looked for only in the first {MAX_INLINE} "
                                        f"statements of {m.name}")
            return None
        v, rs = classify_block(project, cls, stmts[:j], file=m.file)
        if v == DENIES:
            if is_weak(rs):
                return None     # redirect / raise on every path, not an authentication check
            return m.file, stmts[j - 1].line, j - 1
        if _has_effect(stmts[j - 1]):
            return None
    return None


# -- route context ---------------------------------------------------------


def _norm(e: Expr | None, param: str | None):
    """Rewrite `req.session` / `req.env["warden"]` into the controller-style
    `session` / `warden` so deny.py's presence recognition applies."""
    if e is None:
        return None

    def is_req(x: Expr | None) -> bool:
        return x is not None and param is not None and (
            (x.kind == "lvar" and x.value == param) or (x.kind == "call" and x.receiver is None and x.name == param))

    if e.kind == "call" and e.name == "session" and not e.args and is_req(e.receiver):
        return Expr("call", e.line, name="session")
    if (e.kind == "call" and e.name == "[]" and len(e.args) == 1 and e.receiver is not None
            and e.receiver.kind == "call" and e.receiver.name == "env" and is_req(e.receiver.receiver)
            and e.args[0].kind in ("str", "sym") and e.args[0].value == "warden"):
        return Expr("call", e.line, name="warden")
    return replace(e, receiver=_norm(e.receiver, param), args=[_norm(a, param) for a in e.args])


def _lambda_verdict(b: Block | None) -> str:
    """"present" (provable presence test) | "absent" | "other"."""
    if b is None or len(b.body) != 1 or b.body[0].kind != "expr" or b.body[0].expr is None:
        return "other"
    body = b.body[0].expr
    for e in expr_tree(body):   # controller helpers do not exist in a routing lambda
        if e.kind == "call" and e.receiver is None and (USER_VALUE_RE.match(e.name) or SIGNED_IN_PRED_RE.match(e.name)):
            return "other"
    if any(x.block is not None for x in expr_tree(body)):
        return "other"
    t = tri(_norm(body, b.params[0] if b.params else None))
    return t if t in ("present", "absent") else "other"


# -- constraint objects ------------------------------------------------------
_REQ_BAD_KEY_RE = re.compile(r"authoriz|warden|cookie|session|bearer|token|api[-_]?key", re.I)
_IDENTITYISH_NAME_RE = re.compile(r"user|token|password|passwd|api_?key|bearer|jwt|credential|login|signed_in|"
                                  r"authenticat|authoriz|warden|session|cookie|role|admin|account|member", re.I)
_DISPATCH = DYNAMIC_DISPATCH | {"__send__", "instance_variable_get", "method", "define_method"}
_CONSTRAINT_DEPTH = 2
# a header, env or cookie read: with a key that is not a literal it may be the identity, whatever the receiver is
_KEYED_READS = frozenset({"[]", "fetch", "dig", "get_header", "fetch_header", "has_header?", "key?", "has_key?",
                          "values_at", "fetch_values"})
_LITERAL_KEYS = ("str", "sym", "int")


def _ids(p: str) -> str:
    return p.lstrip("*&").rstrip(":")


_OPERATORS = frozenset({"&&", "||", "!", "and", "or", "not"})
_SCALARS = ("str", "sym", "int", "float", "true", "false", "nil", "regex", "const")


def _constant_data(e: Expr) -> bool:
    """A literal or a constant: nothing of the request can be in it."""
    if e.kind in _SCALARS:
        return True
    if e.kind not in ("array", "hash", "range") or any(k.startswith("<expr:") for k in e.kwargs):
        return False
    return all(_constant_data(x) for x in e.args + list(e.kwargs.values()))


def _request_rooted(e: Expr | None, roots: set[str]) -> bool:
    """`e` is a request object or a method chain on one (`r`, `r.subdomain.split`), or on a literal."""
    while e is not None and e.kind == "call" and e.receiver is not None and e.name not in _OPERATORS:
        e = e.receiver
    if e is None:
        return False
    if e.kind == "lvar":
        return e.value in roots
    if e.kind == "call":
        return e.receiver is None and e.name in roots and not e.args
    return e.kind != "const" and _constant_data(e)


def _is_request(e: Expr, roots: set[str]) -> bool:
    """`e` is the object itself, not something read from it."""
    name = e.value if e.kind == "lvar" else e.name if e.kind == "call" and e.receiver is None and not e.args else None
    return e.kind == "self" or name in roots


def _targets(t: Expr):
    """The places an assignment stores into: each element of a multiple assignment, nested and splatted ones too."""
    if t.kind == "array" or (t.kind == "other" and t.value == "rest_assignment"):
        for x in t.args:
            if x is not None:
                yield from _targets(x)
    else:
        yield t


def _local_roots(stmts: list[Stmt], params: set[str]) -> set[str]:
    """`params` (request objects) plus the locals only ever assigned a chain rooted in one."""
    good, bad = set(params), set()
    for st in walk_stmts(stmts):
        if st.kind in ("assign", "opassign") and st.target is not None and st.target.kind == "lvar":
            name = str(st.target.value)
            (good if st.expr is not None and _request_rooted(st.expr, good) else bad).add(name)
    return good - bad


def _hands_over(e: Expr, roots: set[str]) -> bool:
    """A call the engine does not follow that may be given the request: an argument that is not constant data, a
    block or `&x`. Methods of the request itself (and of literals) may take values read from it."""
    values = e.args + kw_exprs(e)
    symbol_pass = e.block_pass is None or e.block_pass.kind == "sym"
    if (symbol_pass and e.block is None and all(map(_constant_data, values))
            and not any(k.startswith("<expr:") for k in e.kwargs)):
        return False
    return not (e.name not in ("call", "===") and symbol_pass and _request_rooted(e.receiver, roots)
                and not any(_is_request(x, roots) for x in values))


def _callee_roots(call: Expr, callee: MethodIR, roots: set[str]) -> set[str]:
    """The callee's parameters that receive a request object (or a chain on one)."""
    out = {_ids(p) for p, a in zip(callee.params, call.args) if _request_rooted(a, roots)}
    return out | {k for k, a in call.kwargs.items() if _request_rooted(a, roots)}


def _identity_reason(project: RubyProject, cls: str, m: MethodIR, singleton: bool, depth: int,
                     seen: frozenset, has_args: bool = False, roots: set[str] | None = None) -> str | None:
    """Why this constraint method may inspect identity or is not understood (None when provably identity-free).
    `roots`: the parameters that hold the request; None for `initialize`, which never sees it."""
    if m.partial:
        return f"method {m.name} is partially analyzed"
    locals_ = {_ids(p) for p in m.params}
    exprs: list[Expr] = []
    for st in walk_stmts(default_stmts(m) + m.body):
        if st.kind in ("assign", "opassign") and st.target is not None and st.target.kind == "lvar":
            locals_.add(str(st.target.value))
        for e in stmt_exprs(st):
            exprs.append(e)
            if e.block is not None:
                locals_.update(_ids(p) for p in e.block.params)
    handled: set[int] = set()
    if roots is not None:
        roots = _local_roots(default_stmts(m) + m.body, roots)
        for st in walk_stmts(default_stmts(m) + m.body):
            # handing the request over by assignment (`Current.request = r`, `$r = r`), or to `===` through `when`
            t = st.target
            if (st.kind in ("assign", "opassign") and t is not None and st.expr is not None
                    and not _constant_data(st.expr)
                    and any(x.kind in ("gvar", "cvar")
                            or (x.kind == "call" and x.receiver is not None and x.receiver.kind != "self"
                                and not _request_rooted(x.receiver, roots))
                            for x in _targets(t))):
                return "stores a value where code the scanner does not follow can read it"
            if st.kind == "case" and st.expr is not None and _is_request(st.expr, roots) and not all(
                    p.kind != "const" and _constant_data(p)
                    for w in st.then if w.cond is not None for p in w.cond.args):
                return "passes the request to a `when` pattern the scanner does not follow"
    for e in exprs:
        if e.kind == "call" and e.name == "[]" and e.receiver is not None and e.receiver.kind == "call" \
                and e.receiver.name in ("headers", "env") and len(e.args) == 1:
            k = e.args[0]
            if k.kind in ("str", "sym") and isinstance(k.value, str) and not _REQ_BAD_KEY_RE.search(k.value):
                handled.add(id(e.receiver))
    ivar_read = False
    for e in exprs:
        if has_args and e.kind in ("ivar", "cvar", "gvar"):
            return "reads state that the constructor arguments may have set"
        if e.kind == "ivar":
            ivar_read = True
        if e.kind in ("str", "sym") and isinstance(e.value, str) and _REQ_BAD_KEY_RE.search(e.value):
            return f"inspects identity ({e.value!r})"
        if e.kind == "other":
            return "contains an unmodelled construct"
        if e.kind != "call":
            continue
        n = e.name
        if n in _KEYED_READS and e.receiver is not None:
            keys = e.args[:1] if n == "fetch" else e.args
            if any(k.kind not in _LITERAL_KEYS for k in keys) or (n != "[]" and e.block_pass is not None):
                return f"reads a key that is not a literal ({n})"
        if n in ("headers", "env") and id(e) not in handled:
            return f"reads {n} with a non-literal or identity key"
        if n in _DISPATCH:
            return f"uses dynamic dispatch ({n})"
        if (USER_VALUE_RE.match(n) or SIGNED_IN_PRED_RE.match(n) or n in KNOWN_AUTHENTICATORS
                or AUTHENTICATE_SCOPE_RE.match(n) or n in IDENTITY_SETTERS or n.startswith("current_")
                or (_IDENTITYISH_NAME_RE.search(n) and n != "user_agent")):
            return f"inspects identity ({n})"
        if e.receiver is None or (e.receiver.kind == "self" and n != "class"):
            if n in locals_ and not e.args:
                continue
            callee = project.find_method(cls, n, singleton)
            if callee is not None:
                if n in seen:
                    continue
                if depth >= _CONSTRAINT_DEPTH:
                    return f"calls {n} beyond the analysis depth"
                passed = None if roots is None else _callee_roots(e, callee, roots)
                why = _identity_reason(project, cls, callee, singleton, depth + 1, seen | {n}, has_args, passed)
                if why:
                    return f"{m.name} -> {why}"
                continue
            if n in PURE_METHODS:
                continue
            return f"calls unresolved method {n}"
        elif roots is not None and n not in _OPERATORS and _hands_over(e, roots):
            return f"may hand the request to code the scanner does not follow ({n})"
    if ivar_read and not singleton and m.name != "initialize":
        init = project.find_method(cls, "initialize")
        if init is not None:
            why = _identity_reason(project, cls, init, False, depth, seen | {"initialize"})
            if why:
                return f"initialize: {why}"
    return None


def _constraint_object_identity(project: RubyProject, const: str, instance: bool,
                                has_args: bool = False) -> str | None:
    """None when the constraint class provably does not look at identity; else why it stays unknown."""
    cls = project.resolve_const(const, [])
    if cls is None:
        return "not found in the project"
    if any(project.classes[a].partial for a in project.ancestors(cls) if a in project.classes):
        return "is a partial (syntax error) class"
    if project.is_dynamic(cls):
        return "is a dynamic class"
    m = project.find_method(cls, "matches?", not instance)
    if m is None:
        return "has no matches? method the router would call in the project"
    why = _identity_reason(project, cls, m, not instance, 0, frozenset({"matches?"}), has_args,
                           {_ids(p) for p in m.params})
    return None if why is None else f"inspects identity or is not understood ({why})"


def _route_context(route, project: RubyProject | None = None) -> tuple[list[str], list[str], list[str]]:
    """-> (authenticator sources, unknown candidates, notes)."""
    auths: list[str] = []
    unknowns: list[str] = []
    notes: list[str] = []
    ctx = getattr(route, "ctx", None) or {}
    for a in ctx.get("auth", []):
        mode = a.get("mode")
        where = f"{a.get('file')}:{a.get('line')}"
        label = f"route {mode} :{a.get('scope')} ({where})"
        if mode == "unauthenticated":
            notes.append(f"{label} has no effect on authentication")
        elif mode in ("authenticate", "authenticated"):
            if a.get("condition") or a.get("scope") is None:
                unknowns.append(f"{label} is conditional or has a non-literal scope")
            else:
                auths.append(label)
        else:
            unknowns.append(f"{label} unrecognised mode")
    for c in ctx.get("constraints", []):
        if c.get("kind") == "hash":
            continue
        where = f"{c.get('file')}:{c.get('line')}"
        verdict = _lambda_verdict(c.get("body")) if c.get("kind") == "lambda" else "other"
        if verdict == "present":
            auths.append(f"route constraint lambda ({where})")
        elif verdict == "absent":
            notes.append(f"route constraint lambda ({where}) serves only anonymous users: not an authenticator")
        elif c.get("const") and project is not None:
            why = _constraint_object_identity(project, c["const"], bool(c.get("instance")),
                                              bool(c.get("has_args")))
            if why is None:
                notes.append(f"route constraint {c['const']} ({where}) does not inspect identity: "
                             "ignored for authentication")
            else:
                unknowns.append(f"route constraint {c['const']} ({where}) {why}")
        else:
            unknowns.append(f"route constraint {c.get('ref') or 'lambda'} ({where}) is not understood")
    return auths, unknowns, notes


# -- authorization ---------------------------------------------------------
def _role_pred_in(cond: Expr | None) -> str | None:
    for e in expr_tree(cond, False):
        if e.kind != "call":
            continue
        if e.name in _ROLE_PREDS:
            return e.name
        if e.name in ("==", "!=", "include?", "in?", "===") and any(
                x.kind == "call" and x.name in _ROLE_NAMES for x in _walk_expr_calls(e)):
            return f"{next(x.name for x in _walk_expr_calls(e) if x.name in _ROLE_NAMES)} {e.name}"
    return None


def _walk_expr_calls(e: Expr):
    return [x for x in expr_tree(e, False) if x.kind == "call"]


def _body_authz(project: RubyProject, cls: str | None, stmts: list[Stmt], file: str) -> list[str]:
    out: list[str] = []
    for s in stmts:
        if s.kind in ("expr", "assign", "opassign"):
            for e in expr_tree(s.expr, False):
                if e.kind == "call" and e.name in KNOWN_AUTHORIZERS and (e.receiver is None or e.receiver.kind == "self"):
                    out.append(f"authorizer {e.name} ({file}:{e.line})")
        elif s.kind == "if":
            pred = _role_pred_in(s.cond)
            if pred is not None:
                for br in (s.then, s.orelse):
                    if br and classify_block(project, cls, br, file=file)[0] == DENIES:
                        out.append(f"role-check {pred} ({file}:{s.line})")
                        break
        if s.kind in ("return", "next", "break"):
            break
    return out


def _class_authz(evs: list[_Ev], action: str | None) -> list[str]:
    out: list[str] = []
    skip_check = False
    for ev in evs:
        if ev.macro == "skip_authorization_check" and _applies(ev, action) is not False:
            skip_check = True
    for ev in evs:
        if ev.cond or _applies(ev, action) is not True:
            continue
        where = f"({ev.file}:{ev.line})"
        if ev.op == "macro" and ev.macro == "check_authorization" and not skip_check:
            out.append(f"check_authorization check_authorization {where}")
        elif ev.op == "macro" and ev.macro in ("load_and_authorize_resource", "authorize_resource"):
            out.append(f"class-macro {ev.macro} {where}")
        elif ev.op == "after":
            out.extend(f"after_action {n} {where}" for n in ev.names if n in _VERIFY)
    return out


# -- entry points ----------------------------------------------------------
def resolve_rails(project: RubyProject, route, action) -> AuthInfo:
    if getattr(action, "framework", None) == "devise":
        return AuthInfo(ANONYMOUS, "devise controller", ["stock Devise controller: sign-in / sign-up flows"],
                        ["framework controller: devise"], [], [])
    cls = action.cls
    name = getattr(route, "action", None) or (action.method.name if action.method is not None else None)
    auth_src: list[str] = []          # route-level and inline authenticators
    cls_auth: list[str] = []          # callback authenticators (class-level)
    reasons_auth: list[str] = []
    unknowns: list[str] = []
    notes: list[str] = []
    hiding: list[str] = []
    skipped: list[str] = []
    authz: list[str] = []
    forms = Forms(project, cls, "rails")
    proven_cls = proven_other = False      # a trusted authenticator is one of the proven forms (proven.py)

    r_auth, r_unk, r_notes = _route_context(route, project)
    auth_src += r_auth
    unknowns += r_unk
    notes += r_notes

    run = middleware_running(project, rails_middleware_names(project))
    run.add_warden("warden hook", hook_taint(project))
    route_why = run.why(slots_of(project, names=("authenticate_user!",)))
    if route_why:
        # project middleware (and Warden hooks) run before the route-level `authenticate` block
        kept = []
        for a in auth_src:
            if a.startswith(("route authenticate", "route authenticated")):
                unknowns.append(f"{a}: not trusted, earlier code may establish identity ({route_why})")
            else:
                kept.append(a)
        auth_src[:] = kept

    if getattr(route, "kind", None) == "mounted-app":
        # A mounted Rack app has no controller: its auth comes from the route context only.
        if not auth_src:
            unknowns.append("mounted Rack app: authentication is not modelled (no authenticating route context)")
    elif cls is None:
        ref, act = getattr(route, "controller", None), getattr(route, "action", None)
        if getattr(route, "kind", None) == "action" and ref and act and "{" not in ref:
            unknowns.append(f"route target {ref}#{act} not found")
        else:
            unknowns.append("controller class could not be resolved")
    else:
        evs, hiding = _class_events(project, cls)
        active, removed, skip_unk = _replay(evs, name)
        unknowns += skip_unk
        setters: set = set()     # `@current_x` set by earlier callbacks
        unread = forms.gem_macros()  # or an earlier callback without readable source: either may set any ivar
        harmless = Harmless(forms)
        for c in _other_conditions(project, cls, name):
            _add_conditions(harmless, run, c, c.conds)
        for c, sk in removed:
            if sk.only is not None or sk.exc is not None:
                # skipped for some actions only: Rails keeps the callback and asks its own `if:` first
                _add_conditions(harmless, run, c, _callback_conditions(c))
        for n in _FORGERY_CHECK:
            if _has_method(project, cls, n) and not harmless.method(n, frozenset()):
                run.add(method_summary(project, cls, n), f"forgery check {n}")
                unread = unread or _unread_code(forms, _Cb(None, "forgery check", "before", "", n, 0, optnames=[n]))
        for c in active:
            _add_conditions(harmless, run, c, _callback_conditions(c))
            run.add(exprs_summary(project, cls, c.argexprs, label=f"{c.macro} ({c.file}:{c.line}) options"), "")
            if c.name is None:
                unread = unread or _unread_code(forms, c)
                msg = f"{c.macro} with a lambda / proc / block / non-literal callback"
                msg = f"{c.file}:{c.line} {msg}"
                unknowns.append(SoftReason(msg, f"{c.macro} block ({c.file}:{c.line})")
                                if _soft_block(project, cls, c) else msg)
                # a literal block / lambda is read like a method (its defaults and body); a non-literal one cannot be
                for b in ([] if c.opaque else c.blocks):
                    run.add(block_summary(project, cls, b, None, True, f"{c.macro} block ({c.file}:{c.line})"), "")
                continue
            desc = f"{c.macro} {c.name} ({c.file}:{c.line})"
            ctaint = _identity_taint(project, cls, c.name) or ""
            csum = method_summary(project, cls, c.name)
            if c.uncertain:
                v, rs = _cb_verdict(project, cls, c.name, c.file, c.line)
                msg = f"{desc}: {c.uncertain}"
                unknowns.append(SoftReason(msg, desc) if _soft_named(project, cls, c, v, rs, ctaint) else msg)
                run.add(csum, desc)
                unread = unread or _unread_callback(project, cls, c) or _unread_code(forms, c)
                continue
            v, rs = _cb_verdict(project, cls, c.name, c.file, c.line)
            if v == "auth":
                why = run.why(slots_of(project, csum, names=(c.name,)))
                ok = c.name != "http_basic_authenticate_with" and forms.callback(c.name, setters)
                own = None if ok else forms.own_login(c.name)
                if own is not None and not why:
                    own_why = run.why(forms.own_login_slots(own)) or unread or (
                        "" if certain(own) in run.writes else f"no earlier callback certainly sets {own} from the session")
                    if own_why:
                        own = None                                    # not proven; `gate` has the last word
                        why = own_why if getattr(rs, "own", False) else why
                if why:
                    unknowns.append(f"{desc}: not trusted, an earlier callback may establish identity from client "
                                    f"input ({why})")
                    run.add(csum, desc)
                else:
                    cls_auth.append(desc)
                    reasons_auth += rs
                    if c.name == "http_basic_authenticate_with":
                        ok = forms.basic_macro(c.creds)
                    else:
                        ok = ok or own is not None
                    proven_cls = proven_cls or ok
                    if not ok:
                        run.add(csum, desc)      # an authenticator that is not proven is ordinary earlier code
            elif v == "unknown":
                msg = f"{desc}: " + ("; ".join(rs[:2]) if rs else "unknown")
                unknowns.append(SoftReason(msg, desc) if _soft_named(project, cls, c, v, rs, ctaint) else msg)
            if v != "auth" and not forms.token_login(c.name):
                run.add(csum, desc)
            setters |= forms.callback_sets(c.name)
            unread = unread or _unread_callback(project, cls, c) or _unread_code(forms, c)
        for c, sk in removed:
            if c.uncertain:
                continue
            v, _ = _cb_verdict(project, cls, c.name, c.file, c.line)
            if v == "auth":
                skipped.append(f"{c.name} at {sk.file}:{sk.line}")
        if project.is_dynamic(cls):
            unknowns.append(f"class {cls} is dynamic (method_missing / define_method)")
        if action.method is not None:
            if action.method.partial:
                unknowns.append(f"{action.method.file}:{action.method.line} action method is partially analyzed")
            hit = _inline(project, cls, action.method)
            taint = ""
            if hit is not None:
                # statements (and the defaults) before the guard run first; the guard statement itself is read only
                # for the defaults of what it calls, since a check may memoise the user it looks up
                body = action.method.body
                r2 = run.copy()
                r2.add(stmts_summary(project, cls, default_stmts(action.method) + body[:hit[2]], None, "action"),
                       f"{action.method.file}:{action.method.line}")
                gsum = stmts_summary(project, cls, body[hit[2]:hit[2] + 1], None, "inline guard")
                taint = (r2.why(slots_of(project, gsum))
                         or _why_of(project, guard_defaults_summary(project, cls, body[hit[2]:hit[2] + 1], None),
                                    slots_of(project, gsum)) or "")
            dflt = default_problem(project, cls, action.method)
            if dflt is not None:
                # a default runs before the body: it may deny, authenticate or set the identity, and is never trusted
                unknowns.append(f"{action.method.file}:{action.method.line} action method {action.method.name} has a {dflt}")
                if hit is not None:
                    unknowns.append(f"inline guard {hit[0]}:{hit[1]} not trusted: {dflt}")
                    hit = None
            if hit is not None and taint:
                unknowns.append(f"inline guard {hit[0]}:{hit[1]} not trusted: earlier code may establish "
                                f"identity from client input ({taint})")
            elif hit is not None:
                auth_src.append(f"inline {hit[0]}:{hit[1]}")
            if hit is None:
                users = {n[len(certain("")):] for n in run.writes if n.startswith(certain(""))}
                line = refuses_by_user(action.method, users - set(run.writes))
                if line is not None:
                    unknowns.append(f"{action.method.file}:{line} the action itself checks the user and may turn the "
                                    "request away")
            authz += _body_authz(project, cls, action.method.body, action.method.file)
        for c in active:
            if c.name is not None and not c.uncertain:
                m = project.find_method(cls, c.name)
                if m is not None and not m.partial:
                    authz += _body_authz(project, cls, m.body, m.file)
        authz += _class_authz(evs, name)

    authz = list(dict.fromkeys(authz))
    skipped = list(dict.fromkeys(skipped))
    if hiding:
        notes += hiding
    trusted = ([] if hiding else cls_auth) + auth_src
    # route-level auth is proven only in front of a controller action that was found
    resolved = getattr(route, "kind", None) != "mounted-app" and cls is not None and action.method is not None
    for a in auth_src if resolved else []:
        m = _ROUTE_DEVISE_RE.match(a)
        if m and forms.devise_route(m.group(1)):
            proven_other = True
    proven = proven_other or (proven_cls and not hiding)
    assumed: list[str] = []
    if trusted:
        first = trusted[0]
        state = PROTECTED
        notes += [f"unresolved: {u}" for u in unknowns]
        reasons = reasons_auth[:3]
    else:
        if cls_auth:   # authenticator found, but a hidden skip cannot be ruled out
            unknowns.append(f"callback authenticator {cls_auth[0]} not trusted: " + hiding[0])
        first = "none"
        hard_unk, soft_unk = split_soft(unknowns)
        hard_hid, soft_hid = split_soft(hiding)
        if skipped and not hiding:
            state, reasons = ANONYMOUS, [f"authenticator skipped for {name}"]
        elif hard_unk or hard_hid or (skipped and hiding):
            # an authenticator found but not trusted, or skipped while something is hidden, never relaxes
            state, reasons = UNKNOWN, unknowns + hiding
            if not reasons:
                reasons = ["authentication could not be determined"]
        else:
            # Callback rule: only soft reasons (unresolved, nothing auth-like) remain -- UNKNOWN becomes UNPROTECTED
            state, reasons = UNPROTECTED, ["no authenticator applies to this action"]
            assumed = [r.label for r in soft_unk + soft_hid]
            # the soft module's raw hiding line is replaced by its assumed-callback note
            notes = [n for n in notes if not any(n is h for h in soft_hid)] + [ASSUMED_NOT_AUTH + a for a in assumed]
    info = AuthInfo(state, first if state == PROTECTED else "none", reasons, notes, authz, skipped, assumed)
    if state == UNKNOWN:
        project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth state unknown: {reasons[0]}")
    return entry_gate(project, route, gate(project, route, info, proven), [cls], "rails")


def resolve_rails_safe(project: RubyProject, route, action) -> AuthInfo:
    try:
        return resolve_rails(project, route, action)
    except Exception as e:  # noqa: BLE001 -- a resolver failure is unknown, never safe
        info = AuthInfo(UNKNOWN, "none", [f"{type(e).__name__}: {e}"], [], [], [])
        try:
            project.gap(getattr(route, "file", ""), getattr(route, "line", 0), f"auth resolver failed: {info.reasons[0]}")
        except Exception:  # noqa: BLE001
            pass
        return info


def _proven_note(project: RubyProject, cls: str, forms: Forms, name: str, ev) -> bool:
    """A route of `cls` that relies on callback `name` would be PROTECTED: a proven form, and nothing before it (or
    around the callbacks) says otherwise."""
    if name == "http_basic_authenticate_with":
        ok = forms.basic_macro(ev.creds)
    else:
        ok = forms.callback(name, set())
    if not ok:
        return False
    seen = len(project.gaps)          # a probe: it reports nothing
    route = SimpleNamespace(ctx={}, kind="action", action="index", controller=None, file="", line=0)
    info = resolve_rails(project, route, SimpleNamespace(cls=cls, method=None, framework=None))
    for g in project.gaps[seen:]:
        project._gap_keys.discard((g.file, g.line, g.reason))
    del project.gaps[seen:]
    return info.state == PROTECTED


def rails_auth_note(project: RubyProject) -> tuple[str, int, str] | None:
    """The unconditional ApplicationController authenticator, named only when it is proven, or None."""
    cls = "ApplicationController"
    info = project.classes.get(cls)
    if info is None or info.partial:
        return None
    try:
        evs, hiding = _class_events(project, cls)
        if hiding:
            return None
        skipped = {n for ev in evs if ev.op == "skip" for n in ev.names}
        if any(ev.op == "skip" and (ev.odd or not ev.names) for ev in evs):
            return None
        forms = Forms(project, cls, "rails")
        unproven = None
        for i, ev in enumerate(evs):
            if ev.op == "add" and any(o.op == "add" and o.kind == ev.kind and set(o.names) & set(ev.names)
                                      for o in evs[i + 1:]):
                continue   # a later re-declaration replaces it
            if ev.op != "add" or ev.cond or ev.only is not None or ev.exc is not None or ev.block or ev.odd:
                continue
            for n in ev.names:
                if n in skipped:
                    continue
                if _cb_verdict(project, cls, n, ev.file, ev.line)[0] == "auth":
                    if _proven_note(project, cls, forms, n, ev):
                        return ev.file, ev.line, f"{ev.macro} {n}"
                    unproven = unproven or (ev.file, ev.line, "authenticator is not proven (see the route states)")
        return unproven
    except Exception:  # noqa: BLE001
        return None


# Public names for the callback model (the analyzers use them for param collection).
class_events = _class_events
replay = _replay


# -- Sinatra / Grape resolvers live in auth_rack (which imports this module);
# re-exported lazily so neither import order creates a cycle.
_RACK_EXPORTS = ("resolve_sinatra", "resolve_grape", "resolve_sinatra_safe", "resolve_grape_safe")


def __getattr__(name: str):
    if name in _RACK_EXPORTS:
        from languages.ruby.engine import auth_rack
        return getattr(auth_rack, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
