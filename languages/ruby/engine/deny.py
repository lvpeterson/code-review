"""Classify Ruby methods and blocks by whether they deny unauthenticated
requests.

Verdicts:
  DENIES   every execution path taken when the user is ABSENT reaches a deny
           statement before the method completes or exits.
  NEVER    no deny statement and no call that could deny occurs anywhere.
  UNKNOWN  anything else (conditional deny, partial source, unresolved call
           that could deny, dynamic dispatch, recursion cap ...).

Soundness rules (a wrong DENIES is a false "safe"):
  * Path analysis, not pattern matching. Each statement yields the set of
    outcomes {deny, through, exit} possible on an absent-user path; the method
    DENIES only when the outcome set of the whole body is exactly {deny}.
  * An `if` whose condition is a recognised absence/presence test only
    contributes the outcomes of the branch taken when the user is absent
    (so `return if current_user` followed by a deny is DENIES). Any other
    condition contributes both branches.
  * `begin` with `rescue`/`else`, loops, blocks, ternaries and `&&`/`||`
    conditions are opaque: a deny inside them is never unconditional.
  * Anything that may leave the method early (`return`, `next`, `break`,
    anywhere in a statement, blocks included) adds the `exit` outcome.
  * A call to a name the project defines is classified from the project's
    body, even for known authenticator names (a no-op override is not
    trusted). Recursion is capped at depth 4.

Reasons are strings "<file>:<line> <construct>".
"""
from __future__ import annotations

import re
from dataclasses import replace

from core.fsutil import read_text_safe
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.tables import (
    AUTHENTICATE_SCOPE_RE,
    DENY_STATUSES,
    DYNAMIC_DISPATCH,
    KNOWN_AUTHENTICATORS,
    KNOWN_AUTHORIZERS,
    KNOWN_NON_DENYING,
    LOG_LEVELS,
    PURE_METHODS,
    PURE_ROOTS,
    REQUEST_READS,
    SECRET_LOOKUP_KEYS,
    SESSION_READS,
    NON_DENYING_SUFFIXES,
    IDENTITY_IVARS,
    IDENTITY_SETTERS,
    SESSION_USER_KEYS,
    SIGNED_IN_PRED_RE,
    USER_VALUE_RE,
    MUTATING_CALLS,
    auth_like,
)

DENIES, NEVER, UNKNOWN = "denies", "never", "unknown"

# A DENIES verdict whose denial never depends on who the caller is (a bare redirect / raise reached on
# every path) says nothing about authentication: the reasons list then carries `weak > 0` and the auth
# resolvers must not treat it as an authenticator.
_WEAK_DENIES = {"redirect_to", "redirect", "raise", "fail"}
_WEAK_CALL = "no identity test"


class SoftReason(str):
    """A reason an UNKNOWN verdict does not block the callback rule (an unresolved call with nothing auth-like
    about it). Softness is typed and defaults to hard: formatting, joining, slicing or concatenating a
    SoftReason yields a plain str, which blocks. Re-wrap explicitly wherever softness must survive.
    `label` is the short description of the callback it stands for (structured data for the reports)."""

    def __new__(cls, text: str = "", label: str | None = None):
        obj = super().__new__(cls, text)
        obj.label = label if label is not None else str(text)
        return obj


class Reasons(list):
    weak: int = 0
    soft: bool = False      # UNKNOWN verdicts only: no deny anywhere and every unknown reason is a SoftReason
    own: bool = False       # DENIES only as a project's own login check (F7 in proven.py)


def is_weak(rs) -> bool:
    """True unless `rs` is a typed Reasons carrying `weak == 0`: a DENIES verdict without the typed marker is
    treated as weak (not trusted as an authenticator)."""
    return not (isinstance(rs, Reasons) and rs.weak == 0)
MAX_DEPTH = 4

_DENY, _THROUGH, _EXIT = "deny", "through", "exit"
_EXIT_KINDS = {"return", "next", "break", "redo", "retry"}
_AND = {"and", "&&"}
_PURE_OPERATORS = {"!", "not", "&&", "||", "and", "or", "==", "!=", "<", ">", "<=", ">=", "+", "-"}
_OR = {"or", "||"}
_AUTH_GEMS = "devise|clearance|sorcery|authlogic|rodauth|warden"
_GEMFILE_RE = re.compile(r"""^\s*gem\s*\(?\s*['"](?:%s)['"]""" % _AUTH_GEMS)
_LOCK_SPEC_RE = re.compile(r"^\s+(?:%s)\s+\(" % _AUTH_GEMS)
_PASSWORD_LOOKUPS = {"authenticate", "authenticate_by"}


# Receiver-less names that look like a redirect / halt / failure / render. Unresolved, they could be a deny
# statement the engine does not recognise, so the callback rule never treats them as soft.
_DENYISH_RE = re.compile(r"^(?:redirect|halt|error|throw|abort|deny|reject|forbid|fail|raise|render|head|respond|exit)")


def _obj_key(o) -> int:
    """Cache key of an IR / temporary object. A cache entry always keeps the object it describes and is only used
    when it `is` the object asked about, so a recycled id can never hand out another object's answer."""
    return id(o)


def _is_known_authenticator(name: str) -> bool:
    return name in KNOWN_AUTHENTICATORS or bool(AUTHENTICATE_SCOPE_RE.match(name))


_CRED_COMPARE = {"==", "===", "eql?", "equal?", "secure_compare", "fixed_length_secure_compare",
                 "authenticate", "authenticate_by", "valid_password?", "find_by", "find_by!", "find", "where",
                 "exists?", "include?", "match?", "verify", "verified?"}
_CRED_COMPARE_ARGS_ONLY = {"secure_compare", "fixed_length_secure_compare"}
_CRED_PURE_COMPARE = {"==", "===", "eql?", "equal?", "match?", "include?"} | _CRED_COMPARE_ARGS_ONLY
_CRED_NEUTRAL = ("nil", "true", "false")
_CRED_AUTH_CALLS = {"authenticate_or_request_with_http_basic", "authenticate_or_request_with_http_token",
                    "authenticate_or_request_with_http_digest"}


def credential_block_checks(b, lookup_ok: bool = False) -> bool:
    """True only when a credential block compares one of its own parameters against something (`==`,
    `secure_compare`, `authenticate`, a record lookup). A missing block, no parameters, a presence test
    (`u.present?`, `!u.nil?`) or a block that can return a literal `true` never counts. `lookup_ok` also
    accepts `[]` / `fetch` / `dig` lookups (the Digest contract returns the password for the username)."""
    if b is None:
        return False
    params = {p for p in b.params if p and p[0] not in "*&" and not p.endswith(":")}
    if not params:
        return False

    derived = set(params)       # block parameters plus locals assigned from them alone

    def mentions(x) -> bool:
        return any(t.kind == "lvar" and t.value in params for t in expr_tree(x, False))

    def param_only(x) -> bool:
        """x is built only from block parameters (and locals assigned from them) through method calls."""
        nodes = list(expr_tree(x, False))
        if not any(t.kind == "lvar" and t.value in derived for t in nodes):
            return False
        return all((t.kind == "lvar" and t.value in derived) or (t.kind == "call" and t.receiver is not None)
                   for t in nodes)

    for s in walk_stmts(b.body, False):        # `x = p` makes x a parameter alias (statement order, best effort)
        if s.kind == "assign" and s.target is not None and s.target.kind == "lvar" and s.expr is not None                 and param_only(s.expr):
            derived.add(str(s.target.value))

    names = _CRED_COMPARE | ({"[]", "fetch", "dig"} if lookup_ok else set())
    for s in walk_stmts(b.body):        # `|| true` refuses the block wherever it is written
        for e in stmt_exprs(s):
            if e.kind == "call" and e.name in _OR and any(
                    x.kind == "true" for x in [e.receiver, *e.args] if x is not None):
                return False
    found = False
    for s in walk_stmts(b.body, False):
        for e in stmt_exprs(s, False):
            if e.kind != "call":
                continue
            if e.name in names:
                parts = [x for x in [e.receiver, *e.args, *e.kwargs.values()] if x is not None]
                if not any(mentions(x) for x in parts):
                    continue
                if e.name in ("==", "===", "eql?", "equal?") and any(x.kind in _CRED_NEUTRAL for x in parts):
                    continue
                if e.name in _CRED_PURE_COMPARE:
                    sides = list(e.args) if e.name in _CRED_COMPARE_ARGS_ONLY else [e.receiver, *e.args]
                    if sides and all(x is not None and param_only(x) for x in sides):
                        continue        # parameter against parameter checks nothing
                found = True
    return found


def _selfish(e: Expr) -> bool:
    return e.receiver is None or e.receiver.kind == "self"


def _status(e: Expr | None):
    """Normalised literal status, or None when not a literal."""
    if e is None:
        return None
    if e.kind == "int" and isinstance(e.value, int):
        return e.value
    if e.kind in ("sym", "str") and isinstance(e.value, str):
        v = e.value.strip().lower()
        return int(v) if v.isdigit() else v
    return None


def _is_deny_status(v) -> bool:
    return v is not None and v in DENY_STATUSES


# -- generic walkers and the project-wide name index -----------------------
def expr_tree(e, keys: bool = True):
    """e and every sub-expression (block bodies are reached by walk_stmts). `keys=False` leaves out dynamic hash
    keys: what is looked for to support a check must not be found there. Searches for what may set or change the
    user keep them."""
    if e is None:
        return
    yield e
    yield from expr_tree(e.receiver, keys)
    yield from expr_tree(e.block_pass, keys)
    for x in e.args + e.parts + (kw_exprs(e) if keys else list(e.kwargs.values())):
        yield from expr_tree(x, keys)


def walk_stmts(stmts, keys: bool = True):
    """Every statement, nested ones and statements inside blocks included."""
    for s in stmts:
        yield s
        for root in (s.target, s.expr, s.cond):
            for e in expr_tree(root, keys):
                if e.block is not None:
                    yield from walk_stmts(default_stmts(e.block) + e.block.body, keys)
        yield from walk_stmts(s.then, keys)
        yield from walk_stmts(s.orelse, keys)
        yield from walk_stmts(s.ensure, keys)
        for r in s.rescues:
            yield from walk_stmts(r.body, keys)


def stmt_exprs(s: Stmt, keys: bool = True):
    for root in (s.target, s.expr, s.cond):
        yield from expr_tree(root, keys)


class _Index:
    def __init__(self) -> None:
        self.defs: dict[str, list[MethodIR]] = {}
        self.tricky: set[str] = set()   # alias / alias_method / define_method / class_eval def
        self.hard_tricky: set[str] = set()   # tricky for a reason other than a `helpers do` def
        self.helper_names: set[str] = set()   # `def` directly inside a `helpers do ... end` block
        self.wild = False               # a non-literal redefinition exists somewhere
        self.ivar_assigns: dict[str, list[tuple[Expr | None, MethodIR]]] = {}
        self.identity_ivars: set[str] = set()   # ivars read/written by identity methods
        self.custom_strategy = ""       # the project defines / registers its own Warden strategy


def _lit_name(e: Expr | None) -> str | None:
    if e is None:
        return None
    if e.kind in ("sym", "str") and isinstance(e.value, str):
        return e.value
    if e.kind == "call" and e.receiver is None and not e.args:
        return e.name  # bareword in `alias new old`
    return None


def _helper_def_ids(bodies: list[Stmt]) -> dict[int, Expr]:
    """The `def` expressions that are direct statements of a receiver-less `helpers do ... end` block (Sinatra /
    Grape helpers), by id. The objects are kept, so a recycled id can never match another object: look one up
    with `defs.get(id(x)) is x`."""
    out: dict[int, Expr] = {}
    for s in walk_stmts(bodies):
        for e in stmt_exprs(s):
            if e.kind == "call" and e.receiver is None and e.name == "helpers" and e.block is not None:
                for st in e.block.body:
                    x = st.expr
                    if st.kind == "expr" and x is not None and x.kind == "lambda" and x.value == "def":
                        out[id(x)] = x
    return out


def _etext(e: Expr | None) -> str:
    """Every name and literal in an expression, as one lower-case string (a stand-in for its source)."""
    if e is None:
        return ""
    own = e.name if e.kind == "call" else str(e.value if e.value is not None else "")
    parts = [_etext(e.receiver), own] + [_etext(x) for x in e.args + e.parts]
    return " ".join(x for x in parts if x).lower()


_VAR_KINDS = ("lvar", "ivar", "cvar", "gvar")


def expr_text(e: Expr | None, with_block: bool = True) -> str:
    """Every name, literal, keyword key and nested block statement under `e` as one string, for the
    auth-like test of the callback rule. `with_block=False` leaves out the block of `e` itself (nested
    blocks are always included)."""
    out: list[str] = []

    def ex(x: Expr | None, top: bool) -> None:
        if x is None:
            return
        if x.name:
            out.append(x.name)
        if x.value is not None:
            out.append(str(x.value))
        out.extend(x.kwargs)
        ex(x.receiver, False)
        ex(x.block_pass, False)
        for a in x.args + x.parts + kw_exprs(x):
            ex(a, False)
        if x.block is not None and (with_block or not top):
            out.extend(x.block.params)
            out.append(stmts_text(default_stmts(x.block) + x.block.body))

    ex(e, True)
    return " ".join(out)


def stmts_text(stmts: list[Stmt]) -> str:
    out: list[str] = []
    for s in stmts:
        out += [expr_text(s.target), expr_text(s.expr), expr_text(s.cond), s.op]
        out += [stmts_text(s.then), stmts_text(s.orelse), stmts_text(s.ensure)]
        for r in s.rescues:
            out += [*r.classes, r.var or "", stmts_text(r.body)]
    return " ".join(x for x in out if x)


_MUTATORS = MUTATING_CALLS | {"append", "prepend", "merge!", "add", "update!", "unshift", "push"}
_F4_NAMES = {"instance_variable_get", "instance_variable_set", "binding", "eval", "instance_eval", "instance_exec",
             "to_proc", "class_eval", "module_eval", "class_exec", "module_exec"}
_DISPATCH_FOLLOW = {"send", "public_send", "__send__", "try", "try!", "method", "public_method", "instance_method"}


def _roots(x: Expr | None) -> set[str] | None:
    """Names of the variable a receiver chain is rooted at (`h` in `h[:a]`, `foo` and `@foo` in `self.foo`,
    a constant name), or None when it has no such root."""
    while x is not None:
        if x.kind in _VAR_KINDS:
            return {str(x.value)}
        if x.kind == "const":
            return {str(x.value)}
        if x.kind != "call":
            return None
        if x.receiver is None:
            return {x.name}
        if x.receiver.kind == "self":
            return {x.name, "@" + x.name}
        x = x.receiver
    return None


_SPLAT_TARGETS = {"rest_assignment", "splat"}


def _target_roots(t: Expr | None) -> set[str] | None:
    """Every name an assignment target writes to, or None when the target (or anything nested in it) is not a
    kind this function knows. One recursive function for every target: variables and constants, index and
    attribute writers, splats, and arrays nested to any depth (each name in a nested target gets the whole
    right-hand side). An unknown kind is never guessed at: the caller treats None as an opaque method."""
    if t is None:
        return None
    if t.kind in _VAR_KINDS or t.kind == "const":
        return {str(t.value)}
    if t.kind == "array" or (t.kind == "other" and t.value in _SPLAT_TARGETS):
        names: set[str] = set()
        for a in t.args:
            sub = _target_roots(a)
            if sub is None:
                return None
            names |= sub
        return names
    if t.kind != "call":
        return None
    if t.receiver is not None and t.receiver.kind == "self" and t.name != "[]":
        return {t.name, "@" + t.name}
    return _roots(t.receiver) if t.receiver is not None else {t.name}


# A name whose value the engine cannot tie to anything it has seen (a lambda parameter of a lambda that is passed
# around, for example). Reading it is always hard.
_UNRECORDED = Expr("other", 0, value="unrecorded-binding")
_NON_BINDING = ("variable_reference_pattern", "expression_reference_pattern", "if_guard", "unless_guard")
_CALL_NAMES = {"call", "()", "[]", "yield", "==="}
_NAMED_CAPTURE = re.compile(r"\(\?<([A-Za-z_]\w*)>")


def _pattern_binders(x: Expr | None) -> list[str]:
    """The names a lowered pattern binds: every lvar in it, except under a pin (`^x`) or a guard."""
    out: list[str] = []
    stack = [x] if x is not None else []
    while stack:
        e = stack.pop()
        if e.kind == "other" and e.value in _NON_BINDING:
            continue
        if e.kind == "lvar":
            out.append(str(e.value))
        stack.extend(a for a in [e.receiver, *e.args, *e.parts, *kw_exprs(e)] if a is not None)
    return out


def _deferred_block(e: Expr) -> Block | None:
    """The block of a lambda / proc literal (`->`, `lambda { }`, `proc { }`, `Proc.new { }`). Its parameters are
    bound by whoever calls it later, not by the call that creates it."""
    if e.block is None:
        return None
    if e.kind == "lambda":
        return e.block if e.value != "def" else None
    if e.kind == "call" and ((e.receiver is None and e.name in ("lambda", "proc"))
                             or (e.receiver is not None and e.receiver.kind == "const"
                                 and str(e.receiver.value).lstrip(":") == "Proc" and e.name == "new")):
        return e.block
    return None


def _plain_params(b: Block) -> list[str]:
    return [p.lstrip("*&").rstrip(":") for p in b.params if p]


def _record_deferred(stmts: list[Stmt], put) -> None:
    """Parameters of lambda / proc literals, tied to the arguments of the calls that run them: `->(a) { }.call(x)`
    and `l = ->(a) { }; l.call(x)` (also `.()`, `[]`, `yield`, `===`). A lambda that is used any other way (passed,
    returned, stored elsewhere, never called) has parameters the engine cannot tie to a value: they are recorded
    as unrecorded, so reading one is hard."""
    uses: dict[int, int] = {}          # references to an Expr (by id)
    ok: dict[int, int] = {}            # ... that are a receiver of a call, or the value of a plain assignment
    var_uses: dict[str, int] = {}
    var_ok: dict[str, int] = {}
    deferred: dict[int, Expr] = {}
    stored: dict[int, list[str]] = {}
    calls: list[Expr] = []
    kept = list(walk_stmts(stmts))      # some are made on the way: they must live as long as their ids are used
    for s in kept:
        var_target = s.target is not None and s.target.kind in _VAR_KINDS and s.kind in ("assign", "opassign")
        for root in (s.target, s.expr, s.cond):
            if root is None:
                continue
            uses[id(root)] = uses.get(id(root), 0) + 1
            if root is s.expr and var_target and s.kind == "assign":
                ok[id(root)] = ok.get(id(root), 0) + 1
                if _deferred_block(root) is not None:
                    stored.setdefault(id(root), []).append(str(s.target.value))
            stack = [root]
            while stack:
                e = stack.pop()
                if _deferred_block(e) is not None:
                    deferred[id(e)] = e
                if e.kind in _VAR_KINDS and not (root is s.target and e is root and var_target):
                    var_uses[str(e.value)] = var_uses.get(str(e.value), 0) + 1
                if e.kind == "call" and e.name in _CALL_NAMES and e.receiver is not None:
                    calls.append(e)
                    ok[id(e.receiver)] = ok.get(id(e.receiver), 0) + 1
                    if e.receiver.kind in _VAR_KINDS:
                        var_ok[str(e.receiver.value)] = var_ok.get(str(e.receiver.value), 0) + 1
                for c in [e.receiver, e.block_pass, *e.args, *e.parts, *kw_exprs(e)]:
                    if c is not None:
                        uses[id(c)] = uses.get(id(c), 0) + 1
                        stack.append(c)
    for key, d in deferred.items():
        params = _plain_params(_deferred_block(d))
        sources: list[Expr] = []
        tied = uses.get(key, 0) == ok.get(key, 0)
        sources += [a for c in calls if c.receiver is d for a in (*c.args, *kw_exprs(c), c.block_pass)
                    if a is not None]
        found = any(c.receiver is d for c in calls)
        for name in stored.get(key, []):
            if var_uses.get(name, 0) != var_ok.get(name, 0):
                tied = False
            for c in calls:
                if c.receiver is not None and c.receiver.kind in _VAR_KINDS and str(c.receiver.value) == name:
                    found = True
                    sources += [a for a in (*c.args, *kw_exprs(c), c.block_pass) if a is not None]
        put(params, sources if tied and found else [_UNRECORDED])


def _assignments(stmts: list[Stmt]) -> tuple[dict[str, list[Expr]], bool, dict[str, list[str]]]:
    """name -> every expression stored into that variable in `stmts` (blocks included): assignments, index and
    attribute assignments and mutating calls (stored into the root variable of the receiver), `for` iterables
    (into the loop variable) and block parameters (from the call's receiver and arguments). The second value
    says whether some assignment target could not be understood; the third maps a variable to the variables it was
    copied into (`b = a` gives {"a": ["b"]})."""
    out: dict[str, list[Expr]] = {}
    opaque = False

    def put(names, exprs) -> None:
        for n in names:
            lst = out.setdefault(n, [])
            lst.extend(x for x in exprs if x is not None)

    for s in walk_stmts(stmts):
        if s.kind in ("assign", "opassign") and s.target is not None:
            names = _target_roots(s.target)
            if names is None:
                opaque = True
            else:
                put(names, [s.expr])
        elif s.kind == "loop" and s.target is not None:
            names = _target_roots(s.target)
            if names is None:
                opaque = True
            else:
                put(names, [s.cond])
        elif s.target is not None:
            opaque = True       # a statement kind that writes through a target and is not known: never guessed at
        if s.kind == "begin":
            # `rescue => e` binds e to the exception raised by the begin body
            for r in s.rescues:
                if r.var and not r.var.startswith(("@", "$")):      # `rescue => @e` is not a local: unchanged
                    put([r.var], [x for st in walk_stmts(s.then) for x in (st.expr, st.cond)])
        elif s.kind == "case":
            # `case subject in pattern`: every name the pattern binds comes from the subject
            for clause in s.then:
                c = clause.cond
                if c is not None and c.kind == "array" and c.value == "in":
                    put([n for a in c.args for n in _pattern_binders(a)], [s.expr])
        for root in (s.target, s.expr, s.cond):
            for e in _reads(root):
                if e.kind == "other" and e.value in ("match_pattern", "test_pattern") and len(e.args) >= 2:
                    put(_pattern_binders(e.args[1]), [e.args[0]])      # `value => pattern`, `value in pattern`
                if e.kind == "other" and e.value in ("assignment", "operator_assignment") and len(e.args) == 2 \
                        and e.args[0].kind == "lvar":
                    put([str(e.args[0].value)], [e.args[1]])               # `if (user = find)`
                if e.kind == "lambda" and e.block is not None and e.value == "def":
                    put(_plain_params(e.block), [])                    # a nested def: its parameters are its own
                if e.kind != "call":
                    continue
                if (e.name == "=~" and e.receiver is not None and e.receiver.kind == "regex"
                        and isinstance(e.receiver.value, str)):
                    put(_NAMED_CAPTURE.findall(e.receiver.value), list(e.args))    # `/(?<who>..)/ =~ text`
                if e.name in _MUTATORS and e.receiver is not None:
                    names = _roots(e.receiver)
                    if names:
                        put(names, list(e.args) + kw_exprs(e) + [e.block_pass])
                if e.block is not None and _deferred_block(e) is None:
                    put(_plain_params(e.block), [e.receiver] + list(e.args) + kw_exprs(e))
    _record_deferred(stmts, put)
    # Aliases: `b = a` (a plain read of the variable `a` stored into `b`) means a change made through one name is
    # visible through the other. The hardness graph gets an edge a -> b for it (b -> a comes from the stored read
    # itself), so nothing is copied. Only names that really are variables (keys of `out`) take part: a call that
    # happens to be stored into a variable is a method call, never a variable.
    alias: dict[str, dict[str, None]] = {}
    for b, exprs in out.items():
        for x in exprs:
            if x.kind in _VAR_KINDS:
                a = str(x.value)
            elif x.kind == "call" and x.receiver is None and not x.args:
                a = x.name
            else:
                continue
            if a != b and a in out:
                alias.setdefault(a, {})[b] = None
    return out, opaque, {a: list(bs) for a, bs in alias.items()}


def _bound_names(roots) -> set[str]:
    """Names bound inside the given expressions by their own blocks and lambdas (parameters and locals): a value
    stored into a constant is read outside any method, so these are the only locals it may mention."""
    names: set[str] = set()
    for x in roots:
        for t in _reads(x):
            if t.block is not None:
                names |= set(_plain_params(t.block))
                names |= set(_assignments(default_stmts(t.block) + t.block.body)[0])
    return names


_EVALS = {"eval", "instance_eval", "class_eval", "module_eval"}
_SENDERS = {"send", "public_send", "__send__"}
_MATCH_GLOBAL = re.compile(r"^\$(?:~|&|`|'|\+|\d+|LAST_MATCH_INFO)$")


def _could_assign_constant(t: Expr | None) -> bool:
    """Could a write through target `t`, which `_target_roots` could not resolve, assign a constant? An index or
    attribute writer is a method call and cannot; any other kind (a scope resolved through an expression, a target
    kind nobody knows) could."""
    if t is None:
        return False
    if t.kind == "call":
        return False
    if t.kind == "array" or (t.kind == "other" and t.value in _SPLAT_TARGETS):
        return any(_target_roots(a) is None and _could_assign_constant(a) for a in t.args)
    return True


def _const_wild(stmts: list[Stmt]) -> bool:
    """True when some write in `stmts` could assign a constant and cannot be read: a target the engine does not
    resolve that could be a constant, a statement kind that writes through a target and is not known, or a string
    evaluated as code. A write that cannot assign a constant (`self[:k] = 1`) does not count."""
    for s in walk_stmts(stmts):
        if s.kind in ("assign", "opassign", "loop") and s.target is not None:
            if _target_roots(s.target) is None and _could_assign_constant(s.target):
                return True
        elif s.target is not None:
            return True
        for root in (s.target, s.expr, s.cond):
            for e in _reads(root):
                if e.kind == "call" and e.name in _EVALS and (e.args or e.block_pass is not None) and e.block is None:
                    return True
                if e.kind == "call" and e.name in _DISPATCH_FOLLOW and _const_dispatch(e):
                    return True
    return False


def _const_dispatch(e: Expr) -> bool:
    """A dispatch that could reach `const_set`: `method(:const_set)` (also `public_method`, `instance_method`), or a
    send / public_send / __send__ / try whose method name is not a literal, on any receiver (it may be a class or a
    module). A literal name other than `const_set` is an ordinary call."""
    first = e.args[0] if e.args else None
    lit = _lit_name(first) if first is not None and first.kind in ("sym", "str") else None
    if e.name in ("method", "public_method", "instance_method"):
        return lit == "const_set" or (first is not None and lit is None)
    if e.name in ("try", "try!") and not e.args:
        return False
    return lit is None and first is not None


def _const_assignments(project: RubyProject) -> tuple[dict[str, list[Expr]], bool]:
    """Every value stored into a constant anywhere in the project (class and module bodies, top level, method
    bodies and defaults, multiple and `||=` assignments, `const_set`), keyed by the last segment of the constant's
    name. Matching ignores the scope the constant was written in, so a name that is ambiguous follows every
    candidate. The key "*" holds the values of a `const_set` with a non-literal name: they count for every
    constant. The flag is True when some write in the project could not be understood (then no constant is
    trusted). Built once per project."""
    hit = project.cache.get("deny_consts")
    if hit is not None:
        return hit
    out: dict[str, list[Expr]] = {}
    wild = False
    for f in project.files.values():
        methods = list(f.top_methods)
        bodies: list[Stmt] = list(f.top)
        for c in f.classes:
            methods += c.methods + c.concern_class_methods
            bodies += c.body + c.concern_included
        for m in methods:
            bodies += default_stmts(m) + m.body
        assigned, _opaque, _ = _assignments(bodies)
        wild = wild or _const_wild(bodies)
        for name, exprs in assigned.items():
            last = name.rsplit("::", 1)[-1]
            if last[:1].isupper():
                out.setdefault(last, []).extend(exprs)
        for st in walk_stmts(bodies):
            for e in stmt_exprs(st):
                if e.kind == "call" and e.name in _SENDERS and e.args and _lit_name(e.args[0]) == "const_set":
                    args = e.args[1:]       # `Object.send(:const_set, :NAME, value)`
                elif e.kind == "call" and e.name == "const_set":
                    args = e.args
                else:
                    continue
                first = args[0] if args else None
                lit = _lit_name(first) if first is not None and first.kind in ("sym", "str") else None
                out.setdefault(lit or "*", []).extend(args[1:])
    project.cache["deny_consts"] = (out, wild)
    return out, wild


def _reads(x: Expr | None):
    """Every sub-expression of x, the statements of its blocks included."""
    for t in expr_tree(x):
        yield t
        if t.block is not None:
            for st in walk_stmts(t.block.body):
                for r in (st.target, st.expr, st.cond):
                    yield from expr_tree(r)


def _custom_strategy_in(bodies: list[Stmt]) -> str:
    """Non-empty when these statements register / configure a Warden strategy (fix round 2 rule)."""
    stmts = list(walk_stmts(bodies))
    strat_vars: set[str] = set()
    for st in stmts:
        if st.kind in ("assign", "opassign") and st.target is not None and "strateg" in _etext(st.expr):
            if st.target.kind in _VAR_KINDS:
                strat_vars.add(str(st.target.value))
            elif st.target.kind == "call" and st.target.receiver is None:
                strat_vars.add(st.target.name)
    for st in stmts:
        for root in stmt_exprs(st):
            for e in expr_tree(root):
                if e.kind != "call":
                    continue
                if e.name == "default_strategies":
                    return "default_strategies"
                r = e.receiver
                if e.name in ("add", "add_strategy") and r is not None:
                    var = r.value if r.kind in _VAR_KINDS else (r.name if r.kind == "call" and r.receiver is None
                                                                  and not r.args else None)
                    if "strateg" in _etext(r) or (var is not None and str(var) in strat_vars):
                        return e.name
                managerish = e.name == "warden" or (
                    e.name in ("use", "new") and "warden::manager" in _etext(e))
                if e.block is not None and managerish:
                    for inner in walk_stmts(e.block.body):
                        for ir in stmt_exprs(inner):
                            for x in expr_tree(ir):
                                if x.kind == "call" and x.name in ("add", "add_strategy"):
                                    return x.name
    return ""


def _index(project: RubyProject) -> _Index:
    idx = project.cache.get("deny_index")
    if idx is not None:
        return idx
    idx = _Index()
    for f in project.files.values():
        methods = list(f.top_methods)
        bodies: list[Stmt] = list(f.top)
        for c in f.classes:
            methods += c.methods + c.concern_class_methods
            bodies += c.body + c.concern_included
        for m in methods:
            idx.defs.setdefault(m.name, []).append(m)
            bodies += default_stmts(m) + m.body
            for st in walk_stmts(m.body):
                if st.kind in ("assign", "opassign") and st.target is not None and st.target.kind == "ivar":
                    idx.ivar_assigns.setdefault(str(st.target.value), []).append((st.expr, m))
        helper_defs = _helper_def_ids(bodies)
        if not idx.custom_strategy:
            idx.custom_strategy = _custom_strategy_in(bodies)
        for s in walk_stmts(bodies):
            for e in stmt_exprs(s):
                if e.kind == "other" and e.value == "alias":
                    n = _lit_name(e.args[0]) if e.args else None
                    if n:
                        idx.tricky.add(n)
                        idx.hard_tricky.add(n)
                    else:
                        idx.wild = True
                elif e.kind == "call" and e.name in ("alias_method", "define_method", "remove_method", "undef_method"):
                    names = e.args[:1] if e.name in ("alias_method", "define_method") else e.args
                    ok = bool(names)
                    for a in names:
                        n = _lit_name(a) if a.kind in ("sym", "str") else None
                        if n:
                            idx.tricky.add(n)
                            idx.hard_tricky.add(n)
                        else:
                            ok = False
                    if not ok:
                        idx.wild = True
                elif e.kind == "lambda" and e.value == "def" and e.name:
                    idx.tricky.add(e.name)
                    if helper_defs.get(id(e)) is e:
                        idx.helper_names.add(e.name)
                    else:
                        idx.hard_tricky.add(e.name)
    for cname in sorted(project.classes):
        if any(a.lstrip(":").startswith("Warden::Strategies") for a in project.ancestors(cname)):
            idx.custom_strategy = cname
            break
    for name, ms in idx.defs.items():
        if USER_VALUE_RE.match(name) or SIGNED_IN_PRED_RE.match(name):
            for m in ms:
                for st in walk_stmts(m.body):
                    for e in stmt_exprs(st):
                        if e.kind == "ivar":
                            idx.identity_ivars.add(str(e.value))
                    if st.target is not None and st.target.kind == "ivar":
                        idx.identity_ivars.add(str(st.target.value))
    project.cache["deny_index"] = idx
    return idx


# -- does a project method return a value built without a lookup? ---------
def _tails(stmts: list[Stmt], out: list[Expr | None]) -> None:
    if not stmts:
        return
    s = stmts[-1]
    if s.kind in ("expr", "assign", "opassign"):
        out.append(s.expr)
    elif s.kind == "if":
        _tails(s.then, out)
        _tails(s.orelse, out)
    elif s.kind == "case":
        for c in s.then:
            _tails(c.then, out)
        _tails(s.orelse, out)
    elif s.kind == "begin":
        _tails(s.then, out)
        for r in s.rescues:
            _tails(r.body, out)
        _tails(s.orelse, out)


_LOOKUP_METHODS = {"find_by", "find", "find_by_id", "authenticate", "authenticate_by"}
_BOOL_WRAPPERS = {"!", "not", "nil?", "blank?", "present?"}


def _return_exprs(m: MethodIR) -> tuple[list[Expr | None], dict[str, list[Expr | None]]]:
    exprs: list[Expr | None] = []
    assigns: dict[str, list[Expr | None]] = {}
    for s in walk_stmts(m.body):
        if s.kind == "return":
            exprs.append(s.expr)
        if s.kind in ("assign", "opassign") and s.target is not None and s.target.kind in ("ivar", "lvar"):
            assigns.setdefault(str(s.target.value), []).append(s.expr)
    _tails(m.body, exprs)
    return exprs, assigns


def _is_store_read(e: Expr) -> bool:
    """session[...] / cookies[...] / cookies.signed[...] / warden.user / warden.authenticate."""
    if e.kind != "call":
        return False
    r = e.receiver
    if e.name in ("[]", "fetch") and r is not None:
        if r.kind == "call" and r.receiver is None and r.name in ("session", "cookies") and not r.args:
            return True
        if r.kind == "call" and r.name in ("signed", "encrypted") and r.receiver is not None \
                and r.receiver.kind == "call" and r.receiver.name == "cookies" and r.receiver.receiver is None:
            return True
        return False
    return e.name in ("user", "authenticate") and r is not None and r.kind == "call" \
        and r.name == "warden" and r.receiver is None and not r.args


def _trusted_store_read(e: Expr) -> bool:
    """session / signed or encrypted cookies / warden (not plain cookies), read
    with a literal key: `[]` or `fetch` with exactly one literal symbol/string
    argument, no default, no block; warden reads with no non-literal argument."""
    r = e.receiver
    if r is not None and r.kind == "call" and r.name == "cookies":
        return False
    if e.block is not None or e.block_pass is not None or e.kwargs:
        return False
    if e.name in ("[]", "fetch"):
        return len(e.args) == 1 and e.args[0].kind in ("sym", "str") and isinstance(e.args[0].value, str)
    return all(a.kind in ("sym", "str") for a in e.args)


# -- exit detection ---------------------------------------------------------
def _expr_exits(e: Expr | None) -> bool:
    if e is None:
        return False
    if e.kind == "other" and e.value in _EXIT_KINDS:
        return True
    if _expr_exits(e.receiver) or _expr_exits(e.block_pass):
        return True
    for x in e.args + e.parts + kw_exprs(e):
        if _expr_exits(x):
            return True
    return e.block is not None and _stmts_exit(e.block.body)


def _stmts_exit(stmts: list[Stmt]) -> bool:
    return any(_stmt_exits(s) for s in stmts)


def _stmt_exits(s: Stmt) -> bool:
    if s.kind in _EXIT_KINDS:
        return True
    if _expr_exits(s.target) or _expr_exits(s.expr) or _expr_exits(s.cond):
        return True
    if _stmts_exit(s.then) or _stmts_exit(s.orelse) or _stmts_exit(s.ensure):
        return True
    return any(_stmts_exit(r.body) for r in s.rescues)


# -- user presence / absence tests -----------------------------------------
def _user_value_atom(e: Expr) -> bool:
    """An expression whose value is the signed-in identity (nil when absent)."""
    if e.kind == "ivar" and isinstance(e.value, str):
        return bool(USER_VALUE_RE.match(e.value.lstrip("@")))
    if e.kind != "call" or e.safe_nav:
        return False
    if _selfish(e) and not e.args and not e.kwargs and e.block is None and USER_VALUE_RE.match(e.name):
        return e.receiver is None
    if e.name == "user" and e.receiver is not None and e.receiver.kind == "call" \
            and e.receiver.name == "warden" and e.receiver.receiver is None and not e.receiver.args:
        return True
    if e.name == "[]" and e.receiver is not None and e.receiver.kind == "call" \
            and e.receiver.name == "session" and e.receiver.receiver is None \
            and not e.receiver.args and len(e.args) == 1:
        k = e.args[0]
        return k.kind in ("sym", "str") and isinstance(k.value, str) and k.value in SESSION_USER_KEYS
    return False


def _signed_in_pred(e: Expr) -> bool:
    if e.kind != "call" or e.safe_nav or e.block is not None:
        return False
    if e.receiver is None and not e.args and SIGNED_IN_PRED_RE.match(e.name):
        return True
    return e.name == "authenticated?" and e.receiver is not None and e.receiver.kind == "call" \
        and e.receiver.name == "warden" and e.receiver.receiver is None and not e.receiver.args


def tri(e: Expr | None) -> str | None:
    """'present' when truthiness of e means the user is signed in, 'absent'
    when truthiness means the user is absent, else None (not a recognised
    test; compound `&&` conditions are deliberately None)."""
    if e is None:
        return None
    if _user_value_atom(e) or _signed_in_pred(e):
        return "present"
    if e.kind != "call" or e.safe_nav:
        return None
    if e.name in ("!", "not") and e.receiver is not None and not e.args:
        inner = tri(e.receiver)
        return None if inner is None else ("absent" if inner == "present" else "present")
    if e.name in ("nil?", "blank?") and e.receiver is not None and not e.args and _user_value_atom(e.receiver):
        return "absent"
    if e.name == "present?" and e.receiver is not None and not e.args and _user_value_atom(e.receiver):
        return "present"
    if e.name in _OR and e.receiver is not None and len(e.args) == 1:
        if tri(e.receiver) == "absent" and tri(e.args[0]) == "absent":
            return "absent"
    return None


def _absent_branch(s: Stmt) -> str | None:
    """'then' | 'else' | None: the branch executed when the user is absent."""
    verdict = tri(s.cond)
    if verdict is None:
        return None
    if verdict == "absent":
        return "else" if s.negated else "then"
    return "then" if s.negated else "else"


class _Run:
    evals = 0       # condition-expression evaluations (counted by the memoisation test)

    def __init__(self, project: RubyProject, cls: str | None, depth: int, file: str,
                 helpers: dict[str, MethodIR] | None = None, params: list[str] | None = None,
                 defaults: dict[str, Expr] | None = None):
        # `helpers` (Sinatra / Grape resolvers only): the helper definitions in scope. None keeps the
        # Rails behaviour, where a `def` inside a `helpers do` block makes the name tricky.
        self.hmode = helpers is not None
        self.helpers = helpers or {}
        self.project = project
        self.cls = cls
        self.depth = depth
        self.file = file
        self._eff: dict[int, tuple[Expr, tuple[str, str, list[str]]]] = {}
        self.flow_reasons: list[str] = []
        self.weak: list[str] = []       # deny hits not tied to an identity test (see Reasons)
        self.denies: list[str] = []
        self.unknowns: list[str] = []
        self.dirty: list[str] = []      # identity-changing / unknown code seen so far
        self._client_key = ""           # why the last lookup was rejected (client-supplied key)
        self._rec = 0                   # nesting of helper / identity body analysis
        self._params = {p.lstrip("*&").rstrip(":") for p in (params or [])}
        self._defaults = default_stmts(type("_D", (), {"defaults": defaults or {}})())
        self._assigned: dict[str, list[Expr]] = {}
        self._assign_opaque = False
        self._recorded: set[str] = set()    # local names known to be bound by the caller (no value to follow)
        self._alias: dict[str, list[str]] = {}
        self.exit_hard = False          # an early exit under an auth-like condition was seen: all later calls are hard
        self._memo: dict = {}           # (_obj_key(expr), strict) -> (expr, verdict) of a single condition
        # hardness graph: node = ("v", variable, strict) | ("m", method, strict); edges = what its text reads
        self._g_edges: dict = {}
        self._g_direct: dict = {}
        self._g_rev: dict = {}
        self._hard: set = set()
        self._owner_exprs: dict = {}    # block owners without their block, kept for the whole run

    def at(self, line: int, what: str) -> str:
        return f"{self.file}:{line} {what}"

    # -- per-call effect ----------------------------------------------------
    def effect(self, e: Expr) -> tuple[str, str, list[str]]:
        """("deny" | "unknown" | "ok", construct, extra reasons)."""
        k = _obj_key(e)
        ent = self._eff.get(k)
        if ent is None or ent[0] is not e:      # the entry keeps `e`; a recycled id can never match another object
            ent = self._eff[k] = (e, self._effect(e))
        return ent[1]

    def _effect(self, e: Expr) -> tuple[str, str, list[str]]:
        name = e.name
        if not _selfish(e):
            return self._receiver_effect(e)
        first = e.args[0] if e.args else None
        if name in DYNAMIC_DISPATCH:
            if first is not None and first.kind in ("sym", "str") and isinstance(first.value, str) \
                    and name in ("send", "public_send", "__send__"):
                name = first.value  # literal dispatch: resolve like a plain call
            else:
                return ("unknown", f"dynamic dispatch {e.name}", [])
        if name in ("redirect_to", "redirect"):
            return ("deny", name, [])
        if name in ("raise", "fail"):
            return ("deny", name, [])
        if name == "throw":
            if first is not None and first.kind == "sym" and first.value in ("warden", "halt"):
                return ("deny", f"throw :{first.value}", [])
            return ("unknown", "throw", [])
        if name in ("head", "render"):
            st = e.kwargs.get("status") if name == "render" else (first if first is not None else e.kwargs.get("status"))
            if st is None:
                return ("ok", name, [])
            v = _status(st)
            if v is None:
                return ("unknown", f"{name} with non-literal status", [])
            return ("deny", f"{name} {v}", []) if _is_deny_status(v) else ("ok", name, [])
        if name == "halt":
            if _is_deny_status(_status(first)):
                return ("deny", f"halt {_status(first)}", [])
            return ("unknown", "halt without a deny status", [])
        if name == "error" and first is not None and first.kind == "int" and _is_deny_status(_status(first)):
            return ("deny", f"error {first.value}", [])
        if name == "error!" and len(e.args) >= 2 and _is_deny_status(_status(e.args[1])):
            return ("deny", f"error! {_status(e.args[1])}", [])
        idx = _index(self.project)
        if self._tricky(name):
            return ("unknown", f"{name} is redefined by alias / define_method / class_eval in the project", [])
        if self.hmode and name in self.helpers:
            if self._helper_conflict(name):
                return ("unknown", f"helper {name} also defined as a method", [])
            return self._project_call(name, [self.helpers[name]])
        if self.hmode and name in idx.helper_names:
            return ("unknown", f"{name} is defined in a helpers block that is not in scope here", [])
        callee = self.project.find_method(self.cls, name) if self.cls else None
        if callee is not None:
            return self._project_call(name, [callee])
        defs = idx.defs.get(name)
        if defs and self.cls is None:
            return self._project_call(name, defs)
        if _is_known_authenticator(name) or name in KNOWN_AUTHORIZERS:
            if defs:
                return ("unknown", f"{name} is defined in the project but not on this class's ancestor chain", [])
            if idx.wild:
                return ("unknown", f"{name}: project has a non-literal alias / define_method redefinition", [])
        if name in _CRED_AUTH_CALLS and not credential_block_checks(e.block, lookup_ok=name.endswith("digest")):
            return ("unknown", f"{name} without a credential check in its block", [])
        if _is_known_authenticator(name):
            return ("deny", f"known authenticator {name}", [])
        if name in KNOWN_AUTHORIZERS:
            return ("unknown", f"authorizer {name} (authorization, not authentication)", [])
        if self._non_denying(name):
            return ("ok", name, [])
        what = f"unresolved call {name}"
        if _DENYISH_RE.match(name):
            return ("unknown", what, [])        # may be a deny / halt / redirect the engine does not model: hard
        # Callback rule: soft only when nothing in the call's whole subtree is auth-like (the enclosing
        # conditions are checked by the scan, which knows them).
        return ("unknown", what if self._cond_hard([e], strict=False) else SoftReason(what), [])

    def _tricky(self, name: str) -> bool:
        idx = _index(self.project)
        return name in (idx.hard_tricky if self.hmode else idx.tricky)

    def _helper_conflict(self, name: str) -> bool:
        """A helper that is also defined as a class / ancestor / top-level method: no ordering heuristics."""
        h = self.helpers[name]
        if self.cls:
            m = self.project.find_method(self.cls, name)
            if m is not None and m is not h:
                return True
        return any(d is not h for d in _index(self.project).defs.get(name, [])
                   if not self.cls or d.owner not in self.project.classes or d.owner in self.project.ancestors(self.cls))

    @staticmethod
    def _non_denying(name: str) -> bool:
        return (name in KNOWN_NON_DENYING or name.endswith("=") or name.endswith("?")
                or name.endswith(NON_DENYING_SUFFIXES) or bool(USER_VALUE_RE.match(name)))

    def _warden_problem(self, e: Expr) -> str | None:
        """Why `warden.authenticate!` may succeed for an anonymous caller: a strategy that always
        succeeds as a fallback (computed scope / strategy list, or one the project defines)."""
        for a in list(e.args) + kw_exprs(e):
            if a.kind not in ("sym", "str", "true", "false", "nil"):
                return ("warden.authenticate! with a computed scope / strategy "
                        "(an anonymous fallback strategy may apply)")
        if _index(self.project).custom_strategy or not self._has_devise():
            return ("warden strategies not verifiable "
                    "(custom strategy or no Devise: an always-succeeding strategy may apply)")
        return None

    def _receiver_effect(self, e: Expr) -> tuple[str, str, list[str]]:
        name = e.name
        rc = e.receiver
        if name == "authenticate!" and rc is not None and rc.kind == "call" and rc.name == "warden" \
                and rc.receiver is None and not rc.args:
            why = self._warden_problem(e)
            if why:
                return ("unknown", why, [])
            return ("deny", "warden.authenticate!", [])
        if name in DYNAMIC_DISPATCH:
            first = e.args[0] if e.args else None
            if first is None or first.kind not in ("sym", "str"):
                return ("unknown", f"dynamic dispatch {name}", [])
        if name in KNOWN_AUTHORIZERS or _is_known_authenticator(name):
            return ("unknown", f"receiver call {name} (may deny)", [])
        return ("ok", name, [])

    def _owner_cls(self, callee: MethodIR) -> str | None:
        if self.cls is not None:
            return self.cls
        return callee.owner if callee.owner in self.project.classes else None

    def _project_call(self, name: str, callees: list[MethodIR]) -> tuple[str, str, list[str]]:
        results = [classify_method(self.project, self._owner_cls(c), c, self.depth + 1,
                                   helpers=self.helpers if self.hmode else None) for c in callees]
        vs = {v for v, _ in results}
        if vs == {DENIES}:
            if any(is_weak(rs) for _, rs in results):
                return ("deny", f"call to {name} (project method denies, {_WEAK_CALL})", [])
            return ("deny", f"call to {name} (project method denies)", [])
        if vs == {NEVER}:
            return ("ok", name, [])
        reasons = [r for v, rs in results if v != NEVER for r in rs]
        what = f"call to {name} (project method is unknown or definitions disagree)"
        soft = not auth_like(name) and all(v == NEVER or (v == UNKNOWN and getattr(rs, "soft", False))
                                           for v, rs in results)
        return ("unknown", SoftReason(what) if soft else what, reasons)

    # -- prefix allowlist: only provably inert statements may precede a guard ----
    def _pure(self, e: Expr | None) -> bool:
        """A side-effect free read: literal, local, params/request/session/
        cookies read, or a PURE_METHODS call on a pure receiver. Receiver-less
        calls (predicates included) are never pure; const / global receivers
        never are."""
        if e is None:
            return True
        k = e.kind
        if k in ("int", "float", "str", "sym", "true", "false", "nil", "lvar", "ivar", "const", "self", "regex"):
            return True
        if k in ("array", "hash", "interp"):
            return all(self._pure(x) for x in e.args + e.parts + kw_exprs(e))
        if k != "call" or e.block is not None or e.block_pass is not None:
            return False
        n, r = e.name, e.receiver
        args_pure = all(self._pure(a) for a in e.args + kw_exprs(e))
        if r is None or r.kind == "self":
            if n in PURE_ROOTS and not e.args:
                return True
            if n.endswith(("_path", "_url")):
                return args_pure and self._helper_pure(n)
            if (USER_VALUE_RE.match(n) or SIGNED_IN_PRED_RE.match(n)) and not e.args:
                return self._identity_call_problem(n) is None
            return False
        if not args_pure:
            return False
        if n in _PURE_OPERATORS:
            return self._pure(r) and args_pure
        if r.kind == "call" and r.receiver is None and r.name == "session" and not r.args:
            return n in SESSION_READS and n not in ("user", "authenticated?")
        if r.kind == "call" and r.receiver is None and r.name == "cookies" and not r.args:
            return n in ("[]", "fetch", "key?", "signed", "encrypted")
        if r.kind == "call" and r.receiver is None and r.name == "request" and not r.args:
            return n in REQUEST_READS
        if r.kind == "call" and r.name in ("signed", "encrypted") and r.receiver is not None \
                and r.receiver.kind == "call" and r.receiver.name == "cookies" and r.receiver.receiver is None:
            return n in ("[]", "fetch", "key?")
        if r.kind == "call" and r.name == "session" and r.receiver is not None:
            return False  # request.session.* beyond the plain reads handled above
        if r.kind == "const":
            return False
        return n in PURE_METHODS and self._pure(r)

    def _is_logger_stmt(self, e: Expr) -> bool:
        if e.kind != "call" or e.block is not None:
            return False
        if not all(self._pure(a) for a in e.args + kw_exprs(e)):
            return False
        r = e.receiver
        if r is None:
            return e.name in ("puts", "p", "pp", "print")
        if e.name not in LOG_LEVELS:
            return False
        if r.kind == "call" and r.name == "logger" and r.receiver is None and not r.args:
            return True
        return r.kind == "call" and r.name == "logger" and not r.args and r.receiver is not None \
            and r.receiver.kind == "const" and r.receiver.value == "Rails"

    def _top_deny_call(self, e: Expr) -> Expr | None:
        while e.kind == "call" and e.name in _AND | _OR and e.receiver is not None:
            e = e.receiver
        if e.kind == "call" and self.effect(e)[0] == "deny":
            return e
        return None

    def _untrusted_stmt(self, s: Stmt) -> str | None:
        k = s.kind
        if k in ("assign", "opassign"):
            ts = s.target.args if s.target is not None and s.target.kind == "array" else [s.target]
            if any(t is None or t.kind != "lvar" for t in ts):
                return "assignment to a non-local target"
            return None if self._pure(s.expr) else "assignment from a non-pure expression"
        if k == "expr":
            e = s.expr
            if e is None or self._pure(e) or (e.kind == "call" and self._is_logger_stmt(e)):
                return None
            d = self._top_deny_call(e) if e.kind == "call" else None
            if d is not None and all(self._pure(a) for a in d.args + kw_exprs(d)):
                return self._untrusted_stmts(d.block.body) if d.block is not None else None
            return f"statement {e.name or e.kind} is not provably inert"
        if k in ("return", "next", "break"):
            if s.expr is None or self._pure(s.expr):
                return None
            d = self._top_deny_call(s.expr) if s.expr.kind == "call" else None
            return None if d is not None and all(self._pure(a) for a in d.args + kw_exprs(d)) \
                else "return value is not pure"
        if k == "if":
            if not self._pure(s.cond):
                return "condition is not pure"
            return self._untrusted_stmts(s.then) or self._untrusted_stmts(s.orelse)
        if k == "case":
            if not self._pure(s.expr):
                return "case subject is not pure"
            for c in s.then:
                if not all(self._pure(x) for x in (c.cond.args if c.cond is not None else [])):
                    return "case pattern is not pure"
                r = self._untrusted_stmts(c.then)
                if r:
                    return r
            return self._untrusted_stmts(s.orelse)
        if k == "begin":
            for part in (s.then, s.orelse, s.ensure):
                r = self._untrusted_stmts(part)
                if r:
                    return r
            for rc in s.rescues:
                r = self._untrusted_stmts(rc.body)
                if r:
                    return r
            return None
        if k == "loop":
            return "condition is not pure" if not self._pure(s.cond) else self._untrusted_stmts(s.then)
        return f"{k} is not provably inert"

    def _untrusted_stmts(self, stmts: list[Stmt]) -> str | None:
        for st in stmts:
            r = self._untrusted_stmt(st)
            if r:
                return f"line {st.line}: {r}"
        return None

    def taint_stmts(self, stmts: list[Stmt]) -> list[str]:
        out: list[str] = []
        for st in stmts:
            r = self._untrusted_stmt(st)
            if r:
                out.append(self.at(st.line, r))
        return out

    def _identity_defs(self, n: str) -> list[MethodIR]:
        if self.hmode and n in self.helpers:
            return [self.helpers[n]]
        defs = [c for c in [self.project.find_method(self.cls, n) if self.cls else None] if c is not None]
        if not defs and self.cls is None:
            defs = list(_index(self.project).defs.get(n, []))
        return defs

    def _has_devise(self) -> bool:
        v = self.project.cache.get("deny_devise")
        if v is None:
            v = any(re.search(r"^\s*(?:gem\s*\(?\s*['\"]devise['\"]|devise\s+\()", ln)
                    for n in ("Gemfile", "Gemfile.lock")
                    for ln in read_text_safe(self.project.root / n).splitlines())
            self.project.cache["deny_devise"] = v
        return v

    def _has_auth_gem(self) -> bool:
        v = self.project.cache.get("deny_auth_gem")
        if v is None:
            v = False
            for name, rx in (("Gemfile", _GEMFILE_RE), ("Gemfile.lock", _LOCK_SPEC_RE)):
                for ln in read_text_safe(self.project.root / name).splitlines():
                    if rx.match(ln):
                        v = True
            self.project.cache["deny_auth_gem"] = v
        return v

    # -- side-effect-free route helpers and identity methods ----------------
    def _helper_pure(self, n: str) -> bool:
        """A receiver-less *_path / *_url call. No project definition: a
        generated route helper. Otherwise pure only when its body is."""
        idx = _index(self.project)
        if self._tricky(n) or idx.wild:
            return False
        if self.hmode and n in self.helpers:
            return not self._helper_conflict(n) and self._body_pure(self.helpers[n])
        if self.hmode and n in idx.helper_names:
            return False
        callee = self.project.find_method(self.cls, n) if self.cls else None
        if callee is not None:
            return self._body_pure(callee)
        defs = idx.defs.get(n)
        if not defs:
            return True
        return self.cls is None and all(self._body_pure(d) for d in defs)

    def _body_pure(self, m: MethodIR) -> bool:
        if self._rec >= MAX_DEPTH or m.partial:
            return False
        if self._default_problem(m) is not None:
            return False        # a default that is neither a literal nor a pure read runs before the body
        self._rec += 1
        try:
            return self._untrusted_stmts(m.body) is None
        finally:
            self._rec -= 1

    def _identity_call_problem(self, n: str) -> str | None:
        """Why a receiver-less identity-named call cannot be trusted (or None)."""
        if self._tricky(n):
            return f"identity method {n} is redefined by alias / define_method / class_eval in the project"
        if self.hmode and n in self.helpers and self._helper_conflict(n):
            return f"helper {n} also defined as a method"
        if self.hmode and n in _index(self.project).helper_names and n not in self.helpers:
            return f"identity method {n} is defined in a helpers block that is not in scope here"
        defs = self._identity_defs(n)
        if not defs:
            if self._has_auth_gem():
                return None
            return f"identity method {n} not defined in the project and no known auth gem"
        for c in defs:
            p = self._identity_problem(c)
            if p:
                return p
        return None

    def _default_problem(self, owner) -> str | None:
        """Why a default value of a method / block is not inert (None when every default is a literal or a pure
        read). A default runs before the body, so a method with such a default is not provably side-effect free."""
        for name, e in getattr(owner, "defaults", {}).items():
            if not self._pure(e):
                return f"default value for parameter {name} (line {e.line}) that is not a literal or a pure read"
        return None

    def _lookup_arg_pure(self, e: Expr) -> bool:
        return all(self._pure(a) for a in e.args + kw_exprs(e))

    def _identity_stmts_bad(self, stmts: list[Stmt], loc: dict) -> str | None:
        """Identity bodies: prefix allowlist plus `@ivar ||= <lookup>`,
        `@ivar = <lookup>`, `return <lookup>` / `return nil`."""
        def val_ok(e: Expr | None) -> bool:
            return e is None or self._pure(e) or self._ret_ok(e, loc, frozenset())

        for s in stmts:
            k = s.kind
            bad: str | None = None
            if k in ("assign", "opassign"):
                t = s.target
                if t is None or t.kind not in ("ivar", "lvar"):
                    bad = "assignment to a non-local target"
                elif k == "opassign" and s.op != "||=":
                    bad = f"operator assignment {s.op}"
                elif not (self._ret_ok(s.expr, loc, frozenset()) or (t.kind == "lvar" and self._pure(s.expr))):
                    bad = "assignment of a non-lookup value"
            elif k in ("expr", "return"):
                if not val_ok(s.expr):
                    bad = "statement is not provably inert"
            elif k == "if":
                bad = None if val_ok(s.cond) else "condition is not pure"
                bad = bad or self._identity_stmts_bad(s.then, loc) or self._identity_stmts_bad(s.orelse, loc)
            elif k == "case":
                if not val_ok(s.expr):
                    bad = "case subject is not pure"
                for c in s.then:
                    if bad:
                        break
                    if not all(self._pure(x) for x in (c.cond.args if c.cond is not None else [])):
                        bad = "case pattern is not pure"
                    bad = bad or self._identity_stmts_bad(c.then, loc)
                bad = bad or self._identity_stmts_bad(s.orelse, loc)
            elif k == "begin":
                for part in [s.then, s.orelse, s.ensure] + [rc.body for rc in s.rescues]:
                    bad = bad or self._identity_stmts_bad(part, loc)
            else:
                bad = f"{k} is not allowed"
            if bad:
                return bad if bad.startswith("line ") else f"line {s.line}: {bad}"
        return None

    def _identity_problem(self, m: MethodIR) -> str | None:
        """None when `m` is a side-effect-free identity lookup, else the reason."""
        if self._rec >= MAX_DEPTH or m.partial:
            return f"identity method {m.name} cannot be fully analysed (partial or too deep)"
        dp = self._default_problem(m)
        if dp is not None:
            return f"identity method {m.name} has a {dp}"
        self._rec += 1
        try:
            exprs, assigns = _return_exprs(m)
            self._client_key = ""
            if not all(self._ret_ok(e, assigns, frozenset()) for e in exprs):
                if self._client_key:
                    return f"identity method {m.name} looks up the user by client-supplied {self._client_key}"
                return f"identity method {m.name} may return a non-nil default"
            bad = self._identity_stmts_bad(m.body, assigns)
            return f"identity method {m.name} has side effects ({bad})" if bad else None
        finally:
            self._rec -= 1

    def _trusted_value(self, e: Expr | None, loc: dict, depth: int = 0) -> bool:
        """A key the client cannot choose: session / signed or encrypted
        cookie / warden reads (possibly via a local or a PURE_METHODS call)."""
        if e is None or depth > 3:
            return False
        if e.kind == "lvar":
            rs = loc.get(str(e.value))
            return bool(rs) and all(self._trusted_value(r, loc, depth + 1) for r in rs)
        if e.kind != "call" or e.block is not None or e.safe_nav:
            return False
        if _is_store_read(e):
            return _trusted_store_read(e) and self._lookup_arg_pure(e)
        return e.name in PURE_METHODS and e.receiver is not None and self._lookup_arg_pure(e) \
            and self._trusted_value(e.receiver, loc, depth + 1)

    def _keys_trusted(self, e: Expr, loc: dict) -> bool:
        """Every key of a find_by / find / where lookup is server-held or a
        secret the client must know; password checks are authentication."""
        if e.name in _PASSWORD_LOOKUPS:
            return True
        pairs: list[tuple[str, Expr]] = list(e.kwargs.items())
        for a in e.args:
            if a.kind == "hash":
                pairs += list(a.kwargs.items())
            elif not self._trusted_value(a, loc):
                self._client_key = "positional argument"
                return False
        for k, v in pairs:
            if k.startswith("<"):   # non-literal key (expression, constant or splat): not a lookup
                self._client_key = "non-literal key"
                return False
            if k in SECRET_LOOKUP_KEYS or self._trusted_value(v, loc):
                continue
            self._client_key = str(k)
            return False
        return True

    def _ret_ok(self, e: Expr | None, loc: dict, seen: frozenset) -> bool:
        """e is a recognised lookup (nil when the user is absent), built only
        from side-effect-free sub-expressions."""
        if e is None:
            return True
        k = e.kind
        if k in ("nil", "false"):
            return True
        if k in ("ivar", "lvar"):
            v = str(e.value)
            if v in seen:
                return True
            if k == "lvar":
                rs = loc.get(v)
                return bool(rs) and all(self._ret_ok(r, loc, seen | {v}) for r in rs)
            allr = _index(self.project).ivar_assigns.get(v, [])
            if not allr:
                return False
            return all(self._ret_ok(r, _return_exprs(om)[1], seen | {v}) for r, om in allr)
        if k == "other" and e.value == "conditional" and len(e.args) == 3:
            cond = e.args[0]
            return (self._pure(cond) or self._ret_ok(cond, loc, seen)) \
                and self._ret_ok(e.args[1], loc, seen) and self._ret_ok(e.args[2], loc, seen)
        if k != "call" or e.safe_nav or e.block is not None or e.block_pass is not None:
            return False
        n = e.name
        if _is_store_read(e):
            if not _trusted_store_read(e):
                self._client_key = "plain cookies or a non-literal store key"
                return False
            return self._lookup_arg_pure(e)
        if n in _OR and e.receiver is not None:
            return self._ret_ok(e.receiver, loc, seen) and all(self._ret_ok(a, loc, seen) for a in e.args)
        if n in _AND and e.receiver is not None:
            return (self._pure(e.receiver) or self._ret_ok(e.receiver, loc, seen)) \
                and all(self._ret_ok(a, loc, seen) for a in e.args)
        if n in _LOOKUP_METHODS and e.receiver is not None and e.receiver.kind == "const":
            return self._lookup_arg_pure(e) and self._keys_trusted(e, loc)
        if n == "first" and e.receiver is not None and e.receiver.kind == "call" \
                and e.receiver.name == "where" and e.receiver.receiver is not None \
                and e.receiver.receiver.kind == "const" and e.receiver.block is None \
                and not e.args and self._lookup_arg_pure(e.receiver):
            return self._keys_trusted(e.receiver, loc)
        if n in _BOOL_WRAPPERS and e.receiver is not None and not e.args:
            return self._ret_ok(e.receiver, loc, seen)
        if e.receiver is None and (USER_VALUE_RE.match(n) or SIGNED_IN_PRED_RE.match(n)) and not e.args:
            return self._identity_call_problem(n) is None
        return False

    def _guard_unsafe(self, cond: Expr | None, line: int) -> str | None:
        if self.dirty:
            return self.at(line, f"absence guard not trusted: identity may change earlier ({self.dirty[0]})")
        for e in expr_tree(cond):
            if e.kind != "call" or e.receiver is not None:
                continue
            if not (USER_VALUE_RE.match(e.name) or SIGNED_IN_PRED_RE.match(e.name)):
                continue
            why = self._identity_call_problem(e.name)
            if why:
                return self.at(line, why)
        return None

    def absent_branch(self, s: Stmt) -> str | None:
        br = _absent_branch(s)
        if br is None:
            return None
        why = self._guard_unsafe(s.cond, s.line)
        if why:
            self.unknowns.append(why)
            return None
        return br

    # -- full scan: every deny / unknown construct anywhere ---------------------
    def _callee_defs(self, name: str) -> list[MethodIR]:
        defs = list(self._identity_defs(name))
        if self.cls:
            sm = self.project.find_method(self.cls, name, True)
            if sm is not None and sm not in defs:
                defs.append(sm)
        return defs

    @staticmethod
    def _self_rooted(r: Expr | None) -> bool:
        return r is None or r.kind == "self" or (r.kind == "call" and r.name == "class" and r.receiver is not None
                                                 and r.receiver.kind == "self")

    def _cond_hard(self, items, strict: bool = True) -> bool:
        """True when a condition (Expr, or plain text) is auth-like: its own text, every value stored into a
        variable it reads, the bodies of the project methods it follows (plain, `self.` / `self.class.`
        receivers, literal `send` / `try` / `method(:x)`), and any dynamic construct (instance_variable_get,
        eval, binding, a non-literal send / method / try ...). `strict` also makes a read of an ivar (or of a
        method parameter) that nothing in the method assigns hard.

        Hardness is computed once per run over a graph (see _build): the answer for a node never depends on the
        order of the queries."""
        key = None
        if len(items) == 1 and isinstance(items[0], Expr):
            key = (_obj_key(items[0]), strict)
            ent = self._memo.get(key)
            if ent is not None and ent[0] is items[0]:
                return ent[1]
        res = self._cond_hard_run(items, strict)
        if key is not None:
            self._memo[key] = (items[0], res)
        return res

    def _cond_hard_run(self, items, strict: bool) -> bool:
        edges: list = []
        for x in items:
            if x is None:
                continue
            if isinstance(x, str):
                if auth_like(x):
                    return True
                continue
            direct, es = self._scan(x, strict)
            if direct:
                return True
            edges.extend(es)
        self._build(edges)
        return any(k in self._hard for k in edges)

    def _scan(self, x: Expr, strict: bool, rec: frozenset | set | None = None) -> tuple[bool, list]:
        """(directly hard, nodes the expression reads) for one expression. `rec` is the set of local names the
        scope of `x` binds without a value to follow (the parameters of a method it belongs to); None means the
        scope of this run. A local that is read but was never recorded anywhere (not assigned, not a parameter, not
        bound by a form the engine records) is hard, whatever the mode: the safe answer does not depend on a list
        of the forms that bind names."""
        _Run.evals += 1
        if auth_like(expr_text(x)):
            return True, []
        edges: list = []
        for t in _reads(x):
            if t.kind == "other" and t.value == _UNRECORDED.value:
                return True, []             # a binding whose value could not be tied to anything
            if (t.kind == "gvar" and _MATCH_GLOBAL.match(str(t.value))) or (
                    t.kind == "call" and t.name == "last_match" and t.receiver is not None
                    and t.receiver.kind == "const" and str(t.receiver.value).lstrip(":") == "Regexp"):
                return True, []             # the last match: no value is recorded for it
            if t.kind in _VAR_KINDS or t.kind == "const":
                name = str(t.value)
                if self._assign_opaque:
                    return True, []         # some write was not understood: every variable is unknown
                if name in self._assigned:
                    edges.append(("v", name, strict))
                elif t.kind == "lvar" and name in self._params:
                    if strict:
                        return True, []     # a parameter nothing in the method assigns (lenient: its caller's value)
                elif t.kind == "lvar":
                    if name not in self._recorded and name not in (rec if rec is not None else ()):
                        return True, []     # bound somewhere, recorded nowhere
                elif strict and t.kind in ("ivar", "cvar", "gvar"):
                    return True, []
                elif t.kind == "const":
                    # not assigned here: every assignment of that name in the project (see _const_assignments)
                    edges.append(("c", name.rsplit("::", 1)[-1], strict))
                continue
            if t.kind != "call":
                continue
            n = t.name
            if n in _F4_NAMES:
                return True, []
            if n in _DISPATCH_FOLLOW:
                first = t.args[0] if t.args else None
                if first is not None and first.kind in ("sym", "str") and isinstance(first.value, str):
                    edges.append(("m", first.value, strict))
                elif not (n in ("try", "try!") and not t.args):
                    return True, []         # a non-literal send / method / try
            if self._self_rooted(t.receiver):
                if self._assign_opaque and not t.args and t.block is None:
                    return True, []         # it may be a variable written by a write that was not understood
                if not t.args and n in self._assigned:
                    edges.append(("v", n, strict))      # a real variable (`self.n = x` counts) ...
                edges.append(("m", n, strict))          # ... and, whatever it is, a method that may have that name
        return False, edges

    def _expand(self, key) -> tuple[bool, list]:
        kind, name, strict = key
        if kind == "c":
            consts, wild = _const_assignments(self.project)
            if wild:
                return True, []
            roots = list(consts.get(name, ())) + list(consts.get("*", ()))
            aliases = []
            scope = _bound_names(roots)
        elif kind == "v":
            if self._assign_opaque:
                return True, []
            roots = list(self._assigned.get(name, ()))
            aliases = [("v", b, strict) for b in self._alias.get(name, ())]
            scope = None
        else:
            aliases = []
            roots = []
            scope = set()
            for m in self._callee_defs(name):
                stmts = default_stmts(m) + m.body
                if m.partial or auth_like(stmts_text(stmts)):
                    return True, []
                got, opaque, _ = _assignments(stmts)
                if opaque:
                    return True, []         # a write in that method was not understood: its variables are unknown
                scope |= set(got) | {p.lstrip("*&").rstrip(":") for p in m.params if p}
                for st in walk_stmts(stmts):
                    roots.extend(r for r in (st.target, st.expr, st.cond) if r is not None)
        edges: list = []
        for x in roots:
            direct, es = self._scan(x, strict, scope)
            if direct:
                return True, []
            edges.extend(es)
        return False, list(dict.fromkeys(edges + aliases))

    def _build(self, keys) -> None:
        """Build every node reachable from `keys` once, then propagate hardness backwards along the edges
        (cycles included)."""
        stack = [k for k in keys if k not in self._g_edges]
        new: list = []
        while stack:
            k = stack.pop()
            if k in self._g_edges:
                continue
            direct, es = self._expand(k)
            self._g_edges[k], self._g_direct[k] = es, direct
            new.append(k)
            for e in es:
                self._g_rev.setdefault(e, []).append(k)
                if e not in self._g_edges:
                    stack.append(e)
        queue = [k for k in new if self._g_direct[k] or any(e in self._hard for e in self._g_edges[k])]
        while queue:
            k = queue.pop()
            if k in self._hard:
                continue
            self._hard.add(k)
            queue.extend(r for r in self._g_rev.get(k, ()) if r not in self._hard)

    def _body_hard(self, stmts: list[Stmt], bound=()) -> bool:
        """The statements read leniently from outside, strictly inside: an ivar they read that they never assign
        is hard (option lambdas and predicates, which have no caller-side assignments to look at). `bound` are the
        parameters their caller supplies (the controller handed to an option lambda): recorded, with no value."""
        sub = _Run(self.project, self.cls, 0, self.file)
        sub._assigned, sub._assign_opaque, sub._alias = _assignments(stmts)
        sub._recorded = set(bound)
        roots = [r for st in walk_stmts(stmts) for r in (st.target, st.expr, st.cond) if r is not None]
        return sub._cond_hard(roots, strict=True)

    def _stmts_hard(self, stmts: list[Stmt]) -> bool:
        roots = [r for st in walk_stmts(stmts) for r in (st.target, st.expr, st.cond) if r is not None]
        return self._cond_hard(roots)

    def _owner_expr(self, e: Expr) -> Expr:
        """`e` without its block (the call that owns the block), built once and kept for the run."""
        ent = self._owner_exprs.get(_obj_key(e))
        if ent is None or ent[0] is not e:
            ent = self._owner_exprs[_obj_key(e)] = (e, replace(e, block=None))
        return ent[1]

    def _exit_conds(self, s: Stmt) -> tuple[bool, list]:
        """(s may leave the method early, the conditions that lead to such an exit)."""
        if s.kind in _EXIT_KINDS:
            return True, [s.expr] if s.expr is not None else []
        exits, conds = False, []
        if _expr_exits(s.target) or _expr_exits(s.expr) or _expr_exits(s.cond):
            exits = True
            conds += [x for x in (s.target, s.expr, s.cond) if x is not None]
        child = False
        for part in [s.then, s.orelse, s.ensure] + [r.body for r in s.rescues]:
            for st in part:
                ex, c = self._exit_conds(st)
                if ex:
                    child = True
                    conds += c
        if child:
            exits = True
            conds += [x for x in (s.cond, s.expr, s.target) if x is not None]
            conds += [" ".join([*r.classes, r.var or ""]) for r in s.rescues]
        return exits, conds

    def _stmts_exit_hard(self, stmts: list[Stmt]) -> bool:
        for st in stmts:
            ex, conds = self._exit_conds(st)
            if ex and self._cond_hard(conds):
                return True
        return False

    def scan_stmts(self, stmts: list[Stmt], enc: bool = False) -> None:
        for s in stmts:
            self.scan_stmt(s, enc)
            if not self.exit_hard:
                ex, conds = self._exit_conds(s)
                if ex and self._cond_hard(conds):
                    self.exit_hard = True

    def scan_stmt(self, s: Stmt, enc: bool = False) -> None:
        for e in (s.target, s.expr, s.cond):
            self.scan_expr(e, enc)
        inner = enc
        if not inner:
            if s.kind == "if":
                inner = self._cond_hard([s.cond])
            elif s.kind == "case":
                inner = self._cond_hard([s.expr] + [c.cond for c in s.then])
            elif s.kind == "loop":
                inner = self._cond_hard([s.cond, s.target]) or self._stmts_exit_hard(s.then)
            elif s.kind == "begin" and s.rescues:
                inner = self._cond_hard([" ".join([*r.classes, r.var or ""]) for r in s.rescues])
        after = inner
        if s.kind == "begin" and not after and (s.rescues or s.orelse or s.ensure):
            after = self._stmts_hard(s.then)        # the begin body encloses its rescue / else / ensure bodies
        self.scan_stmts(s.then, inner)
        self.scan_stmts(s.orelse, after)
        self.scan_stmts(s.ensure, after)
        for r in s.rescues:
            self.scan_stmts(r.body, after)

    def scan_expr(self, e: Expr | None, enc: bool = False) -> None:
        if e is None:
            return
        if e.kind == "call":
            kind, what, extra = self.effect(e)
            if kind == "deny":
                self.denies.append(self.at(e.line, f"conditional deny: {what}"))
            elif kind == "unknown":
                soft = (isinstance(what, SoftReason) and not enc and not self.exit_hard
                        and all(isinstance(x, SoftReason) for x in extra))
                where = self.at(e.line, what)       # a formatted reason is plain: re-wrap where softness holds
                self.unknowns.append(SoftReason(where) if soft else where)
                self.unknowns.extend(extra)
        elif e.kind == "other" and e.value == "super":
            self.unknowns.append(self.at(e.line, "super call"))
        self.scan_expr(e.receiver, enc)
        self.scan_expr(e.block_pass, enc)
        if e.kind == "call" and e.name in _AND | _OR and e.receiver is not None:
            arg_enc = enc or self._cond_hard([e.receiver])
            for x in e.args + e.parts + kw_exprs(e):
                self.scan_expr(x, arg_enc)
        elif e.kind == "other":
            # Every child of an "other" node (if / unless / case / while / begin-rescue / modifier used as a value,
            # parentheses, a ternary, a node type not seen before) encloses the node's other children.
            kids = e.args + e.parts + kw_exprs(e)
            hard = [self._cond_hard([k]) for k in kids] if len(kids) > 1 else [False] * len(kids)
            for i, k in enumerate(kids):
                self.scan_expr(k, enc or any(h for j, h in enumerate(hard) if j != i))
        else:
            for x in e.args + e.parts + kw_exprs(e):
                self.scan_expr(x, enc)
        if e.block is not None:
            # the call that owns a block (receiver, name, arguments, and every call around it) encloses the body
            self.scan_stmts(e.block.body, enc or self._cond_hard([self._owner_expr(e)]))

    # -- path analysis ------------------------------------------------------
    def top_deny(self, e: Expr | None) -> bool:
        """e is evaluated and certainly denies (its first operand does)."""
        if e is None or e.kind != "call":
            return False
        if e.name in _AND | _OR and e.receiver is not None:
            return self.top_deny(e.receiver)
        kind, what, _ = self.effect(e)
        if kind == "deny":
            self.flow_reasons.append(self.at(e.line, what))
            if what in _WEAK_DENIES or _WEAK_CALL in what:
                self.weak.append(what)
            return True
        return False

    def guard_expr(self, e: Expr | None) -> bool:
        """`current_user or deny` / `absent and deny`: denies on the absent path."""
        if e is None or e.kind != "call" or e.receiver is None or len(e.args) != 1:
            return False
        verdict = tri(e.receiver)
        if (e.name in _OR and verdict == "present") or (e.name in _AND and verdict == "absent"):
            why = self._guard_unsafe(e.receiver, e.line)
            if why:
                self.unknowns.append(why)
                return False
            mark = len(self.weak)
            hit = self.top_deny(e.args[0])
            if hit:
                del self.weak[mark:]    # the denial is tied to the identity test written here
            return hit
        return False

    def seq(self, stmts: list[Stmt]) -> set[str]:
        out: set[str] = set()
        for s in stmts:
            o = self.stmt(s)
            self.dirty.extend(self.taint_stmts([s]))
            out |= o - {_THROUGH}
            if _THROUGH not in o:
                return out
        out.add(_THROUGH)
        return out

    def stmt(self, s: Stmt) -> set[str]:
        k = s.kind
        if k in ("expr", "assign", "opassign"):
            if self.top_deny(s.expr) or self.guard_expr(s.expr):
                o = {_DENY}
            else:
                o = {_THROUGH}
            if _DENY not in o and (_expr_exits(s.expr) or _expr_exits(s.target)):
                o.add(_EXIT)  # a deny evaluated first still wins (`deny and return`)
            return o
        if k == "return":
            return {_DENY} if self.top_deny(s.expr) else {_EXIT}
        if k in ("next", "break"):
            return {_EXIT}
        if k == "yield":
            return {_THROUGH} | ({_EXIT} if _expr_exits(s.expr) else set())
        if k == "if":
            br = self.absent_branch(s)
            if s.cond is not None:
                self.dirty.extend(self.taint_stmts([Stmt("expr", s.line, expr=s.cond)]))
            m0 = len(self.weak)
            then_o = self.seq(s.then)
            m1 = len(self.weak)
            else_o = self.seq(s.orelse)
            if br is not None:
                abs_o, pres_o = (then_o, else_o) if br == "then" else (else_o, then_o)
                a0, a1 = (m0, m1) if br == "then" else (m1, len(self.weak))
                p0, p1 = (m1, len(self.weak)) if br == "then" else (m0, m1)
                tied = abs_o == {_DENY} and pres_o != {_DENY}
                drop = set(range(p0, p1)) | (set(range(a0, a1)) if tied else set())
                self.weak = [w for i, w in enumerate(self.weak) if i not in drop]
            o = then_o if br == "then" else else_o if br == "else" else then_o | else_o
            if _expr_exits(s.cond):
                o = o | {_EXIT}
            return o
        if k == "case":
            o: set[str] = set()
            for clause in s.then:
                o |= self.seq(clause.then)
            o |= self.seq(s.orelse) if s.orelse else {_THROUGH}
            if _expr_exits(s.expr) or any(_expr_exits(c.cond) for c in s.then):
                o.add(_EXIT)
            return o
        if k == "loop":
            o = {_THROUGH}
            if _stmts_exit(s.then) or _expr_exits(s.cond):
                o.add(_EXIT)
            return o
        if k == "begin":
            if s.rescues or s.orelse:
                o = {_THROUGH}
                if _stmt_exits(s):
                    o.add(_EXIT)
                return o
            o = self.seq(s.then)
            if s.ensure and _stmts_exit(s.ensure):
                o = o | {_EXIT}
            return o
        return {_THROUGH, _EXIT}  # unknown statement kind: stay conservative

    def verdict(self, stmts: list[Stmt]) -> tuple[str, list[str]]:
        self._assigned, self._assign_opaque, self._alias = _assignments(self._defaults + stmts)
        outcome = self.seq(stmts)
        self.scan_stmts(stmts)
        self.scan_stmts(self._defaults)     # defaults are only scanned: they never decide the path outcome
        if outcome == {_DENY}:
            seen: list[str] = []
            for r in self.flow_reasons:
                if r not in seen:
                    seen.append(r)
            out = Reasons(seen)
            out.weak = len(self.weak)
            return DENIES, out
        if self.denies or self.unknowns:
            out = Reasons(list(self.denies) + list(self.unknowns))
            out.weak = 1        # as a plain list was: never trusted as an authenticator
            # soft only with no deny anywhere and every unknown reason typed SoftReason
            out.soft = not self.denies and all(isinstance(u, SoftReason) for u in self.unknowns)
            return UNKNOWN, out
        return NEVER, []


def default_problem(project: RubyProject, cls: str | None, owner, helpers: dict[str, MethodIR] | None = None) -> str | None:
    """Why a default value of an action method or route block is not inert (None when there is none): anything but
    a literal or a pure read. Such a default runs before the body, so a guard in the body is not trusted and
    a route that would otherwise be `unprotected` is `unknown`. It never adds an authenticator."""
    return _Run(project, cls, 0, getattr(owner, "file", "") or "<block>", helpers)._default_problem(owner)


def exprs_hard(project: RubyProject, cls: str | None, exprs, names=()) -> bool:
    """True when macro arguments / options (Exprs) or the project methods named in them are auth-like or use a
    dynamic construct. Used for callback declarations, which have no method body to take assignments from: the
    arguments are read leniently, but a literal lambda option and each named project predicate are read like a
    method body, so an ivar they read without assigning it is hard."""
    run = _Run(project, cls, 0, "<args>")
    exprs = list(exprs)
    # the locals the arguments' own blocks and lambdas bind: their parameters come from the framework (the
    # controller), their assignments are followed
    blocks = [t.block for x in exprs for t in _reads(x) if t.block is not None]
    run._assigned, run._assign_opaque, run._alias = _assignments([st for b in blocks for st in default_stmts(b) + b.body])
    run._recorded = {p for b in blocks for p in _plain_params(b)}
    if run._cond_hard(exprs, strict=False):
        return True
    for x in exprs:
        for t in _reads(x):
            lam = t.kind == "lambda" or (t.kind == "call" and t.name in ("lambda", "proc") and t.receiver is None)
            if lam and t.block is not None and run._body_hard(default_stmts(t.block) + t.block.body,
                                                              _plain_params(t.block)):
                return True
    for n in names:
        for m in run._callee_defs(n):
            stmts = default_stmts(m) + m.body
            if m.partial or auth_like(stmts_text(stmts)) or run._body_hard(stmts, [p.lstrip("*&").rstrip(":")
                                                                                   for p in m.params if p]):
                return True
    return False


def _default_file(project: RubyProject, cls: str | None) -> str:
    info = project.classes.get(cls) if cls else None
    if info is not None and info.defs:
        return info.defs[0].file
    return "<block>"


def _context_unknown(project: RubyProject, cls: str | None, file: str, line: int) -> list[str] | None:
    """Reasons when the class context makes any verdict unreliable."""
    if cls is None:
        return None
    for a in project.ancestors(cls):
        info = project.classes.get(a)
        if info is not None and info.partial:
            return [f"{file}:{line} class {a} is partial (syntax error): methods may be missing"]
    if project.is_dynamic(cls):
        return [f"{file}:{line} class {cls} is dynamic (method_missing / define_method)"]
    return None


def classify_method(project: RubyProject, cls: str | None, method: MethodIR,
                    depth: int = 0, helpers: dict[str, MethodIR] | None = None) -> tuple[str, list[str]]:
    f = method.file
    if depth > MAX_DEPTH:
        return UNKNOWN, [f"{f}:{method.line} recursion cap ({MAX_DEPTH}) reached in {method.name}"]
    if method.partial:
        return UNKNOWN, [f"{f}:{method.line} partial method {method.name} (syntax error)"]
    ctx = _context_unknown(project, cls, f, method.line)
    if ctx is not None:
        return UNKNOWN, ctx
    return _Run(project, cls, depth, f, helpers, method.params, method.defaults).verdict(method.body)


def classify_block(project: RubyProject, cls: str | None, block: Block | list[Stmt],
                   depth: int = 0, file: str = "",
                   helpers: dict[str, MethodIR] | None = None) -> tuple[str, list[str]]:
    stmts = block.body if isinstance(block, Block) else block
    f = file or _default_file(project, cls)
    line = block.line if isinstance(block, Block) else (stmts[0].line if stmts else 0)
    if depth > MAX_DEPTH:
        return UNKNOWN, [f"{f}:{line} recursion cap ({MAX_DEPTH}) reached"]
    ctx = _context_unknown(project, cls, f, line)
    if ctx is not None:
        return UNKNOWN, ctx
    return _Run(project, cls, depth, f, helpers, block.params if isinstance(block, Block) else None,
                block.defaults if isinstance(block, Block) else None).verdict(stmts)

