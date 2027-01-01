"""The checks that make a value safe: `Frame.guard` for `taint.py`.

Only narrow forms count: a fixed list, a pattern anchored with `\\A ... \\z` over a harmless class, a whole host, an
expanded path under a base that ends in `/`, a conversion that must pass, and a project method made of these. Each
cleans only the tested variable and only for the sinks it is complete for. Anything else is left to the evaluator,
which keeps the hit and lowers it to REVIEW."""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from languages.ruby.engine.ir import Expr, MethodIR, Stmt
from languages.ruby.engine.solver_resolve import get_resolver
from languages.ruby.engine.taint import _VARS, Env, Frame, live, mentioned, root_var, text
from languages.ruby.engine.taint_tables import CLEAN_METHODS, MUTATORS, SINK_KINDS
from languages.ruby.engine.taint_values import CLEAN

ALL = frozenset({"*"})
PATTERN_KINDS = frozenset(SINK_KINDS) - {"code", "template"}
HOST_KINDS = frozenset({"redirect", "ssrf"})
PATH_KINDS = frozenset({"path"})
MAX_CALLEES = 2             # checks in methods called by a check's method
_CONVERSIONS = frozenset({"Integer", "Float", "BigDecimal"})
_RAISES = frozenset({"raise", "fail", "abort", "halt", "error!", "throw"})
_LOGGING = frozenset("puts print p warn info debug error fatal log".split())

_ITEM = r"(?:a-z|A-Z|0-9|[A-Za-z0-9_]|\\[wd_\-])"
_PATTERN = re.compile(r"\\A(?:\\[wd]|\[-?" + _ITEM + r"*-?\])(?:\+|\{\d+(?:,\d*)?\})\\z")


@dataclass(frozen=True)
class GuardEffect:
    target: str                     # a variable, or `params[:key]`
    kinds: frozenset                # sink kinds it is now safe for; "*" = all
    leaves: frozenset = frozenset()     # ids of the expressions that tested it


def _both(a: dict, b: dict) -> dict:
    """What holds when `a` and `b` both do."""
    out = dict(a)
    for name, g in b.items():
        old = out.get(name)
        if old is not None:
            kinds = ALL if "*" in old.kinds | g.kinds else old.kinds | g.kinds
            g = GuardEffect(name, kinds, old.leaves | g.leaves)
        out[name] = g
    return out


def _either(a: dict, b: dict) -> dict:
    """What holds when at least one of `a` and `b` does."""
    out = {}
    for name, g in a.items():
        other = b.get(name)
        if other is None:
            continue
        kinds = other.kinds if "*" in g.kinds else g.kinds if "*" in other.kinds else g.kinds & other.kinds
        if kinds:
            out[name] = GuardEffect(name, kinds, g.leaves | other.leaves)
    return out


# -- what is tested ------------------------------------------------------------------------------------------------------

def _target(e: Expr | None) -> str | None:
    """The name a check of `e` is about: a variable, or one key of `params` as `taint_calls` names its origin."""
    if e is None:
        return None
    if e.kind in _VARS:
        return str(e.value)
    r = e.receiver if e.kind == "call" else None
    if e.kind == "call" and e.name == "[]" and r is not None and r.kind == "call" and r.name == "params" \
            and r.receiver is None and len(e.args) == 1 and e.args[0].kind in ("str", "sym") \
            and isinstance(e.args[0].value, str):
        key = e.args[0]
        name = ":" + key.value if key.kind == "sym" else f'"{key.value}"'
        return f"{text(r)}[{name}]"
    return None


def _one(e: Expr, leaf: Expr, kinds: frozenset) -> dict:
    name = _target(e)
    return {name: GuardEffect(name, kinds, frozenset({id(leaf)}))} if name else {}


# -- constants -------------------------------------------------------------------------------------------------------

def _constants(project) -> dict:
    """{last name: ([(full name, value)], changed in place)} over the whole project, built once."""
    found = project.cache.get("rb_constants")
    if found is not None:
        return found
    defs: dict = {}
    changed: set = set()

    def walk(owner: str, stmts: list) -> None:
        stack = list(stmts)
        while stack:
            x = stack.pop()
            if isinstance(x, Stmt):
                t = x.target
                if t is not None and x.kind in ("assign", "opassign"):
                    for one in (t.args if t.kind == "array" else [t]):
                        if one.kind == "const":
                            written = str(one.value).lstrip(":")
                            full = f"{owner}::{written}" if owner else written
                            value = x.expr if x.kind == "assign" and one is t else None
                            defs.setdefault(written.rsplit("::", 1)[-1], []).append((full, value))
                        elif one.kind == "call" and one.receiver is not None and one.receiver.kind == "const":
                            changed.add(str(one.receiver.value).rsplit("::", 1)[-1])
                stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
                stack += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
                continue
            r = x.receiver
            if x.kind == "call" and r is not None and r.kind == "const" and (
                    x.name in MUTATORS or x.name.endswith("!") or x.name in ("delete", "clear", "delete_if", "add")):
                changed.add(str(r.value).rsplit("::", 1)[-1])
            stack += [y for y in (r, x.block_pass, *x.args, *x.parts, *x.dyn_keys, *x.kwargs.values()) if y is not None]
            stack += x.block.body if x.block is not None else []

    for rel in sorted(project.files):
        f = project.files[rel]
        walk("", f.top)
        for m in f.top_methods:
            walk("", m.body)
        for c in f.classes:
            walk(c.name, c.body + c.concern_included)
            for m in c.methods + c.concern_class_methods:
                walk(c.name, m.body)
    project.cache["rb_constants"] = (defs, changed)
    return defs, changed


def _constant(frame: Frame, name: str) -> Expr | None:
    """The value of a constant defined exactly once in the project and never changed in place."""
    written = name.lstrip(":")
    last = written.rsplit("::", 1)[-1]
    defs, changed = _constants(frame.project)
    found = defs.get(last, [])
    if len(found) != 1 or last in changed:
        return None
    full, value = found[0]
    if not (full == written or full.endswith("::" + written) or written.endswith("::" + full)):
        return None
    while value is not None and value.kind == "call" and value.name == "freeze" and not value.args:
        value = value.receiver
    return value


def _literal(e: Expr) -> bool:
    return e.kind in ("str", "sym", "int", "float")


def _fixed(frame: Frame, e: Expr | None, depth: int = 0) -> bool:
    """A list, set or hash that holds literals only."""
    if e is None or depth > 4:
        return False
    if e.kind == "array":
        return all(_literal(a) for a in e.args)
    if e.kind == "hash":
        return not e.dyn_keys and not e.args and not any(k.startswith(("<", "*")) for k in e.kwargs)
    if e.kind == "const":
        return _fixed(frame, _constant(frame, str(e.value)), depth + 1)
    if e.kind != "call" or e.receiver is None:
        return False
    if e.name in ("freeze", "to_set") and not e.args:
        return _fixed(frame, e.receiver, depth + 1)
    if e.receiver.kind == "const" and str(e.receiver.value).lstrip(":") == "Set" and e.name in ("new", "[]") \
            and e.block is None:
        if e.name == "[]":
            return all(_literal(a) for a in e.args)
        return len(e.args) == 1 and _fixed(frame, e.args[0], depth + 1)
    return False


def _pattern(frame: Frame, e: Expr) -> bool:
    """`\\A<class><quantifier>\\z`, without options, over letters, digits, `_` and `-`."""
    if e.kind == "const":
        e = _constant(frame, str(e.value)) or e
    return e.kind == "regex" and not e.name and isinstance(e.value, str) and bool(_PATTERN.fullmatch(e.value))


def _host_of(e: Expr) -> Expr | None:
    """`x` of `URI.parse(x).host` / `URI(x).host`."""
    r = e.receiver
    if not (e.kind == "call" and e.name == "host" and not e.args and r is not None and r.kind == "call"
            and len(r.args) == 1):
        return None
    const = str(r.receiver.value).lstrip(":") if r.receiver is not None and r.receiver.kind == "const" else None
    if r.name == "URI" and r.receiver is None or r.name == "parse" and const in ("URI", "Addressable::URI"):
        return r.args[0]
    return None


def _untainted(e: Expr, env: Env) -> bool:
    if e.kind in ("str", "const"):
        return True
    if e.kind in _VARS:
        v = env.get(str(e.value))
        return v is not None and not live(v)
    if e.kind == "interp":
        return all(_untainted(p, env) for p in e.parts)
    if e.kind != "call" or e.receiver is None:
        return False
    if e.name == "root" and e.receiver.kind == "const" and str(e.receiver.value).lstrip(":") == "Rails":
        return True
    return e.name in ("to_s", "join", "freeze") and all(a.kind == "str" for a in e.args) \
        and _untainted(e.receiver, env)


def _base(frame: Frame, env: Env, e: Expr | None, depth: int = 0) -> bool:
    """A base directory that is no input and ends in a separator."""
    def slash(x: Expr) -> bool:
        return x.kind == "str" and str(x.value).endswith("/")

    if e is None or depth > 4:
        return False
    if e.kind == "str":
        return slash(e) and bool(str(e.value).strip("/"))
    if e.kind == "interp":
        return len(e.parts) > 1 and slash(e.parts[-1]) and all(_untainted(p, env) for p in e.parts)
    if e.kind == "const":
        return _base(frame, env, _constant(frame, str(e.value)), depth + 1)
    if e.kind == "call" and e.name == "+" and e.receiver is not None and len(e.args) == 1:
        tail = e.args[0]
        separator = tail.kind == "const" and str(tail.value) in ("File::SEPARATOR", "File::Separator")
        return (slash(tail) or separator) and _untainted(e.receiver, env)
    return False


# -- conditions ------------------------------------------------------------------------------------------------------

class _Reader:
    def __init__(self, frame: Frame, env: Env, seen: tuple = ()):
        self.frame, self.env, self.seen = frame, env, seen

    def read(self, e: Expr | None, depth: int = 0) -> tuple[dict, dict]:
        """(effects when `e` is truthy, when it is not)."""
        if e is None or e.kind != "call" or depth > 20:
            return {}, {}
        name, r = e.name, e.receiver
        if name in ("&&", "and", "||", "or") and r is not None and len(e.args) == 1:
            (a, b), (c, d) = self.read(r, depth + 1), self.read(e.args[0], depth + 1)
            return (_both(a, c), _either(b, d)) if name in ("&&", "and") else (_either(a, c), _both(b, d))
        if name in ("!", "not"):
            inner = r if r is not None else e.args[0] if len(e.args) == 1 else None
            true, false = self.read(inner, depth + 1)
            return false, true
        always = self.always(e)
        true, false = self.test(e)
        return _both(always, true), _both(always, false)

    def test(self, e: Expr) -> tuple[dict, dict]:
        name, r, args = e.name, e.receiver, e.args
        frame = self.frame
        if e.block is not None:
            return {}, {}
        if name in _CONVERSIONS and r is None and args and "exception" in e.kwargs and not self.redefined(name):
            return _one(args[0], e, ALL), {}
        if r is not None and name == "===" and r.kind == "array" and r.value == "when":
            return self.when(e, r.args, args[0]), {}
        if r is None or len(args) != 1:
            return self.callee_truthy(e), {}
        arg = args[0]
        if name in ("==", "!=", "eql?"):
            found = {}
            for value, other in ((r, arg), (arg, r)):
                host = _host_of(value)
                if host is not None and other.kind == "str":
                    found = _one(host, e, HOST_KINDS)
                elif _literal(other):
                    found = found or _one(value, e, ALL)
            return ({}, found) if name == "!=" else (found, {})
        if name in ("include?", "member?", "key?", "has_key?", "in?"):
            value, values = (r, arg) if name == "in?" else (arg, r)
            if _fixed(frame, values):
                host = _host_of(value)
                return (_one(host, e, HOST_KINDS) if host is not None else _one(value, e, ALL)), {}
        if name in ("match?", "match", "=~", "===", "!~"):
            found = {}
            if _pattern(frame, arg) and name != "===":
                found = _one(r, e, PATTERN_KINDS)
            elif _pattern(frame, r) and name != "!~":
                found = _one(arg, e, PATTERN_KINDS)
            return ({}, found) if name == "!~" else (found, {})
        if name == "start_with?" and r.kind in _VARS:
            held = self.env.get(str(r.value))
            if held is not None and held.tag == "expanded" and _base(frame, self.env, arg):
                return _one(r, e, PATH_KINDS), {}
            return {}, {}
        return self.callee_truthy(e), {}

    def when(self, e: Expr, patterns: list, subject: Expr) -> dict:
        """`case subject when a, b`; without a subject each pattern is a condition."""
        out: dict | None = None
        for p in patterns:
            if subject.kind == "nil":
                found = self.read(p)[0]
            elif _literal(p):
                found = _one(subject, e, ALL)
            elif p.kind == "other" and p.value == "splat" and p.args and _fixed(self.frame, p.args[0]):
                found = _one(subject, e, ALL)
            elif _pattern(self.frame, p):
                found = _one(subject, e, PATTERN_KINDS)
            else:
                found = {}
            out = found if out is None else _either(out, found)
        return out or {}

    def always(self, e: Expr) -> dict:
        """What holds whenever the call `e` returns at all."""
        if e.kind != "call" or e.safe_nav:
            return {}
        if e.name in _CONVERSIONS and (e.receiver is None or text(e.receiver) == "Kernel"):
            if e.args and "exception" not in e.kwargs and not self.redefined(e.name):
                return _one(e.args[0], e, ALL)
            return {}
        return self.callee(e)[0]

    def redefined(self, name: str) -> bool:
        return bool(get_resolver(self.frame.project).by_name(name))

    # -- a check in a project method -------------------------------------------------------------------------------------
    def callee_truthy(self, e: Expr) -> dict:
        return self.callee(e)[1]

    def callee(self, e: Expr) -> tuple[dict, dict]:
        """(what holds when the called method returns, what holds when it returns something truthy)."""
        r, frame = e.receiver, self.frame
        if r is not None and r.kind not in ("self", "const") or len(self.seen) >= MAX_CALLEES or e.block is not None:
            return {}, {}
        found = get_resolver(frame.project).resolve(frame, e, CLEAN)
        if found is None or not found.certain or len(found.targets) != 1:
            return {}, {}
        method, cls, singleton = found.targets[0]
        key = (method.file, method.line, method.name)
        if method.partial or key in self.seen:
            return {}, {}
        given = _arguments(method, e)
        if not given:
            return {}, {}
        inner = _Reader(replace(frame, cls=cls, singleton=singleton, file=method.file), Env(), (*self.seen, key))
        always, truthy = inner.method(method)
        changed = _changed(method)
        # the call accounts for what it tests only when every argument that may be input is one it checks
        checked = {p for p, g in _both(always, truthy).items() if "*" in g.kinds} - changed
        whole = all(p in checked or a.kind == "const" or _literal(a) for p, a in given.items()) \
            and len(given) == len(e.args) + len(e.kwargs)

        def outward(table: dict) -> dict:
            out: dict = {}
            for param, g in table.items():
                name = _target(given.get(param)) if param not in changed else None
                if name:
                    out = _both(out, {name: GuardEffect(name, g.kinds, frozenset({id(e)} if whole else ()))})
            return out

        return outward(always), outward(truthy)

    def method(self, m: MethodIR) -> tuple[dict, dict]:
        always: dict = {}
        for s in m.body:
            if _leaves(s):      # from here on the method may return without having run the rest
                break
            always = _both(always, self.statement(s))
        return always, self.predicate(m.body)

    def statement(self, s: Stmt) -> dict:
        """What holds once `s` has run through."""
        if s.kind == "if":
            true, false = self.read(s.cond)
            if s.negated:
                true, false = false, true
            then, other = _raises(s.then), _raises(s.orelse)
            return false if then and not other else true if other and not then else {}
        if s.kind == "case" and _raises(s.orelse):
            out: dict | None = None
            for clause in s.then:
                found = {} if clause.cond is None else self.when(clause.cond, clause.cond.args,
                                                                 s.expr or Expr("nil", s.line))
                out = found if out is None else _either(out, found)
            return out or {}
        if s.kind not in ("expr", "assign") or s.expr is None:
            return {}
        e = s.expr
        if e.kind == "call" and e.name in ("||", "or", "&&", "and") and e.receiver is not None and len(e.args) == 1:
            if _raises_expr(e.args[0]):
                true, false = self.read(e.receiver)
                return true if e.name in ("||", "or") else false
            return {}
        return self.always(e)

    def predicate(self, body: list) -> dict:
        """What a truthy result proves, for a method that is one test, after any number of `return false unless`."""
        if not body or body[-1].kind not in ("expr", "return") or body[-1].expr is None:
            return {}
        out: dict = {}
        for s in body[:-1]:
            if s.kind != "if" or s.orelse or len(s.then) != 1 or s.then[0].kind != "return" \
                    or s.then[0].expr is not None and s.then[0].expr.kind not in ("false", "nil"):
                return {}
            true, false = self.read(s.cond)
            out = _both(out, true if s.negated else false)
        return _both(out, self.read(body[-1].expr)[0])


def _raises_expr(e: Expr | None) -> bool:
    return e is not None and e.kind == "call" and e.receiver is None and e.name in _RAISES


def _raises(stmts: list) -> bool:
    return any(s.kind == "expr" and _raises_expr(s.expr) for s in stmts)


def _leaves(s: Stmt) -> bool:
    """`s` may end the method normally."""
    stack: list = [s]
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            if x.kind == "return":
                return True
            stack += [y for y in (x.expr, x.cond) if y is not None]
            stack += [*x.then, *x.orelse, *x.ensure, *(y for r in x.rescues for y in r.body)]
            continue
        if x.kind == "other" and x.value == "return":
            return True
        stack += [y for y in (x.receiver, *x.args, *x.parts) if y is not None]
        stack += x.block.body if x.block is not None else []
    return False


def _changed(m: MethodIR) -> set:
    """Parameters the method assigns or changes in place: a check of them says nothing about the argument."""
    out: set = set()
    stack: list = list(m.body)
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            if x.target is not None and x.kind in ("assign", "opassign"):
                for t in (x.target.args if x.target.kind == "array" else [x.target]):
                    out.add(root_var(t))
            stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
            stack += [*x.then, *x.orelse, *x.ensure, *(y for r in x.rescues for y in r.body)]
            continue
        if x.kind == "call" and x.receiver is not None and (x.name in MUTATORS or x.name.endswith("!")):
            out.add(root_var(x.receiver))
        stack += [y for y in (x.receiver, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        stack += x.block.body if x.block is not None else []
    return out


def _arguments(method: MethodIR, e: Expr) -> dict:
    """{parameter: the expression passed}, for the plain positional and keyword cases."""
    if any(a.kind == "other" and a.value in ("splat", "hash_splat") for a in e.args):
        return {}
    out, at = {}, 0
    for p in method.params:
        if p.endswith(":"):
            if p[:-1] in e.kwargs:
                out[p[:-1]] = e.kwargs[p[:-1]]
        elif p.startswith(("*", "&")) or p in method.defaults and len(e.args) != len(method.params):
            break
        elif at < len(e.args):
            out[p] = e.args[at]
            at += 1
    return out


def handed_on(method: MethodIR, e: Expr) -> list:
    """The arguments of `e` that the method does more with than test or log: it may be checking those."""
    given = _arguments(method, e)
    if not given:
        return list(range(len(e.args))) + list(e.kwargs)
    used: set = set()
    stack: list = list(method.body)
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            stack += [y for y in (x.expr, x.cond) if y is not None and y.kind not in _VARS]
            if x.kind in ("assign", "opassign", "return", "yield") and x.expr is not None and x.expr.kind in _VARS:
                used.add(str(x.expr.value))
            stack += [*x.then, *x.orelse, *x.ensure, *(y for r in x.rescues for y in r.body)]
            continue
        if x.kind in _VARS:
            used.add(str(x.value))
            continue
        if x.kind == "call" and (x.name in CLEAN_METHODS or x.name in _LOGGING
                                 and (x.receiver is None or "logger" in text(x.receiver))):
            stack += [y for y in (x.receiver, *x.args) if y is not None and y.kind not in (*_VARS, "interp")]
            continue
        if x.kind == "call" and x.name == "super" and x.value == "zsuper":
            used |= set(given)
        stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *x.kwargs.values()) if y is not None]
        stack += x.block.body if x.block is not None else []
    out = []
    for param, expr in given.items():
        if param in used:
            out += [i for i, a in enumerate(e.args) if a is expr] + [k for k, v in e.kwargs.items() if v is expr]
    return out


# -- the hook ---------------------------------------------------------------------------------------------------------

def guard_effects(cond: Expr | None, negated: bool, frame: Frame, env: Env) -> tuple[list, list]:
    """(effects when the condition is true, when it is false)."""
    true, false = _Reader(frame, env).read(cond)
    if negated:
        true, false = false, true
    return list(true.values()), list(false.values())


class _Hook:
    """What `Frame.guard` holds."""

    def __call__(self, cond: Expr | None, negated: bool, frame: Frame, env: Env) -> tuple[list, list]:
        return guard_effects(cond, negated, frame, env)

    def always(self, call: Expr, frame: Frame, env: Env) -> list:
        """Effects of a call that has returned: a conversion, or a method that raises when its check fails."""
        return list(_Reader(frame, env).always(call).values())

    def handed_on(self, method: MethodIR, call: Expr) -> list:
        return handed_on(method, call)


HOOK = _Hook()
