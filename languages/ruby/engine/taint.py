"""Evaluate one body of the Ruby IR in statement order and report where input reaches a sink.

Calls are in `taint_calls.py`. Branches are joined, loops and blocks run at most twice, and anything that cannot be
evaluated passes taint on, weakened, with a gap: nothing is dropped silently.

A finding is firm only when the whole chain is: a request source, known pass-through steps, a firm sink row, and no
condition around the sink that tests the value. `Frame.guard` (guards.py) is what may call a tested value safe."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable

from languages.ruby.engine.ir import Block, Expr, Stmt, default_stmts
from languages.ruby.engine.taint_expr import (_EXITS, _VARS, MAX_FIELDS, MAX_ORIGINS, _Absent, absent, capped, covered,
                                              exits_expr, literal_after, live, matches_checked, mentioned, merge,
                                              plain, root_var, tested, text, unguarded, _asked, _leaves_loop, _answers,
                                              _type_test, _PRESENCE, never_runs)
from languages.ruby.engine.taint_values import (CLEAN, KEYS, PUT, SERVER_PREFIX, Origin, Flow, Value, add_hop, cleanse,
                                                state_key, weaken)

MAX_DEPTH = 90          # nesting of statements and expressions that is followed
MAX_RERUN_DEPTH = 3     # loops inside loops that still run twice: at most 8 evaluations of any statement
MAX_LAMBDA_RUNS = 3

NOT_CHECKED = "a check on this value was not understood"
_UNRESOLVED_WHY = "passed through a call that was not resolved"
_PARTIAL_WHY = "the code could not be fully read"
_STORED_KINDS = frozenset("html unquoted script cmd code template deser sql path redirect url ssrf".split())
_SAVES = frozenset("save save! update update! update_attributes".split())


@dataclass(frozen=True)
class Hit:
    kind: str
    label: str
    file: str
    line: int
    origin: Origin
    flow: Flow
    review: bool
    why: str = ""
    rooted: bool = False        # no route leads here, yet a library is known to run it


@dataclass
class CallResult:
    """What `Frame.call` says about a call it resolved."""
    ret: Value = CLEAN
    hits: list = field(default_factory=list)                    # hits inside the callee, already over the caller's values
    yields: list = field(default_factory=list)                  # [[Value, ...], ...]: what the block receives
    arg_out: dict = field(default_factory=dict)                 # position or keyword -> what was added to the argument
    recv_out: Value | None = None
    ivars_out: dict = field(default_factory=dict)
    candidates: int = 1
    method: object = None       # the one method that ran, when that is certain
    certain: bool = True        # False: the sinks are still checked, and the call also counts as unresolved
    checked: frozenset = frozenset()    # (kind, detail) the callee tested without the test being understood
    leaves: bool = False        # a method that may run ends the request outside development and test
    read: bool = False          # every definition that may run was read: not certain, and still no unknown call


@dataclass
class Rendered:
    """A call that renders, as it was seen: the values it passes and the instance variables at that moment."""
    call: Expr
    args: list
    kwargs: dict
    values: dict            # "first": the first argument; "each": one element of the collection rendered
    ivars: dict
    file: str
    doubt: str = ""
    place: str = ""         # the context of the output it is written in, "" for plain text


@dataclass
class Frame:
    project: object
    cls: str | None
    singleton: bool
    file: str
    framework: str              # "rails" | "sinatra" | "grape" | "view" | "" (a class that serves no request)
    helpers: dict = field(default_factory=dict)
    call: "CallHook | None" = None
    guard: "GuardHook | None" = None
    partial: bool = False
    renders: list | None = None             # `Rendered`s are collected here (a run's bodies, a template)
    view_helpers: dict | None = None        # a template: {name: [(method, class)]} a bare call may run
    plain: bool = False                     # a template that is no page
    form_fields: frozenset = frozenset()    # a template: the block parameters of its form helpers

    def gap(self, line: int, reason: str) -> None:
        self.project.gap(self.file, line, reason)


@dataclass
class Env:
    locals: dict = field(default_factory=dict)          # also constants, globals and Task 6's `params[:key]`
    ivars: dict = field(default_factory=dict)           # instance and class variables, sigil included
    aliases: dict = field(default_factory=dict)         # name -> every name of the same object
    mutations: dict = field(default_factory=dict)       # name -> what was put into the object in place
    lambdas: dict = field(default_factory=dict)         # name -> the blocks of the lambdas it may hold

    def table(self, name: str) -> dict:
        return self.ivars if name.startswith("@") else self.locals

    def get(self, name: str) -> Value | None:
        return self.table(name).get(name)

    def copy(self) -> "Env":
        return Env(dict(self.locals), dict(self.ivars), dict(self.aliases), dict(self.mutations), dict(self.lambdas))

    def join(self, other: "Env") -> "Env":
        out = self.copy()
        out.absorb(other)
        return out

    def absorb(self, other: "Env") -> None:
        """Add what may hold in `other`. A name only one side assigned keeps that side's value."""
        for mine, theirs in ((self.locals, other.locals), (self.ivars, other.ivars), (self.mutations, other.mutations)):
            for name, v in theirs.items():
                old = mine.get(name)
                if old is None and name.startswith("params["):
                    continue
                if old is None:
                    mine[name] = v
                elif old is not v:
                    mine[name] = merge(old, v)
        for name in [n for n in self.locals if n.startswith("params[") and n not in other.locals]:
            del self.locals[name]       # a key that was checked on one path only is not checked
        for name, group in other.aliases.items():
            old = self.aliases.get(name)
            if old is not group:
                self.aliases[name] = group if old is None else old | group
        for name, blocks in other.lambdas.items():
            old = self.lambdas.get(name, ())
            self.lambdas[name] = old + tuple(b for b in blocks if all(b is not x for x in old))


@dataclass
class Outcome:
    ret: Value
    env: Env
    hits: list
    yields: list
    checked: frozenset = frozenset()    # (kind, detail) of origins a condition tested without being understood
    steps: int = 0                      # statements evaluated
    dev: bool = False                   # part of it runs in development or test only


CallHook = Callable[[Frame, Expr, Value, list, dict, Env], "CallResult | None"]
GuardHook = Callable[[Expr, bool, Frame, Env], tuple]


@dataclass
class _Ctx:
    """One loop, block or lambda being evaluated."""
    envs: list = field(default_factory=list)        # states at `next` / `break`
    nexts: list = field(default_factory=list)
    breaks: list = field(default_factory=list)


class Evaluator:
    """Statements. `taint_calls.Calls` adds the calls."""

    discarded: Expr | None = None       # the call whose result the statement being run throws away
    left_in_production = False          # the statement just run leaves, except in development or test

    def __init__(self, frame: Frame, env: Env):
        self.frame, self.env = frame, env
        self.hits: dict = {}
        self.yields: list = []
        self.checked: set = set()       # (kind, detail) tested without being understood, from here on
        self.guarded: list = []         # the same, for the branch being evaluated
        self.returns: list = [[]]
        self.return_envs: list = []
        self.ctxs: list = []
        self.depth = 0
        self.rerun_depth = 0
        self.changes = 0
        self.steps = 0
        self.line = 0
        self.recorders: list = []       # writes inside a `begin` body
        self.mentions: list = []        # what the condition being evaluated reads
        self.doubts: list = []          # why the code being run is not certain to run at all
        self.nonhtml = int(frame.plain)     # inside what is sent with a content type that is not HTML
        self.in_script = 0              # inside an output of a template that lands in a script
        self.place = ""                 # the context of the output of a template being evaluated
        self.dev = False

    # -- variables ----------------------------------------------------------------------------------------------------
    def read(self, name: str) -> Value:
        v = self.env.get(name)
        if v is None:
            return CLEAN
        self.mention(v)
        return v

    def mention(self, v: Value) -> None:
        if self.mentions and self.mentions[-1] is not None:
            self.mentions[-1].update((o.kind, o.detail) for o in v.flows)

    def write(self, name: str, v: Value) -> None:
        table = self.env.table(name)
        old = table.get(name)
        if old is v:
            return
        if old is None or state_key(old) != state_key(v):
            self.changes += 1
            self.class_state(name, v)
        table[name] = v
        for rec in self.recorders:
            rec[name] = merge(rec[name], v) if name in rec else v

    def class_state(self, name: str, v: Value) -> None:
        """A class-level variable is not carried from one method to the next: say so where input goes into one."""
        if not (name.startswith("@@") or self.frame.singleton and name.startswith("@")):
            return
        if not any(o.kind != "ivar" and "*" not in f.cleansed for o, f in v.flows.items()):
            return
        from languages.ruby.engine.solver_resolve import shared_class_state
        if shared_class_state(self.frame.project, self.frame.cls, name):
            self.frame.gap(self.line, f"taint: class-level {name} is used by another method and is not followed")

    def unalias(self, name: str) -> None:
        group = self.env.aliases.pop(name, None)
        if group:
            rest = group - {name}
            for other in sorted(rest):
                self.env.aliases[other] = rest

    def assign(self, name: str, v: Value, expr: Expr | None) -> None:
        self.unalias(name)
        self.env.lambdas.pop(name, None)
        source = str(expr.value) if expr is not None and expr.kind in ("lvar", "ivar", "cvar", "gvar") else None
        if source and source != name:
            group = self.env.aliases.get(source, frozenset({source})) | {name}
            for other in sorted(group):
                self.env.aliases[other] = group
            if source in self.env.lambdas:
                self.env.lambdas[name] = self.env.lambdas[source]
        blocks = self.closures(expr)
        if blocks:
            self.env.lambdas[name] = blocks
        self.write(name, v)

    def mutate(self, name: str, v: Value, expr: Expr | None = None) -> Value:
        """`v` goes into the object `name` holds: every name of it sees it, and its tag stays."""
        out = CLEAN
        for n in sorted(self.env.aliases.get(name, frozenset({name}))):
            old = self.env.get(n)
            if old is None:
                new = plain(v)
            else:
                lit = old.literal
                if lit is not None and not live(old):
                    if expr is not None and expr.kind == "str":
                        lit = (lit + str(expr.value))[:200]
                    elif lit == "" and not live(v):
                        lit = SERVER_PREFIX
                new = merge(old, plain(v))
                # an expanded path that is added to is one no longer
                new = replace(new, tag="" if old.tag == "expanded" else old.tag, cls=old.cls, literal=lit)
                if old.tag == "hash":       # which key now holds what is not kept apart
                    new = replace(new, fields={k: x for k, x in new.fields.items() if k == KEYS})
                if old.cls and v.flows:     # which instance variable got it is not known
                    new = replace(new, fields={**new.fields, PUT: merge(new.fields.get(PUT), plain(v))})
            self.write(n, new)
            if v.flows:
                self.env.mutations[n] = merge(self.env.mutations.get(n), plain(v))
            out = new if n == name else out
        return out

    # -- hits -----------------------------------------------------------------------------------------------------------
    def is_checked(self, origin: Origin) -> bool:
        return any(matches_checked(origin, s) for s in (self.checked, *self.guarded))

    def add_hit(self, kind: str, label: str, file: str, line: int, origin: Origin, flow: Flow, review: bool,
                why: str) -> None:
        # `j` escapes for the inside of a string only
        unquoted = kind == "script" and self.place == "jsbare" and "jsstring" in flow.cleansed
        # a lookup by id stays one however its key was converted
        if kind != "lookup" and ("*" in flow.cleansed or kind in flow.cleansed and not unquoted
                                 or origin.kind == "stored" and kind not in _STORED_KINDS):
            return
        if unquoted:
            review, why = True, "escaped for a script string, but it may not be inside one"
        elif kind == "script" and "html" in flow.cleansed:
            review, why = True, "HTML escaping does not make a value safe in a script"
        if kind == "html" and self.nonhtml:
            return
        if self.is_checked(origin):
            review, why = True, NOT_CHECKED
        if not review:
            if self.doubts:
                review, why = True, self.doubts[-1]
            elif flow.weak:
                review, why = True, _UNRESOLVED_WHY
            elif self.frame.partial:
                review, why = True, _PARTIAL_WHY
        hit = Hit(kind, label, file, line, origin, flow, review, why if review else "")
        key = (kind, file, line, origin)
        old = self.hits.get(key)
        if old is None or old.review and not review:
            self.hits[key] = hit

    # -- conditions -----------------------------------------------------------------------------------------------------
    def condition(self, e: Expr | None) -> list:
        """Evaluate a condition; [(id of a test, the (kind, detail) of the values it tests)]. Presence tests constrain
        nothing."""
        found: list = []
        if e is None:
            return found
        stack = [e]
        while stack:
            x = stack.pop()
            if x.kind == "call" and x.name in ("&&", "||", "and", "or", "!", "not") and x.receiver is not None:
                stack.extend(reversed([x.receiver, *x.args]))
                continue
            v, keys = self.evaluated(x)
            found.append((id(x), keys))
            self.checked |= keys | _asked(x, v)     # no later use of it is certain
        return found

    def evaluated(self, x: Expr) -> tuple[Value, set]:
        """(the value of `x`, the (kind, detail) it would test as a condition). A presence test tests nothing."""
        presence = (x.kind == "call" and (x.name in _PRESENCE or x.name == "[]" or _type_test(x))
                    or x.kind in ("lvar", "ivar") and live(self.env.get(str(x.value)) or CLEAN)
                    or x.kind == "other" and x.value in ("assignment", "operator_assignment")
                    or x.kind == "call" and x.receiver is None and x.name == "params")
        found = None if presence else set()
        self.mentions.append(found)
        try:
            v = self.expr(x)
        finally:
            self.mentions.pop()
        if found and self.mentions and self.mentions[-1] is not None:
            self.mentions[-1].update(found)
        return v, found or set()

    def refine(self, cond: Expr | None, negated: bool) -> tuple[list, list]:
        if self.frame.guard is None or cond is None:
            return [], []
        true, false = self.frame.guard(cond, negated, self.frame, self.env)
        return list(true), list(false)

    def apply(self, effects: list) -> None:
        for g in effects:
            for other in sorted(self.env.aliases.get(g.target, ())):      # one object, checked under one name
                held = self.env.get(other)
                if other != g.target and held is not None:
                    self.write(other, cleanse(held, *sorted(g.kinds)))
            v = self.env.get(g.target)
            if v is None and g.target.startswith("params["):
                v = next((Value({o: f}, "params") for name, x in sorted(self.env.locals.items())
                          for o, f in x.flows.items() if o.detail == g.target), None)
                if v is None:
                    v = self.origin(g.target, self.line, "params")
            if v is not None:
                self.write(g.target, cleanse(v, *sorted(g.kinds)))

    def branches(self, keys: set, arms: list) -> tuple[bool, Value]:
        """Run each arm `(effects, fn)` on its own copy of the state and join those that go on. `fn` returns
        (exited, value)."""
        before = self.env
        results, envs, values = [], [], []
        written: dict = {}
        self.recorders.append(written)
        try:
            for effects, fn in arms:
                self.env = before.copy()
                self.apply(effects)
                self.guarded.append(keys)
                try:
                    exited, v = fn()
                finally:
                    self.guarded.pop()
                results.append(exited)
                values.append(v)
                envs.append(self.env)
        finally:
            self.recorders.pop()
        going = [env for env, exited in zip(envs, results) if not exited] or envs
        self.env = going[0]
        for env in going[1:]:
            self.env.absorb(env)
        value = merge(*values)
        if keys:
            changed = [before.get(n) for n in sorted(written)] + [written[n] for n in sorted(written)] + [value]
            if any(results) and not all(results) or any(
                    (o.kind, o.detail) in keys for v in changed if v is not None for o in v.flows):
                self.checked |= keys
        return all(results), value

    # -- statements -----------------------------------------------------------------------------------------------------
    def run(self, stmts: list) -> tuple[bool, Value]:
        """(certainly leaves, the value of the last statement)."""
        exited, value = False, CLEAN
        if self.depth >= MAX_DEPTH:
            return False, self.give_up(stmts, stmts[0].line if stmts else 0)
        self.depth += 1
        doubted, typed, after = len(self.doubts), 0, 0
        try:
            for s in stmts:
                self.steps += 1
                self.line = s.line
                try:
                    ex, value = self.stmt(s)
                except Exception as err:  # noqa: BLE001 -- one statement lost is a gap, never the body
                    ex, value = False, self.failed(s, err)
                if ex and not exited:
                    exited, after = True, len(stmts)
                    self.doubts.append("this code is after an unconditional return or raise")
                if self.left_in_production:
                    self.left_in_production = False
                    self.dev = True
                    self.doubts.append("this code is after a guard that leaves outside development and test")
                content = self.other_content(s)
                if content:
                    self.nonhtml += 1
                    typed += 1
        finally:
            self.depth -= 1
            del self.doubts[doubted:]
            self.nonhtml -= typed
        return exited, value

    def other_content(self, s: Stmt) -> bool:
        """`content_type :json`: what follows in a Sinatra body is no page."""
        e = s.expr
        return self.frame.framework == "sinatra" and s.kind == "expr" and e is not None and e.kind == "call" \
            and e.receiver is None and e.name == "content_type" and len(e.args) == 1 \
            and e.args[0].kind in ("sym", "str") and "htm" not in str(e.args[0].value).lower()

    def give_up(self, nodes: list, line: int) -> Value:
        self.frame.gap(line, "taint: nested too deeply to be followed")
        return self.mention_join(nodes)

    def mention_join(self, nodes: list) -> Value:
        """The weak join of everything written under `nodes`."""
        found = []
        for x in mentioned(nodes):
            if x.kind in _VARS:
                found.append(self.read(str(x.value)))
            elif x.kind == "call" and x.receiver is None and x.name in ("params", "cookies"):
                found.append(self.expr(Expr("call", x.line, name=x.name)))
        return weaken(plain(*found))

    def failed(self, s: Stmt, err: Exception) -> Value:
        self.frame.gap(s.line, f"taint: statement not evaluated ({type(err).__name__})")
        v = self.mention_join([s])
        name = root_var(s.target)
        if name:
            self.write(name, merge(self.env.get(name), v))
        return v

    def stmt(self, s: Stmt) -> tuple[bool, Value]:
        k = s.kind
        if k == "expr":
            self.discarded = s.expr
            if s.expr is not None and s.expr.value == "rescue_modifier" and s.expr.args:
                self.discarded = s.expr.args[0]     # `Date.parse(x) rescue return`: it may be what rejects x
            v = self.expr(s.expr)
            return exits_expr(s.expr, self.frame.framework), v
        if k in ("assign", "opassign"):
            return False, self.assignment(s)
        if k == "if":
            saves = self.saving(s)
            tests = self.condition(s.cond)
            true, false = self.refine(s.cond, False)
            keys = unguarded(tests, true + false)
            absent_true, absent_false = absent(s.cond)
            true, false = true + absent_true, false + absent_false
            then, other = (false, true) if s.negated else (true, false)
            dead = never_runs(s.cond)
            if s.negated:
                dead = dead[::-1]
            left = [False, False]
            target, saved = saves or (None, None)

            def arm(i: int, body: list) -> tuple[bool, Value]:
                held = self.env.get(target) if target and i == saved else None
                if held is not None:        # `if x.update(..)`: x is a record that was saved
                    self.write(target, replace(held, tag="record"))
                left[i], v = self.doubted(dead[i], body)
                return left[i], v

            out = self.branches(keys, [(then, lambda: arm(0, s.then)), (other, lambda: arm(1, s.orelse))])
            if not out[0] and (dead[0] and left[1] or dead[1] and left[0]):
                self.left_in_production = True
            return out
        if k == "case":
            return self.case(s)
        if k == "loop":
            return False, self.loop(s)
        if k == "begin":
            return self.begin(s)
        if k == "yield":
            self.yields.append([self.expr(a) for a in s.expr.args] if s.expr is not None else [])
            return False, CLEAN
        v = self.expr(s.expr)       # return / next / break
        self.jump(k, v)
        return True, v

    def jump(self, kind: str, v: Value) -> None:
        if kind == "return" or not self.ctxs:
            self.returns[-1].append(v)
            if len(self.returns) == 1:
                self.return_envs.append(self.env.copy())
            return
        ctx = self.ctxs[-1]
        (ctx.nexts if kind == "next" else ctx.breaks).append(v)
        ctx.envs.append(self.env.copy())

    def saving(self, s: Stmt) -> tuple | None:
        """(x, the arm) of `if x.save` / `if x.update(..)`, where nothing was in x before."""
        cond, arm = s.cond, int(s.negated)
        while cond is not None and cond.kind == "call" and cond.name in ("!", "not") and cond.receiver is not None:
            cond, arm = cond.receiver, 1 - arm
        if cond is None or cond.kind != "call" or cond.name not in _SAVES or cond.receiver is None \
                or cond.receiver.kind not in ("ivar", "lvar"):
            return None
        name = str(cond.receiver.value)
        held = self.env.get(name)
        if held is not None and (live(held) or held.tag not in ("", "record") or held.literal is not None):
            return None
        return name, arm

    def assignment(self, s: Stmt) -> Value:
        # the right side of `||=` / `&&=` may not run: a check inside it then did not happen
        before = self.env.copy() if s.op in ("||=", "&&=") else None
        v = self.expr(s.expr)
        if before is not None:
            self.env.absorb(before)
        t = s.target
        if s.kind == "opassign" and t is not None:
            old = self.env.get(str(t.value)) if t.kind in _VARS else self.expr(t) if t.kind == "call" else None
            if old is not None:
                lit = literal_after([old, v], [t, s.expr]) if s.op == "+=" else None
                new = merge(old, v)
                if s.op == "||=" and not live(old) and not old.tag:
                    new = replace(new, tag=v.tag, cls=v.cls)
                v = replace(new, literal=lit) if s.op == "+=" else new
        self.store(t, v, s.expr if s.kind == "assign" or s.op == "||=" else None, s.line)
        return v

    def store(self, t: Expr | None, v: Value, expr: Expr | None, line: int) -> None:
        if t is None:
            return
        if t.kind in _VARS or t.kind == "const":
            name = str(t.value)
            if v.flows:
                v = add_hop(v, self.frame.file, line, f"{name} = {text(expr) if expr is not None else '...'}")
            self.assign(name, v, expr)
        elif t.kind == "array":
            parts = expr.args if expr is not None and expr.kind == "array" and len(expr.args) == len(t.args) else None
            for i, target in enumerate(t.args):
                if parts is not None and str(i) in v.fields:
                    self.store(target, v.fields[str(i)], parts[i], line)
                else:
                    self.store(target, plain(v), None, line)
        elif t.kind == "call":
            self.setter(t, v, expr, line)
        else:
            for x in t.args:
                self.store(x, plain(v), None, line)

    def doubted(self, why: str, stmts: list) -> tuple[bool, Value]:
        if not why:
            return self.run(stmts)
        self.doubts.append(why)
        try:
            return self.run(stmts)
        finally:
            self.doubts.pop()

    def case(self, s: Stmt) -> tuple[bool, Value]:
        keys: set = set()
        if s.expr is not None:
            self.mentions.append(keys)
            try:
                self.expr(s.expr)
            finally:
                self.mentions.pop()
        arms, tests, effects = [], [], []
        for clause in s.then:
            for p in (clause.cond.args if clause.cond is not None else []):
                if s.expr is None:
                    tests += self.condition(p)
                else:
                    self.expr(p)
            subject = s.expr if s.expr is not None else Expr("nil", s.line)
            true, _ = self.refine(Expr("call", clause.line, name="===", receiver=clause.cond, args=[subject]), False)
            effects.append(true)
            arms.append((true, lambda body=clause.then: self.run(body)))
        keys |= unguarded(tests, [g for true in effects for g in true])
        if s.expr is not None and effects and all(any("*" in g.kinds for g in true) for true in effects):
            keys = set()        # every clause lists what the subject may be
        arms.append(([], lambda: self.run(s.orelse)))
        return self.branches(keys, arms)

    def repeat(self, once: Callable[[], None], line: int) -> None:
        """Run a loop or block body, a second time when the first changed something. It may also not run at all."""
        before = self.env.copy()
        mark = self.changes
        ctx = _Ctx()
        self.ctxs.append(ctx)
        self.rerun_depth += 1
        try:
            once()
            if self.changes != mark:
                if self.rerun_depth > MAX_RERUN_DEPTH:
                    self.frame.gap(line, "taint: a deeply nested loop or block was evaluated once")
                else:
                    for env in ctx.envs:
                        self.env.absorb(env)
                    ctx.envs.clear()
                    once()
        finally:
            self.rerun_depth -= 1
            self.ctxs.pop()
        for env in [before, *ctx.envs]:
            self.env.absorb(env)

    def loop(self, s: Stmt) -> Value:
        tests: list = []
        keys: set = set()
        enter, leave = [], []
        if s.target is None:
            tests = self.condition(s.cond)
            true, false = self.refine(s.cond, False)
            enter, leave = (false, true) if s.negated else (true, false)
            keys = unguarded(tests, enter)
            coll = CLEAN
        else:
            coll = self.expr(s.cond)

        # `begin ... end while x` runs once before the condition is asked
        if s.op == "do":
            enter = []

        def once() -> None:
            if s.target is not None:
                self.store(s.target, self.element(coll, s.cond), None, s.line)
            elif s.cond is not None:
                self.expr(s.cond)
                self.apply(enter)
            self.guarded.append(keys)
            try:
                self.run(s.then)
            finally:
                self.guarded.pop()

        self.repeat(once, s.line)
        if s.target is None:
            after = self.condition(s.cond)
            broken = _leaves_loop(s.then)
            if not broken:
                self.apply(leave)
            # `until ok?(x)` ends only once the test passes, whatever x then holds; so does a loop that gives up
            negation = s.cond is not None and s.cond.kind == "call" and s.cond.name in ("!", "not")
            if s.negated != negation or broken:
                self.checked |= unguarded(tests + after, [] if broken else leave)
        return CLEAN

    def begin(self, s: Stmt) -> tuple[bool, Value]:
        states: dict = {}
        start = self.env.copy()
        self.recorders.append(states)
        used: set = set()
        self.mentions.append(used)
        try:
            exited, value = self.run(s.then)
        finally:
            self.mentions.pop()
            self.recorders.pop()
        if used and self.mentions and self.mentions[-1] is not None:
            self.mentions[-1].update(used)
        normal = self.env
        ends = [(exited, normal)]
        values = [value]
        if s.orelse:
            self.env = normal.copy()
            ex, v = self.run(s.orelse)
            ends = [(exited or ex, self.env)]
            values = [v]
        for r in s.rescues:
            self.env = start.join(normal)
            self.restore(states)
            if r.var:
                self.assign(r.var, CLEAN, None)
            ex, v = self.run(r.body)
            if ex:          # an exception on the way ends the request: what was used there may have raised it
                self.checked |= used
            ends.append((ex, self.env))
            values.append(v)
        going = [env for ex, env in ends if not ex] or [env for _, env in ends]
        self.env = going[0].copy()
        for env in going[1:]:
            self.env.absorb(env)
        out = all(ex for ex, _ in ends)
        if s.ensure:
            self.restore(states)
            after = self.env.copy()         # `ensure` also runs when the body left at any point
            self.env = start.join(after)
            self.run(s.ensure)
            self.env = after
            ex, _ = self.run(s.ensure)
            out = out or ex
        return out, merge(*values)

    def restore(self, states: dict) -> None:
        """What a `begin` body wrote may or may not have happened. A `params` key checked in it was not: the check's
        raise may be what led here."""
        for name, v in states.items():
            if not (name.startswith("params[") and self.env.get(name) is None):
                self.env.table(name)[name] = merge(self.env.get(name), v)

    # -- the whole body -------------------------------------------------------------------------------------------------
    def outcome(self, stmts: list) -> Outcome:
        exited, last = self.run(stmts)
        self.finish_lambdas()
        for env in self.return_envs:
            self.env.absorb(env)
        ret = merge(*self.returns[0], *([] if exited else [last]))
        return Outcome(ret, self.env, list(self.hits.values()), self.yields, frozenset(self.checked), self.steps, self.dev)


def evaluate(stmts: list, frame: Frame, env: Env) -> Outcome:
    """Run `stmts` in `frame` from `env` (which is not changed). Parameter defaults go in as `default_stmts`."""
    from languages.ruby.engine.taint_calls import Calls
    return Calls(frame, env.copy()).outcome(stmts)


__all__ = ["CallHook", "CallResult", "Env", "Evaluator", "Frame", "GuardHook", "Hit", "Outcome", "Rendered", "evaluate",
           "default_stmts", "Block"]
