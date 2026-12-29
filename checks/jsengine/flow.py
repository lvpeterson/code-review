"""A small path-sensitive interpreter over one IR function: is every reference to a sink reached
only on paths where the request is PROVEN authenticated?

Looking for denies is the wrong question (`if (!req.user) res.status(401).end(); next()` denies
and still passes the request on), and names prove nothing. Instead the interpreter carries one
fact along every path, `proven`, and checks it wherever a sink is referenced. It is independent of
middleware: later checks use it with other sinks.

State. `proven` is None, or a short description of what proved it (`req.user`). Once true it stays
true on that path. A block returns (falls through, proven afterwards).

* return, throw: evaluate, then the path ends.
* if: `then` starts with `proven or implies_true(cond)`, `else` (even when absent) with
  `proven or implies_false(cond)`; afterwards `proven` is the AND over the branches that fall
  through. A literal `true`/`false` condition removes the dead branch.
* loop, switch: evaluated from the state before; afterwards that same state, falling through.
* try: the body, the catch and the finally all start from the state BEFORE the try (anything in
  the body may throw); afterwards the AND over the body and the catch, whichever fall through.
* A labelled `break`/`continue` (a `jump` statement): a function that contains one proves nothing.
* var, assign, expr: evaluate; then, if the statement is a VERIFICATION, `proven` becomes true.

Expressions are walked with the state in force at that point (`a ? b : c`, `&&`, `||`, `??`). A
nested function literal runs as its own body from the state where it is created, except function
declarations (`var f = <function>`), which are hoisted and so start from the state at the start of
the enclosing function. ANY reference to a sink (called, aliased, passed, bound, captured) needs
`proven`, except `next(<error>)` in a three-parameter Express function, a sink handed to a
protective middleware that is invoked with the request (`Env.delegate`), and the callbacks of
verifier calls. See proof.py and verifiers.py for what counts as proof.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from checks.jsengine import verifiers, writes
from checks.jsengine.bindings import origins
from checks.jsengine.common import read_lines
from checks.jsengine.exprs import (assigned_names, chain, declared_names, default_values, falsy_literal, is_name,
                                   is_undefined, literal_bool, nodes, pattern_names, prop_of, unwrap_await)
from checks.jsengine.ir import FunctionIR
from checks.jsengine.localdefs import find_class, index_for
from checks.jsengine.proof import Prover

MAX_HELPER_DEPTH = 3
MAX_NESTED = 40


@dataclass(frozen=True)
class Env:
    """What the interpreter needs to know about the function and its project.

    style    "express" (`req.user`, `res.locals.user`) or "context" (`c.get('user')`, `ctx.state.user`);
             "any" accepts both (used only while scanning the project for state it fills in).
    req/res  names of the request (or context) and response parameters.
    derived  names that count as request data (a helper's parameters that received request data).
    terms    names that are terms (the `decoded` of a verifier callback).
    falsy_err  names of callback errors: falsy proves authentication.
    delegate called with (call expression, enclosing function): a `Delegation` (or just the tuple of
             positions that receive `next`) for a call of a middleware that is protective and
             invoked with the request, else nothing.
    poison   consult the project's write index (writes.py); False only while building it.
    collect  record the writes to request state that the function makes (building the index): every
             parameter of every function counts as a request, a response or a context then.
    bad, bad_all
             while building the index, the state names that currently have an untrusted write (and
             whether any name may): state under such a name is not a term.
    """

    style: str = "express"
    req: frozenset = frozenset({"req"})
    res: frozenset = frozenset({"res"})
    derived: frozenset = frozenset()
    terms: frozenset = frozenset()
    falsy_err: frozenset = frozenset()
    delegate: Callable | None = None
    poison: bool = True
    collect: bool = False
    bad: frozenset | None = None
    bad_all: bool = False
    guard: object = None  # guards.py: what else is a sink, a term or the end of a path
    client: frozenset = frozenset()  # with `guard`: parameters that received only what the client sent
    credentials: frozenset = frozenset()  # names that are a credential themselves (basic auth `validate`)
    koa: bool = False  # `ctx.throw(..)` ends the path and `ctx.assert(x, ..)` requires `x` (req: `ctx`)


@dataclass(frozen=True)
class Delegation:
    """What a protective middleware that is called with the request looks like at the call site:
    `req` is the argument position of its request (or context) parameter, which must receive the
    caller's own request; `nexts` are the positions of its `next` parameter."""

    nexts: tuple
    req: int = 0


@dataclass
class Write:
    """A write to request state seen while collecting: the names it writes (None: every name) and
    whether the written value is trusted."""

    names: frozenset | None
    trusted: bool
    line: int = 0


@dataclass
class Result:
    sinks: int = 0  # references to the sink that were seen
    unproven: list = field(default_factory=list)  # (line, why) per sink reached without proof
    completes: bool = False  # the function can finish normally (return or fall off the end)
    unproven_completion: bool = False  # ... without proof, returning something other than a falsy literal
    files: list = field(default_factory=list)  # files whose code was considered
    falsy_completion: bool = False  # ... without proof, returning a falsy literal or nothing
    term_completion: bool = False  # ... returning a term (`return req.user`): proof for a caller that
    # tests the value, not for one that only needs the call to complete
    returns_promise: bool = False  # a proven completion hands back an un-awaited verifier promise
    delegations: int = 0
    proofs: list = field(default_factory=list)  # what proved each reached sink
    sink_lines: list = field(default_factory=list)
    writes: list = field(default_factory=list)
    refused: set = field(default_factory=set)  # reasons a proof was not taken because a switch is off
    evidence: set = field(default_factory=set)  # what env.guard saw: ("getter", ""), ("note", why), ("file", rel)


@dataclass
class Scope:
    fn: FunctionIR
    req: frozenset
    res: frozenset
    derived: frozenset
    terms: frozenset
    falsy_err: frozenset
    entry: str | None  # `proven` at the start of this function
    top: bool
    params: frozenset = frozenset()  # while collecting: the parameters of the function and those around it


def tree_body(file, body, seen=None):
    """Every node of the statements `body`, including nested function literals and class bodies."""
    seen = set() if seen is None else seen
    todo = [body]
    while todo:
        b = todo.pop()
        for n in nodes(b):
            yield n
            k = n.get("k")
            if k == "func":
                h = file.function(n.get("ref"))
                if h is not None and h.id not in seen:
                    seen.add(h.id)
                    todo.append(h.body)
            elif k == "class":
                c = find_class(file, n.get("ref"))
                for fid in (c.methods if c else []):
                    h = file.function(fid)
                    if h is not None and h.id not in seen:
                        seen.add(h.id)
                        todo.append(h.body)


def tree(file, fn):
    """Every node of `fn` including nested function literals and class bodies."""
    return tree_body(file, fn.body, {fn.id})


def run(model, rel: str, fn: FunctionIR, *, sinks: frozenset, env: Env, proven=False,
        _depth: int = 0, _stack: tuple = ()) -> Result:
    return Flow(model, rel, fn, frozenset(sinks), env, _depth, _stack).execute(proven)


class Flow:
    def __init__(self, model, rel, fn, sinks, env, depth=0, stack=()):
        self.model, self.rel, self.top_fn = model, rel, fn
        self.file = model.ir[rel]
        self.sinks, self.env, self.depth, self.stack = sinks, env, depth, stack
        self.locals = index_for(model, rel)
        self.pr = Prover(self)
        self.active: set = set()
        self.error_next = env.style == "express" and len(fn.params) == 3
        self._lost: dict = {}
        self.sink_syms, self.shadowed, self.name_level = self._sink_info()
        self.res = Result()
        self.scope: Scope

    # -- running -------------------------------------------------------------------------

    def execute(self, proven) -> Result:
        start = proven if isinstance(proven, str) else ("assumed" if proven else None)
        self._pass(start)
        self._check_jumps()
        return self.res

    def _check_jumps(self) -> None:
        """A labelled `break`/`continue` may skip any check, so a function that contains one (in
        itself or a nested function) proves nothing."""
        if not any(n.get("k") == "jump" for n in self._tree(self.top_fn)):
            return
        r = self.res
        why = "a labelled break or continue can skip a check, so nothing in this function is proof"
        r.unproven += [(line, why) for line in r.sink_lines if line not in {u for u, _ in r.unproven}]
        r.proofs = []
        r.unproven_completion = r.unproven_completion or r.completes
        r.term_completion = r.returns_promise = False

    def _pass(self, start) -> None:
        self.res = Result(files=[self.rel])
        fn = self.top_fn
        # a parameter that is assigned anywhere in the function (nested functions included) can hold
        # anything: it is no longer the request, the context, an error or a decoded token
        hidden = declared_names(fn.body) | self.lost(fn.id, fn.body)
        env = self.env
        self.scope = Scope(fn, env.req - hidden, env.res - hidden, env.derived - hidden, env.terms - hidden,
                           env.falsy_err - hidden, start, True)
        self._check_untrackable()
        for q in fn.params:
            self.ev(q.pattern, start)  # default values are evaluated when the function is called
        falls, p = self.block(fn.body, start)
        if falls:
            self.record_completion(None, p)

    def usable_state(self, path: tuple) -> bool:
        """May state at `path` count as a term? Not when a name on it has an untrusted write."""
        env = self.env
        if env.bad is not None or env.bad_all:  # building the write index
            return not env.bad_all and not any(q in env.bad for q in path if isinstance(q, str))
        return not (env.poison and writes.is_poisoned(self.model, path))

    # -- sinks -----------------------------------------------------------------------------

    def _tree(self, fn):
        return tree(self.file, fn)

    def _sink_info(self):
        """How to tell references to a sink from references to something that shadows it.

        A reference inside a nested function that declares a parameter of that name is shadowed
        (by identity). A nested variable of that name shadows the references that carry its
        symbol, unless it sits on a line where the analysed function's own parameters could be (the
        symbols would collide). The analysed function declaring the name again (`var next`)
        makes every reference a sink."""
        top = self.top_fn
        first = top.body[0].get("line", 0) if top.body else 0
        refs: dict[str, set] = {}
        shadow_syms: set[str] = set()
        shadowed: set[int] = set()
        seen, todo = set(), [top]
        while todo:
            g = todo.pop()
            if g.id in seen:
                continue
            seen.add(g.id)
            own = set()
            if g is not top:
                own = {q.name for q in g.params if q.name} | {
                    nm.get("id") for q in g.params for nm, _, _ in pattern_names(q.pattern)}
            for n in nodes(g.body):
                k = n.get("k")
                if k == "name" and n.get("id") in self.sinks:
                    if n["id"] in own:
                        shadowed.add(id(n))
                    elif n.get("sym"):
                        refs.setdefault(n["id"], set()).add(n["sym"])
                elif k == "var" and g is not top:
                    decl = [(n.get("name"), n.get("sym"))] + [(nm.get("id"), nm.get("sym"))
                                                             for nm, _, _ in pattern_names(n.get("pattern"))]
                    for name, sym in decl:
                        tail = sym.rpartition("@")[2] if sym else ""
                        if name in self.sinks and tail.isdigit() and int(tail) > first:
                            shadow_syms.add(sym)
                elif k == "func" and n.get("ref"):
                    h = self.file.function(n["ref"])
                    if h is not None:
                        todo.append(h)
                elif k == "class":
                    c = find_class(self.file, n.get("ref"))
                    todo.extend(h for h in (self.file.function(fid) for fid in (c.methods if c else [])) if h)
        sink_syms = {name: syms - shadow_syms for name, syms in refs.items()}
        return sink_syms, shadowed, declared_names(top.body) & set(self.sinks)

    def is_sink(self, n) -> bool:
        if not is_name(n) or n.get("id") not in self.sinks or id(n) in self.shadowed:
            return False
        ident, sym = n["id"], n.get("sym")
        if ident in self.name_level or sym is None:
            return True
        syms = self.sink_syms.get(ident)
        return syms is None or sym in syms

    def sink_hit(self, n, p, call=False) -> None:
        self.res.sinks += 1
        self.res.sink_lines.append(n.get("line", 0))
        if p:
            self.res.proofs.append(p)
            return
        line, ident = n.get("line", 0), n.get("id", "")
        what = f"{ident}() at line {line}" if call else f"a reference to {ident} at line {line}"
        self.res.unproven.append((line, f"{what} can be reached without proof of authentication"))

    def cannot_track(self, line: int, why: str) -> None:
        self.res.unproven.append((line, f"the next callback cannot be tracked: {why}"))

    def lost(self, key, body) -> set:
        """The names assigned anywhere in `body` (nested functions included)."""
        got = self._lost.get(key)
        if got is None:
            got = self._lost[key] = assigned_names(tree_body(self.file, body))
        return got

    def _check_untrackable(self) -> None:
        if not self.sinks:
            return
        fn = self.top_fn
        for name in sorted(self.lost(fn.id, fn.body) & set(self.sinks)):
            self.cannot_track(fn.line, f"{name} is assigned, so the pass-throughs cannot be tracked")
        for n in self._tree(fn):
            if is_name(n, "arguments"):
                self.cannot_track(n.get("line", 0), "the function uses `arguments`")
                break
        for p in fn.params[1:3]:
            if p.name is None:
                self.cannot_track(fn.line, "a destructured parameter sits where `next` would be")
                continue
            for n in self._tree(fn):
                if (n.get("k") == "member" and n.get("computed") is not None and is_name(n.get("obj"), p.name)) or \
                        (n.get("k") == "spread" and is_name(n.get("e"), p.name)):
                    self.cannot_track(fn.line, f"the parameter {p.name} is indexed or spread (a rest parameter?)")
                    break

    def function_reads(self, ref, names) -> bool:
        """Does the function `ref` mention one of `names` that it does not declare itself (a closure
        over the request)? True when the function cannot be found."""
        g = self.file.function(ref) if ref else None
        if g is None:
            return True
        own = {q.name for q in g.params if q.name} | {
            nm.get("id") for q in g.params for nm, _, _ in pattern_names(q.pattern)} | declared_names(g.body)
        return any(n.get("k") == "name" and n.get("id") in names and n["id"] not in own for n in self._tree(g))

    # -- completions -------------------------------------------------------------------------

    def record_completion(self, e, p) -> None:
        r = self.res
        if self.env.guard is not None and self.env.guard.completion(self, e, p):
            return
        r.completes = True
        proof, promise = p, False
        if not proof and e is not None:
            v = self.verified(e, ret=True)
            if v:
                proof, promise = v.desc, v.promise
        if promise:
            r.returns_promise = True
        if proof:
            return
        if e is not None and self.pr.term(e):
            r.term_completion = True  # a truthy result proves it, but completing does not
        elif falsy_literal(e):
            r.falsy_completion = True
        else:
            r.unproven_completion = True

    # -- statements ----------------------------------------------------------------------------

    def hoist(self, stmts) -> None:
        """Function declarations in code that does not run can still be called from code that does."""
        for n in nodes(stmts):
            if n.get("k") == "var" and (n.get("init") or {}).get("k") == "func":
                self.run_nested(n["init"].get("ref"), self.scope.entry)

    def block(self, stmts, p):
        falls = True
        for i, s in enumerate(stmts or []):
            if not falls:
                self.hoist(stmts[i:])
                break
            falls, p = self.stmt(s, p)
        return falls, p

    def verified(self, e, ret=False):
        return verifiers.verification(self, e, ret)

    def stmt(self, s, p):
        k = s.get("k")
        if k == "expr":
            self.top_expr(s["e"], p)
            if self.env.guard is not None and self.env.guard.ends(self, s["e"]):
                return False, p
            if self.env.koa:
                ends, got = self._context_exit(s["e"])
                if ends:
                    return False, p
                p = p or got
            return True, p or self._proof_of(s["e"])
        if k == "var":
            init = s.get("init")
            if init is not None:
                if init.get("k") == "func":
                    self.run_nested(init.get("ref"), self.scope.entry)  # hoisted declaration
                else:
                    self.ev(init, p)
            if self.env.guard is not None:  # defaults and computed keys of a pattern run too
                for part in default_values(s.get("pattern")):
                    self.ev(part, p)
            return True, p or (self._proof_of(init) if init is not None else None)
        if k == "assign":
            self.ev(s.get("target"), p)
            self.ev(s.get("value"), p)
            self.on_assign(s.get("target"), s.get("value"), p, s.get("line", 0), s.get("op", "="))
            return True, p or self._proof_of(s.get("value"))
        if k == "return":
            e = s.get("e")
            if e is not None:
                self.top_expr(e, p, ret=True)
            if self.scope.top and not (self.env.koa and self._context_exit(e)[0]):
                self.record_completion(e, p)
            return False, p
        if k == "throw":
            self.ev(s.get("e"), p)
            return False, p
        if k == "if":
            return self.st_if(s, p)
        if k == "loop":
            for h in s.get("head") or []:
                self.ev(h, p)
            self.block(s.get("body"), p)
            return True, p
        if k == "switch":
            self.ev(s.get("e"), p)
            for c in s.get("cases") or []:
                if c.get("test") is not None:
                    self.ev(c["test"], p)
                self.block(c.get("body"), p)
            return True, p
        if k == "try":
            return self.st_try(s, p)
        if k == "block":
            return self.block(s.get("body"), p)
        self.ev(s, p)
        return True, p

    def _context_call(self, e, name):
        """The call `e` when it is `<context>.<name>(..)` on this function's own context."""
        call, _ = unwrap_await(e)
        if not isinstance(call, dict) or call.get("k") != "call":
            return None
        callee = call.get("callee") or {}
        base = callee.get("obj") or {}
        if callee.get("k") == "member" and callee.get("prop") == name and is_name(base) \
                and base.get("id") in self.scope.req:
            return call
        return None

    def _context_exit(self, e):
        """(does the path end, what is proven after it) for a whole statement `e`: `ctx.throw(..)`,
        `ctx.assert(x, ..)`, `x || ctx.throw(..)` and `x && ctx.throw(..)`."""
        if not isinstance(e, dict):
            return False, None
        if self._context_call(e, "throw"):
            return True, None
        call = self._context_call(e, "assert")
        if call:
            args = call.get("args") or []
            return False, self.pr.imp(args[0], True) if args else None
        if e.get("k") == "bin" and e.get("op") in ("||", "&&") and self._context_call(e.get("r"), "throw"):
            return False, self.pr.imp(e.get("l"), e["op"] == "||")
        return False, None

    def _proof_of(self, e):
        v = self.verified(e) if e is not None else None
        return v.desc if v else None

    def st_if(self, s, p):
        cond = s.get("cond")
        self.ev(cond, p)
        lit = literal_bool(cond)
        outcomes = []
        if lit is not False:
            outcomes.append(self.block(s.get("then"), p or self.pr.imp(cond, True)))
        else:
            self.hoist(s.get("then"))
        if lit is not True:
            outcomes.append(self.block(s.get("else"), p or self.pr.imp(cond, False)))
        else:
            self.hoist(s.get("else"))
        live = [q for falls, q in outcomes if falls]
        if not live:
            return False, p
        return True, (live[0] if all(live) else None)

    def st_try(self, s, p):
        live = []
        falls, q = self.block(s.get("body"), p)
        if falls:
            live.append(q)
        if s.get("catch") is not None:
            saved = self.scope
            name = s.get("param") or ""
            hide = {name}
            self.scope = Scope(saved.fn, saved.req - hide, saved.res - hide, saved.derived - hide,
                               saved.terms - hide, saved.falsy_err - hide,
                               saved.entry, saved.top, saved.params - hide)
            try:
                falls, q = self.block(s["catch"], p)
            finally:
                self.scope = saved
            if falls:
                live.append(q)
        if s.get("finally") is not None:
            falls, _ = self.block(s["finally"], p)
            if not falls:
                return False, p
        if not live:
            return False, p
        return True, (live[0] if all(live) else None)

    def top_expr(self, e, p, ret=False) -> None:
        """An expression that is a whole statement or returned value: `jwt.verify(.., callback)`
        is evaluated with the callback facts, anything else normally."""
        call, awaited = unwrap_await(e)
        if isinstance(call, dict) and call.get("k") == "call" and not awaited:
            idx = verifiers.callback_form(self, call)
            if idx is not None:
                self.ev(call.get("callee"), p)
                for i, a in enumerate(call["args"]):
                    if i != idx:
                        self.ev(a, p)
                self.run_nested(call["args"][idx].get("ref"), p, falsy_idx=0, term_idx=1)
                return
        self.ev(e, p)

    # -- expressions -----------------------------------------------------------------------------

    def ev(self, e, p) -> None:
        if isinstance(e, list):
            for x in e:
                self.ev(x, p)
            return
        if not isinstance(e, dict):
            return
        if self.env.guard is not None and self.env.guard.visit(self, e, p):
            return
        k = e.get("k")
        if k == "name":
            if self.is_sink(e):
                self.sink_hit(e, p)
        elif k == "func":
            self.run_nested(e.get("ref"), p)
        elif k == "class":
            self.class_expr(e, p)
        elif k == "call":
            self.call(e, p)
        elif k == "bin" and e.get("op") in ("&&", "||", "??"):
            op, left = e["op"], e.get("l")
            self.ev(left, p)
            gate = self.pr.imp(left, True) if op == "&&" else self.pr.imp(left, False) if op == "||" else None
            self.ev(e.get("r"), p or gate)
        elif k == "cond":
            test = e.get("test")
            self.ev(test, p)
            self.ev(e.get("then"), p or self.pr.imp(test, True))
            self.ev(e.get("else"), p or self.pr.imp(test, False))
        elif k == "assignx":
            self.ev(e.get("target"), p)
            self.ev(e.get("value"), p)
            self.on_assign(e.get("target"), e.get("value"), p, e.get("line", 0))
        elif k == "unary" and e.get("op") in ("++", "--"):
            self.on_update(e, p)
            self.ev(e.get("e"), p)
        else:
            for v in e.values():
                if isinstance(v, (dict, list)):
                    self.ev(v, p)

    def class_expr(self, e, p) -> None:
        c = find_class(self.file, e.get("ref"))
        if c is None:
            self.cannot_track(e.get("line", 0), "a class body could not be read")
            return
        self.ev(c.extends, p)
        self.ev(c.decorators, p)
        for fld in c.fields:
            self.ev(fld.get("init"), p)
            self.ev(fld.get("decorators"), p)
        for fid in c.methods:
            self.run_nested(fid, p)

    # -- calls ---------------------------------------------------------------------------------------

    def is_error_arg(self, a) -> bool:
        """An argument that makes `next(x)` an error, never a pass-through to the route: a `new`
        expression (always an object) or a call that resolves to `http-errors` (its default export
        or any member). Any other value may be undefined, which Express reads as "no error"."""
        k = a.get("k")
        if k == "new":
            return True
        if k == "call":
            found = origins(self.model, self.rel, a, self.scope.fn)
            return bool(found) and all(o.kind == "call" and o.key.startswith("npm:http-errors#") for o in found)
        return False

    def call(self, e, p) -> None:
        callee, args = e.get("callee") or {}, e.get("args") or []
        self.on_call_write(e, p)
        if self.is_sink(callee):
            if len(args) == 1 and self.error_next and self.is_error_arg(args[0]):
                self.ev(args, p)  # next(<error>) never reaches the route
                return
            if len(args) == 1 and is_name(args[0]) and args[0].get("id") in self.scope.falsy_err:
                # next(err) in a verifier or delegated callback passes only when the error is empty
                self.sink_hit(callee, "an empty callback error", call=True)
                return
            self.sink_hit(callee, p, call=True)
        else:
            self.ev(callee, p)
        idxs = self.delegation(e)
        if idxs:
            self.res.delegations += 1
        for i, a in enumerate(args):
            if i in idxs and self.is_sink(a):
                self.sink_hit(a, "a protective middleware")
            elif i in idxs and a.get("k") == "func":
                self.run_nested(a.get("ref"), p, falsy_idx=0)
            else:
                self.ev(a, p)

    def delegation(self, e) -> tuple:
        """The argument positions of call `e` that receive this function's `next` for a protective
        middleware, only when the callee gets the caller's own request in the position of its
        request parameter (and no spread shifts the positions)."""
        hook = self.env.delegate
        args = e.get("args") or []
        if hook is None or not any(is_name(a) and a.get("id") in self.scope.req for a in args):
            return ()
        d = hook(e, self.scope.fn)
        if not d:
            return ()
        nexts, req = (d.nexts, d.req) if isinstance(d, Delegation) else (tuple(d), 0)
        last = max((req,) + tuple(nexts))
        if len(args) <= last or any(a.get("k") == "spread" for a in args[:last + 1]):
            return ()
        if not (is_name(args[req]) and args[req].get("id") in self.scope.req):
            return ()
        return tuple(nexts)

    # -- nested functions ---------------------------------------------------------------------------------

    def run_nested(self, ref, p, falsy_idx=None, term_idx=None) -> None:
        g = self.file.function(ref) if ref else None
        if g is None:
            self.cannot_track(0, "a function body could not be read")
            return
        if ref in self.active:
            return
        if len(self.active) >= MAX_NESTED:
            self.cannot_track(g.line, "functions are nested too deeply")
            return
        s = self.scope
        own = [q.name for q in g.params]
        inner = declared_names(g.body)
        hidden = {n for n in own if n} | {nm.get("id") for q in g.params for nm, _, _ in pattern_names(q.pattern)} | inner
        lost = self.lost(g.id, g.body)  # assigned in the callback: no longer what it was
        hidden |= lost
        falsy, terms = s.falsy_err - hidden, s.terms - hidden
        if falsy_idx is not None and falsy_idx < len(own) and own[falsy_idx] and own[falsy_idx] not in inner | lost:
            falsy = falsy | {own[falsy_idx]}
        if term_idx is not None and term_idx < len(own) and own[term_idx] and own[term_idx] not in inner | lost:
            terms = terms | {own[term_idx]}
        self.ev([q.pattern for q in g.params], p)  # default values
        self.ev(g.decorators, p)
        self.active.add(ref)
        req, res, params = s.req - hidden, s.res - hidden, frozenset()
        if self.env.collect:  # every parameter may be a request, a response or a context
            mine = ({n for n in own if n} | {nm.get("id") for q in g.params for nm, _, _ in pattern_names(q.pattern)})
            req, res = req | (mine - lost), res | (mine - lost)
            params = (s.params - inner) | mine
        self.scope = Scope(g, req, res, s.derived - hidden, terms, falsy, p, False, params)
        try:
            self.block(g.body, p)
        finally:
            self.scope = s
            self.active.discard(ref)

    # -- first-party helpers --------------------------------------------------------------------------------

    def helper_runs(self, call):
        """[(function, Result)] for the first-party functions a call may reach, each analysed with
        the request arguments mapped to its parameters; None when any cannot be analysed."""
        if self.depth >= MAX_HELPER_DEPTH:
            return None
        found = origins(self.model, self.rel, call.get("callee") or {}, self.scope.fn)
        if self.env.guard is not None:
            found = self.env.guard.unwrap(found)
        if not found or any(o.kind != "func" for o in found):
            return None
        runs = []
        for o in found:
            target = self.model.ir.get(o.file)
            h = target.function(o.key) if target and not target.too_deep else None
            res = self._run_helper(o.file, h, call) if h is not None else None
            if res is None:
                return None
            runs.append((h, res))
        return runs

    def _rest(self, rel, h, name: str) -> bool:
        """Is the last parameter `...name`? The IR does not say. A `...name` elsewhere in the function
        also counts: that only takes more of the arguments for the value, which proves less."""
        source = "\n".join(read_lines(self.model, rel)[h.line - 1:h.end_line or h.line])
        # only comments and space may stand between: what follows the name can be any type
        return re.search(r"\.\.\.(?:\s|/\*(?:(?!\*/).)*\*/|//[^\n]*\n)*%s(?![\w$])" % re.escape(name),
                         source, re.DOTALL) is not None

    def _run_helper(self, rel, h, call):
        req, res, derived = set(), set(), set()
        args, here = call.get("args") or [], None
        for at, (q, a) in enumerate(zip(h.params, args)):
            if a.get("k") == "spread":
                break
            if not q.name:
                continue
            if is_name(a) and a.get("id") in self.scope.req:
                req.add(q.name)
            elif is_name(a) and a.get("id") in self.scope.res:
                res.add(q.name)
            # a guard may also tell that a local value comes from the request
            derives = getattr(self.env.guard, "derives", None)
            if self.pr.contains_request(a) or derives and derives(self, a):
                derived.add(q.name)
                here = here or self.pr.returns()
                given = args[at:] if at == len(h.params) - 1 and self._rest(rel, h, q.name) else [a]
                derived.update(self.pr.passed_on(q.name, given, q.pattern, here))
        client = self.env.guard.client_params(self, h, call) if self.env.guard is not None else frozenset()
        key = (rel, h.id, tuple(sorted(req)), tuple(sorted(res)), tuple(sorted(derived)), client, self.env.style,
               self.env.poison, self.env.bad, self.env.bad_all, self.depth,
               self.env.guard.key if self.env.guard is not None else None, self.env.koa)
        memo = self.model.cache.setdefault("jsflow_helpers", {})
        if (rel, h.id) in self.stack or (rel, h.id) == (self.rel, self.top_fn.id):
            return None
        if key in memo:
            out = memo[key]
        else:
            env = Env(self.env.style, frozenset(req), frozenset(res), frozenset(derived), poison=self.env.poison,
                      bad=self.env.bad, bad_all=self.env.bad_all, guard=self.env.guard, client=client,
                      koa=self.env.koa)
            memo[key] = None  # a cycle through the same call shape finds no proof
            out = memo[key] = run(self.model, rel, h, sinks=frozenset(), env=env, _depth=self.depth + 1,
                                  _stack=self.stack + ((self.rel, self.top_fn.id),))
        if out is not None:
            self.res.files += [f for f in out.files if f not in self.res.files]
            self.res.refused |= out.refused
            self.res.evidence |= out.evidence
        return out

    # -- writes to request state (recorded only while building the write index, see writes.py) ----------

    def trusted_value(self, e, depth=0) -> bool:
        """May `e` be written to request state anywhere? Only `null`, `undefined`, `false`, the result
        of a library verifier call, a term, a local whose every definition is one of these, and `?:`,
        `||` and `??` of them (for `&&`, its right side). Request data, parameters, objects, strings,
        numbers, `true`, imported values and calls are not trusted, not even a call that gets no
        request data (`req.user = makeGuest()`)."""
        if not isinstance(e, dict) or depth > 6:
            return False
        k = e.get("k")
        if k == "null" or is_undefined(e) or literal_bool(e) is False:
            return True
        if k == "await":
            return self.trusted_value(e.get("e"), depth + 1)
        if k == "cond":
            return self.trusted_value(e.get("then"), depth + 1) and self.trusted_value(e.get("else"), depth + 1)
        if k == "bin" and e.get("op") in ("||", "??"):
            return self.trusted_value(e.get("l"), depth + 1) and self.trusted_value(e.get("r"), depth + 1)
        if k == "bin" and e.get("op") == "&&":
            return self.trusted_value(e.get("r"), depth + 1)
        if verifiers.library_verification(self, e) or self.pr.term(e):
            return True
        if k == "name":
            got = self.locals.values(e)
            if got is not None:
                vals, complete = got
                return complete and bool(vals) and all(self.trusted_value(v, depth + 1) for v in vals)
        return False

    def request_like(self, x, depth=0) -> bool:
        """Does `x` count as an object whose properties are request state: a function parameter, a
        local that comes from one, `this.<anything>`, or a chain that ends in req, request, raw, ctx,
        context, session, locals or state? (It need not be provably the request.)"""
        if not isinstance(x, dict) or depth > 4:
            return depth > 4
        k = x.get("k")
        if k == "name":
            ident = x.get("id")
            if ident in writes.STATE_HOLDERS or ident in self.scope.params:
                return True
            if ident == "this":  # a plain function may be called with the request as `this`
                return self.scope.fn.class_ is None
            got = self.locals.values(x)
            if got is None:
                return False
            vals, complete = got
            return not complete or any(self.request_like(v, depth + 1) for v in vals)
        if k == "member":
            base, _ = chain(x)
            return prop_of(x) in writes.STATE_HOLDERS or is_name(base, "this")
        if k in ("await", "assignx"):
            return self.request_like(x.get("e") if k == "await" else x.get("value"), depth + 1)
        return False

    def wild_object(self, x, depth=0) -> bool:
        """Does a write with a key that cannot be read go to every name? When `x` is a chain that
        ends in one of the state holders, or a parameter that some call site in the project passes
        a request, a context or a session chain for (one level)."""
        if not isinstance(x, dict) or depth > 4:
            return False
        k = x.get("k")
        if k == "name":
            ident = x.get("id")
            if ident in writes.STATE_HOLDERS:
                return True
            fn = self.scope.fn
            idx = next((i for i, q in enumerate(fn.params) if q.name == ident), None)
            if idx is not None:
                return writes.param_gets_request(self.model, self.rel, fn, idx)
            got = self.locals.values(x)
            if got is not None and got[1]:
                return any(self.wild_object(v, depth + 1) for v in got[0])
            return False
        if k == "member":
            return prop_of(x) in writes.STATE_HOLDERS
        return False

    @staticmethod
    def is_context(x) -> bool:
        """A context or session chain by name (`c`, `ctx`, `req.session`, ...)."""
        if not isinstance(x, dict):
            return False
        return (x.get("k") == "name" and x.get("id") in writes.CONTEXT_NAMES) or             (x.get("k") == "member" and prop_of(x) in writes.CONTEXT_NAMES)

    def write(self, names, value, p, line, trusted=None) -> None:
        if not self.env.collect:
            return
        if trusted is None:
            trusted = bool(p) or self.trusted_value(value)
        self.res.writes.append(Write(None if names is None else frozenset(names), trusted, line))

    def _member_targets(self, t):
        """The member expressions an assignment target writes (destructuring patterns included)."""
        if not isinstance(t, dict):
            return
        k = t.get("k")
        if k == "member":
            yield t
        elif k == "obj":
            for pr in t.get("props") or []:
                yield from self._member_targets(pr.get("value"))
        elif k == "arr":
            for it in t.get("items") or []:
                yield from self._member_targets(it)
        elif k in ("spread",):
            yield from self._member_targets(t.get("e"))
        elif k == "assignx":
            yield from self._member_targets(t.get("target"))

    def write_member(self, t, value, p, line, op="=") -> None:
        """`X.N = v` and `X[key] = v` for the member expression `t`."""
        x, prop = t.get("obj"), prop_of(t)
        if prop is None:
            if self.wild_object(x):
                self.write(None, value, p, line, trusted=bool(p))
            return
        if not self.request_like(x):
            return
        names = None if prop == "__proto__" else {prop}  # a new prototype may supply any property
        simple = op in ("=", "||=", "??=", "&&=")
        self.write(names, value, p, line, trusted=bool(p) or (simple and self.trusted_value(value)))

    def on_assign(self, target, value, p, line, op="=") -> None:
        if self.env.guard is not None:
            self.env.guard.write(self, target, p, line, value)
        if not self.env.collect:
            return
        for t in self._member_targets(target):
            self.write_member(t, value if t is target else None, p, line, op)

    def on_update(self, e, p) -> None:
        """`req.user++` is a write whose value is a number."""
        if self.env.guard is not None:
            self.env.guard.write(self, e.get("e"), p, e.get("line", 0))
        if self.env.collect and isinstance(e.get("e"), dict) and e["e"].get("k") == "member":
            self.write_member(e["e"], None, p, e.get("line", 0), "++")

    def _keys(self, e):
        """The keys of an object literal, or None when they cannot all be read."""
        if not isinstance(e, dict) or e.get("k") != "obj":
            return None
        props = e.get("props") or []
        if any(pr.get("spread") or pr.get("key") is None for pr in props):
            return None
        return [(pr["key"], pr.get("value")) for pr in props]

    def on_call_write(self, e, p) -> None:
        """`Object.assign(req, {...})`, `Object.defineProperty(req, 'k', d)`, `Reflect.set(req, 'k', v)`
        and `c.set('k', v)` write request state like an assignment does."""
        if not self.env.collect:
            return
        callee, args = e.get("callee") or {}, e.get("args") or []
        if callee.get("k") != "member" or not args:
            return
        name, line, base = prop_of(callee), e.get("line", 0), callee.get("obj")
        in_object = is_name(base, "Object")
        if in_object and name == "assign":
            if self.request_like(args[0]):
                for src in args[1:]:
                    keys = self._keys(src)
                    if keys is None:
                        self.write(None, src, p, line)
                    else:
                        for key, val in keys:
                            self.write({key}, val, p, line)
        elif (in_object or is_name(base, "Reflect")) and name in ("defineProperty", "set") and len(args) >= 3:
            if self.request_like(args[0]):
                key = args[1]
                self.write({key["v"]} if key.get("k") == "str" else None, args[-1], p, line)
        elif in_object and name == "defineProperties" and len(args) >= 2:
            if self.request_like(args[0]):
                keys = self._keys(args[1])
                self.write(None if keys is None else {k for k, _ in keys}, args[1], p, line)
        elif in_object and name == "setPrototypeOf":
            if self.request_like(args[0]):
                self.write(None, args[-1], p, line)
        elif name in ("__defineGetter__", "__defineSetter__") and len(args) >= 2:
            if self.request_like(base):
                self.write({args[0]["v"]} if args[0].get("k") == "str" else None, args[1], p, line)
        elif name == "set" and len(args) >= 2 and not is_name(base, "Reflect"):
            if args[0].get("k") == "str":
                if self.request_like(base):
                    self.write({args[0]["v"]}, args[1], p, line)
            elif self.wild_object(base) or self.is_context(base):  # an unreadable key on a context or session
                self.write(None, args[1], p, line)
