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
* A labelled `break`/`continue` (the frontends keep them as an `unknown` statement) makes every
  statement list that contains one prove nothing to the code after it.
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

from dataclasses import dataclass, field
from typing import Callable

from checks.jsengine import poison, verifiers
from checks.jsengine.bindings import origins
from checks.jsengine.exprs import (assigned_names, chain, declared_names, falsy_literal, is_name,
                                   literal_bool, nodes, pattern_names, unwrap_await)
from checks.jsengine.ir import FunctionIR
from checks.jsengine.localdefs import find_class, index_for
from checks.jsengine.proof import Prover
from checks.jsengine.throws import may_throw_nothing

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
    poison   consult the project's poisoned state (False only while building that index).
    """

    style: str = "express"
    req: frozenset = frozenset({"req"})
    res: frozenset = frozenset({"res"})
    derived: frozenset = frozenset()
    terms: frozenset = frozenset()
    falsy_err: frozenset = frozenset()
    delegate: Callable | None = None
    poison: bool = True


@dataclass(frozen=True)
class Delegation:
    """What a protective middleware that is called with the request looks like at the call site:
    `req` is the argument position of its request (or context) parameter, which must receive the
    caller's own request; `nexts` are the positions of its `next` parameter."""

    nexts: tuple
    req: int = 0


@dataclass
class Write:
    path: tuple  # below the request, context or response parameter
    value: dict | None
    proven: bool
    line: int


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


@dataclass
class Scope:
    fn: FunctionIR
    req: frozenset
    res: frozenset
    derived: frozenset
    terms: frozenset
    falsy_err: frozenset
    catch: tuple
    entry: str | None  # `proven` at the start of this function
    top: bool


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
        self.removed: frozenset = frozenset()
        self.active: set = set()
        self.error_next = env.style == "express" and len(fn.params) == 3
        self._jumps: dict[int, bool] = {}
        self._lost: dict = {}
        self.sink_syms, self.shadowed, self.name_level = self._sink_info()
        self.res = Result()
        self.scope: Scope

    # -- running -------------------------------------------------------------------------

    def execute(self, proven) -> Result:
        start = proven if isinstance(proven, str) else ("assumed" if proven else None)
        self._pass(start)
        if self.env.poison and self.res.writes:
            removed = self._removals()
            if removed:
                self.removed = removed
                self._pass(start)
        return self.res

    def _pass(self, start) -> None:
        self.res = Result(files=[self.rel])
        fn = self.top_fn
        # a parameter that is assigned anywhere in the function (nested functions included) can hold
        # anything: it is no longer the request, the context, an error or a decoded token
        hidden = declared_names(fn.body) | self.lost(fn.id, fn.body)
        env = self.env
        self.scope = Scope(fn, env.req - hidden, env.res - hidden, env.derived - hidden, env.terms - hidden,
                           env.falsy_err - hidden, (), start, True)
        self._check_untrackable()
        for q in fn.params:
            self.ev(q.pattern, start)  # default values are evaluated when the function is called
        falls, p = self.block(fn.body, start)
        if falls:
            self.record_completion(None, p)

    def _removals(self) -> frozenset:
        """State the analysed function overwrites with something that is not proof (and not at a
        point where the request is already proven): it is no longer a term."""
        out = set()
        for w in self.res.writes:
            if not w.proven and not (w.value is not None and self.value_ok(w.value)):
                out.add(w.path)
        return frozenset(out)

    def value_ok(self, v, depth=0) -> bool:
        """A value that is a term or the result of a verification."""
        if not isinstance(v, dict) or depth > 4:
            return False
        if self.pr.term(v) or self.verified(v):
            return True
        core, _ = unwrap_await(v)
        if core.get("k") == "member":
            return self.value_ok(core.get("obj"), depth + 1)
        if core.get("k") == "name":
            d = self.locals.definition(core)
            return d is not None and self.value_ok(d, depth + 1)
        return False

    def usable_state(self, path: tuple) -> bool:
        if any(path[:len(w)] == w for w in self.removed):
            return False
        return not (self.env.poison and poison.is_poisoned(self.model, path))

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

    def has_jump(self, stmts) -> bool:
        key = id(stmts)
        if key not in self._jumps:
            self._jumps[key] = any(
                n.get("k") == "unknown" and str(n.get("text", "")).lstrip().startswith(("break ", "continue "))
                for n in nodes(stmts))
        return self._jumps[key]

    def hoist(self, stmts) -> None:
        """Function declarations in code that does not run can still be called from code that does."""
        for n in nodes(stmts):
            if n.get("k") == "var" and (n.get("init") or {}).get("k") == "func":
                self.run_nested(n["init"].get("ref"), self.scope.entry)

    def block(self, stmts, p):
        start, falls = p, True
        for i, s in enumerate(stmts or []):
            if not falls:
                self.hoist(stmts[i:])
                break
            falls, p = self.stmt(s, p)
        if self.has_jump(stmts):
            p = start  # a labelled jump may skip anything in this list
        return falls, p

    def verified(self, e, ret=False):
        return verifiers.verification(self, e, ret)

    def stmt(self, s, p):
        k = s.get("k")
        if k == "expr":
            self.top_expr(s["e"], p)
            return True, p or self._proof_of(s["e"])
        if k == "var":
            init = s.get("init")
            if init is not None:
                if init.get("k") == "func":
                    self.run_nested(init.get("ref"), self.scope.entry)  # hoisted declaration
                else:
                    self.ev(init, p)
            return True, p or (self._proof_of(init) if init is not None else None)
        if k == "assign":
            self.ev(s.get("target"), p)
            self.ev(s.get("value"), p)
            self.on_assign(s.get("target"), s.get("value"), p, s.get("line", 0))
            return True, p or self._proof_of(s.get("value"))
        if k == "return":
            e = s.get("e")
            if e is not None:
                self.top_expr(e, p, ret=True)
            if self.scope.top:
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
            # a catch parameter that is assigned in the handler is no longer the caught error
            kept = () if name in assigned_names(tree_body(self.file, s["catch"])) else (name,)
            self.scope = Scope(saved.fn, saved.req - hide, saved.res - hide, saved.derived - hide,
                               saved.terms - hide, saved.falsy_err - hide, saved.catch + kept,
                               saved.entry, saved.top)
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
        expression (always an object), a call that resolves to `http-errors` (its default export or
        any member), or the parameter of the enclosing `catch` when nothing in the project throws or
        rejects with nothing. Any other value may be undefined, which Express reads as "no error"."""
        k = a.get("k")
        if k == "new":
            return True
        if k == "call":
            found = origins(self.model, self.rel, a, self.scope.fn)
            return bool(found) and all(o.kind == "call" and o.key.startswith("npm:http-errors#") for o in found)
        return k == "name" and a.get("id") in self.scope.catch and not may_throw_nothing(self.model)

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
        self.scope = Scope(g, s.req - hidden, s.res - hidden, s.derived - hidden, terms, falsy,
                           tuple(c for c in s.catch if c not in hidden), p, False)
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
        if not found or any(o.kind != "func" for o in found):
            return None
        runs = []
        for o in found:
            target = self.model.ir.get(o.file)
            h = target.function(o.key) if target else None
            res = self._run_helper(o.file, h, call) if h is not None else None
            if res is None:
                return None
            runs.append((h, res))
        return runs

    def _run_helper(self, rel, h, call):
        req, res, derived = set(), set(), set()
        for q, a in zip(h.params, call.get("args") or []):
            if a.get("k") == "spread":
                break
            if not q.name:
                continue
            if is_name(a) and a.get("id") in self.scope.req:
                req.add(q.name)
            elif is_name(a) and a.get("id") in self.scope.res:
                res.add(q.name)
            if self.pr.contains_request(a):
                derived.add(q.name)
        key = (rel, h.id, tuple(sorted(req)), tuple(sorted(res)), tuple(sorted(derived)), self.env.style,
               self.env.poison, self.depth)
        memo = self.model.cache.setdefault("jsflow_helpers", {})
        if (rel, h.id) in self.stack or (rel, h.id) == (self.rel, self.top_fn.id):
            return None
        if key in memo:
            out = memo[key]
        else:
            env = Env(self.env.style, frozenset(req), frozenset(res), frozenset(derived), poison=self.env.poison)
            memo[key] = None  # a cycle through the same call shape finds no proof
            out = memo[key] = run(self.model, rel, h, sinks=frozenset(), env=env, _depth=self.depth + 1,
                                  _stack=self.stack + ((self.rel, self.top_fn.id),))
        if out is not None:
            self.res.files += [f for f in out.files if f not in self.res.files]
        return out

    # -- writes to request state -----------------------------------------------------------------------------------

    def site_of(self, target, depth=0):
        """The path below the request or response parameter that an assignment target writes
        (a local alias of the parameter is followed); None for any other target."""
        base, props = chain(target)
        if None in props:
            props = props[:props.index(None)]
        while is_name(base) and depth <= 3:
            ident = base["id"]
            if ident in self.scope.req or ident in self.scope.res:
                return props
            d = self.locals.definition(base)
            if d is None:
                return None
            base2, props2 = chain(d)
            if None in props2:
                props2 = props2[:props2.index(None)]
            base, props, depth = base2, props2 + props, depth + 1
        return None

    def record(self, target, extra: tuple, value, p, line) -> None:
        site = self.site_of(target)
        if site is not None:
            self.res.writes.append(Write(site + extra, value, bool(p), line))

    def on_assign(self, target, value, p, line) -> None:
        if isinstance(target, dict) and target.get("k") == "member":
            self.record(target, (), value, p, line)

    def on_call_write(self, e, p) -> None:
        """`Object.assign(req, {...})`, `Object.defineProperty(req, 'k', d)`, `Reflect.set(req, 'k', v)`
        and `c.set('k', v)` write request state like an assignment does."""
        callee, args = e.get("callee") or {}, e.get("args") or []
        if callee.get("k") != "member" or not args:
            return
        name, line, base = callee.get("prop"), e.get("line", 0), callee.get("obj")
        if is_name(base, "Object") and name == "assign":
            for src in args[1:]:
                props = src.get("props") or []
                if src.get("k") == "obj" and not any(pr.get("spread") or pr.get("key") is None for pr in props):
                    for pr in props:
                        self.record(args[0], (pr["key"],), pr.get("value"), p, line)
                else:
                    self.record(args[0], (), src, p, line)
        elif (is_name(base, "Object") and name == "defineProperty") or (is_name(base, "Reflect") and name == "set"):
            key = args[1] if len(args) > 1 else {}
            self.record(args[0], (key["v"],) if key.get("k") == "str" else (), args[-1], p, line)
        elif is_name(base, "Object") and name == "defineProperties":
            self.record(args[0], (), args[-1], p, line)
        elif name == "set" and len(args) >= 2 and not is_name(base, "Reflect"):
            self.record(base, ("var", args[0]["v"]) if args[0].get("k") == "str" else ("var",), args[1], p, line)
