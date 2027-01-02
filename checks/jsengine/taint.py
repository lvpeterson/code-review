"""Follows request data through the first-party code to the sinks of the tables.

Every function is walked with its parameters as placeholders (a route handler with the request), which
gives a summary: what it returns, what it stores outside itself and which parameters reach a sink. A
call of a first-party function applies the summary to the arguments. Summaries are walked again until
nothing changes, then once more to collect the flows.

A flow is certain only when nothing on the way is in doubt. What cannot be followed keeps the taint and
says why; a sink whose value is neither constant nor traced is reported without a source.
"""
from __future__ import annotations


from checks.jsengine import project
from checks.jsengine import taint_doubts as D
from checks.jsengine import taint_values as V
from checks.jsengine.common import read_lines
from checks.jsengine.taint_calls import Calls, _shifted
from checks.jsengine.taint_scope import program_of
from checks.jsengine.taint_sources import Request, decorated, entries, handler_params
from checks.jsengine.taint_types import Flow, Model, Sanitizer, Sink
from checks.jsengine.taint_guards import narrow, path_of
from checks.jsengine.ir import _walk

MAX_WALKS = 40  # walks of one function before the fixed point gives up on it
COARSE_WALKS = 10  # after so many its values are kept less precise, so that they settle
NODE_BUDGET = 4_000_000  # expressions and statements evaluated for one project; more for a very large one
JOIN_BUDGET = 40_000_000  # traces joined, whatever the number of nodes
NODES_EACH = 400  # and this many for each function, where that is more
MAX_EXPR_DEPTH = 120
MAX_FLOWS_PER_SITE = 20
GAPS_APART = 3  # from so many more of one kind in a file, its gaps are listed as one
_TURNS = {1: 6, 2: 2}  # walks of a loop body, by how deeply it is nested
_DEAD = "the code at this place cannot run as written"


class _Budget(Exception):
    pass


class Summary:
    def __init__(self):
        self.ret = V.CONST
        self.records: dict = {}  # key -> (sink, file, line, value of parameters, doubts, under_where)
        self.writes: dict = {}  # cell -> value stored there that depends on a parameter
        self.param_writes: dict = {}  # (index, path) -> value stored into an argument
        self.throws = False

    def signature(self):
        return (V.signature(self.ret),
                frozenset((k, V.signature(r[3]), bool(r[4])) for k, r in self.records.items()),
                frozenset((k, V.signature(v)) for k, v in self.writes.items()),
                frozenset((k, V.signature(v)) for k, v in self.param_writes.items()), self.throws)


def _own_parameters(v: V.Val, known) -> V.Val:
    """`v` without the parameters of functions that are not `known`; that something was there stays visible."""
    if all(t.src[0] != "p" or known(t.src[1]) for t in V.flatten(v)[0].values()):
        return v
    return V.join(V.map_traces(v, lambda t: t if t.src[0] != "p" or known(t.src[1]) else None),
                  V.unknown("a parameter of another function was stored here"))


class State:
    """The values of the local names on one path, and what is in doubt on it."""

    def __init__(self, env=None, poison=None, dead=False):
        self.env = env if env is not None else {}
        self.poison = poison if poison is not None else {}  # what was read -> why it is in doubt
        self.dead = dead

    def copy(self):
        return State(dict(self.env), dict(self.poison), self.dead)

    def merge(self, others: list):
        """This state after the paths `others` come together; those that left are not given."""
        if not others:
            self.dead = True
            return
        first = others[0]
        env, poison = dict(first.env), dict(first.poison)
        for o in others[1:]:
            for k, v in o.env.items():
                env[k] = v if k not in env else V.join(env[k], v)
            poison.update(o.poison)
        self.env, self.poison = env, poison
        self.dead = all(o.dead for o in others)


class Frame:
    """One walk of one function."""

    def __init__(self, solver, rel, fn):
        self.solver, self.rel, self.fn = solver, rel, fn
        self.summary = Summary()
        self.thrown: list = []
        self.depth = 0
        self.loops = 0
        self.mids: list = []  # for each open loop or `try`: what was held anywhere inside it

    def held(self, key, value):
        for seen in self.mids:
            seen[key] = V.join(seen[key], value) if key in seen else value


class Solver:
    def __init__(self, model, routes, sinks, sanitizers, models, keep_converted=False):
        self.keep_converted = keep_converted  # a number made of request data is still the client's choice
        self.model = model
        self.program = program_of(model)
        self.calls = Calls(self, sinks, sanitizers, models)
        self.entries = entries(model, routes)
        self.summaries: dict[str, Summary] = {}
        self.cells: dict = {}  # (function id, name) or ("this", class, field) or ("req", name) -> value
        self.readers: dict = {}  # cell or function id -> ids of the functions that read it
        self.changed: set = set()
        self.called: set = set()
        self.handed: dict = {}  # callback id, or (id, parameter index) -> the symbols it may be given
        self.sites: dict = {}  # site -> {source key: Flow}
        self.unknown_sites: dict = {}
        self.gaps: dict = {}
        self.collect = False
        self.nodes = 0
        self.walks: dict = {}  # function id -> how often the fixed point walked it
        functions = len(self.program.functions)
        self.node_limit = max(NODE_BUDGET, NODES_EACH * functions)
        self.join_limit = V.Work.done + JOIN_BUDGET
        self.queue: list = []  # positions in `order`
        self.queued: set = set()
        self.order = self.program.order()
        self.position = {fid: i for i, fid in enumerate(self.order)}
        self.refusals = D.refusals(model, routes, self.entries)
        self.app_sanitizer = D.app_sanitizer(model)
        self.instances = D.instances(self.program)
        self.aliases = D.aliases(self.program)

    # -- the fixed point ------------------------------------------------------

    def queue_up(self, fid):
        if fid not in self.queued and fid in self.program.functions:
            self.queued.add(fid)
            self.queue.append(self.position[fid])

    def hand_on(self, key, syms):
        if not syms <= self.handed.get(key, frozenset()):
            self.handed[key] = self.handed.get(key, frozenset()) | syms
            self.queue_up(key[0] if isinstance(key, tuple) else key)

    def solve(self):
        order = self.order
        walks = self.walks
        try:
            # module bodies once first, for the names they set up
            for rel in sorted(self.model.ir):
                if self.program.top(rel) in self.program.functions:
                    self.walk(self.program.top(rel))
            for fid in order:
                self.queue_up(fid)
            while self.queue:
                # in rounds: what changes meanwhile is taken together, or functions that call each other
                # are walked again for every single change
                batch, self.queue = sorted(self.queue), []
                for at in batch:
                    fid = order[at]
                    self.queued.discard(fid)
                    walks[fid] = walks.get(fid, 0) + 1
                    if walks[fid] > MAX_WALKS:
                        self.gap(fid, "the values did not settle; flows through this function may be missing")
                        continue
                    self.walk(fid)
            self.collect = True
            for fid in order:
                self.walk(fid)
        except _Budget:
            left = sorted(self.queued) or order
            for fid in left:
                self.gap(fid, "the work limit of the data-flow analysis was reached; this function was not followed")
            if not self.collect:  # what is known so far is still reported
                self.collect = True
                self.nodes = -self.node_limit // 4
                self.join_limit = V.Work.done + JOIN_BUDGET // 4
                try:
                    for fid in order:
                        self.walk(fid)
                except _Budget:
                    pass
        self.result = _results(self)

    def gap(self, fid, why):
        rel, fn = self.program.functions[fid]
        self.gaps.setdefault((rel, fn.line, why), None)

    def tick(self, n=1):
        self.nodes += n
        if self.nodes > self.node_limit or V.Work.done > self.join_limit:
            raise _Budget()

    def read_cell(self, frame, key) -> V.Val:
        self.readers.setdefault(key, set()).add(frame.fn.id)
        v = self.cells.get(key, V.CONST)
        scope = self.program.scope(frame.fn.id)

        v = _own_parameters(v, lambda f: f in scope)
        if key[0] == "this" and self.instances.get(key[1], 0) > 1:
            v = V.doubt(v, f"`{key[1][1]}` has more than one instance; which one holds this value is not followed")
        return v

    def write_cell(self, key, value: V.Val):
        # parameters no reader of this cell can know: keeping them would wake the readers for nothing
        if key[0] == "this":
            value = _own_parameters(value, lambda f: self.program.class_of(f) == key[1])
        elif key[0] in self.program.functions:
            value = _own_parameters(value, lambda f: f in self.program.scope(key[0]) or key[0] in self.program.scope(f))
        old = self.cells.get(key)
        new = value if old is None else V.join(old, value)
        if old is None or V.signature(old) != V.signature(new):
            self.cells[key] = new
            for fid in self.readers.get(key, ()):
                self.queue_up(fid)

    def summary(self, frame, fid) -> Summary | None:
        self.readers.setdefault(("fn", fid), set()).add(frame.fn.id)
        self.called.add(fid)
        return self.summaries.get(fid)

    def walk(self, fid):
        rel, fn = self.program.functions[fid]
        frame = Frame(self, rel, fn)
        try:
            self.run(frame)
        except RecursionError:
            self.gap(fid, "the code is nested too deeply to follow")
        old = self.summaries.get(fid)
        new = frame.summary
        if old is not None:  # summaries only grow
            new.ret = V.join(old.ret, new.ret)
            for k, r in old.records.items():
                now = new.records.get(k)
                if now is None:
                    new.records[k] = r
                elif now[3] is not r[3]:
                    new.records[k] = now[:3] + (V.join(r[3], now[3]),) + now[4:]
            for target, source in ((new.writes, old.writes), (new.param_writes, old.param_writes)):
                for k, v in source.items():
                    target[k] = V.join(target[k], v) if k in target else v
            new.throws = new.throws or old.throws
        if self.walks.get(fid, 0) > COARSE_WALKS:
            new.ret = V.coarser(new.ret)
            for k, r in new.records.items():
                new.records[k] = r[:3] + (V.coarser(r[3]),) + r[4:]
            for target in (new.writes, new.param_writes):
                for k, v in target.items():
                    target[k] = V.coarser(v)
        self.summaries[fid] = new
        if old is None or old.signature() != new.signature():
            for reader in self.readers.get(("fn", fid), ()):
                self.queue_up(reader)

    def run(self, frame):
        rel, fn = frame.rel, frame.fn
        state = State()
        entry = self.entries.get(fn.id)
        given = {}
        if entry is not None:
            given = handler_params(entry, rel, fn, lambda name, f=frame: self.request_attr(f, name))
        for i, p in enumerate(fn.params):
            value = given.get(i)
            if p.decorators:
                got = decorated(rel, fn, p, lambda d: self.program.decorator_name(rel, fn, d),
                                lambda t: self.program.checked_class(rel, t), read_lines(self.model, rel),
                                self.keep_converted)
                value = got if got is not None else (value or V.unknown("a decorated parameter"))
            if value is None:
                t = V.Trace(("p", fn.id, i), whole=True)
                value = V.traced(t).with_(
                    syms=self.handed.get(fn.id, frozenset()) | self.handed.get((fn.id, i), frozenset()))
                if p.type:
                    cls = self.program.class_named(rel, p.type)
                    if cls:
                        value = value.with_(cls=frozenset([cls]))
            if p.pattern is not None:
                self.bind_pattern(frame, state, p.pattern, value, fn.line)
            elif p.name:
                self.bind(frame, state, p.name, None, value, fn.line, step=False)
        if fn.id == self.program.top(rel):
            self.hoist(frame, state)
        self.block(frame, state, fn.body)

    def hoist(self, frame, state):
        """Function declarations are there before the first statement."""
        for s in frame.fn.body:
            init = s.get("init") if s.get("k") == "var" else None
            if init and init.get("k") == "func" and s.get("name"):
                state.env[s.get("sym") or s["name"]] = V.Val(funcs=frozenset([init.get("ref")]))

    def request_attr(self, frame, name):
        key = ("req", name)
        self.readers.setdefault(key, set()).add(frame.fn.id)
        if key not in self.cells:
            return None
        return V.doubt(self.read_cell(frame, key), f"`req.{name}` is set by other code that runs on the request")

    # -- names ----------------------------------------------------------------

    def bind(self, frame, state, name, sym, value, line, step=True):
        key = sym or name
        if step and name:
            value = V.step(value, frame.rel, line, f"assigned to `{name}`")
        state.env[key] = value
        frame.held(key, value)
        owner = frame.fn.id
        if self.program.captured(owner, key) or owner == self.program.top(frame.rel):
            if self.program.writes(owner, key) > 1:
                value = V.doubt(value, f"`{name}` is given more than one value")
            self.write_cell((owner, key), value)

    def lookup(self, frame, state, e) -> V.Val:
        """The value of the name `e`."""
        ident, sym = e.get("id", ""), e.get("sym")
        key = self.local_key(frame, state, ident, sym)
        if key is not None:
            value = state.env[key]
            if (frame.fn.id, key) in self.program.changed_inside:
                value = V.join(value, self.read_cell(frame, (frame.fn.id, key)))
            return value
        found = self.declaration(frame, ident, sym)
        if found is not None:
            owner, key = found
            if owner == frame.fn.id:
                init = self.program.function_value(owner, key)
                return V.Val(funcs=frozenset([init])) if init else V.CONST
            init = self.program.function_value(owner, key)
            if init and self.program.writes(owner, key) <= 1:
                return V.Val(funcs=frozenset([init]))
            return self.read_cell(frame, (owner, key))
        return self.calls.outer_name(frame, e)

    def declaration(self, frame, ident, sym) -> tuple | None:
        """(function, key) of the name; `sym` may be that of what an import or `require` names."""
        return self.program.owner(frame.fn.id, ident, sym) or self.program.owner(frame.fn.id, ident, None)

    def local_key(self, frame, state, ident, sym):
        """The key of the name in `state`, or None."""
        if sym in state.env:
            return sym
        if self.program.declared(frame.fn.id, sym):
            return None
        if ident in state.env:
            return ident
        found = self.declaration(frame, ident, sym)
        return found[1] if found and found[0] == frame.fn.id and found[1] in state.env else None

    # -- statements -----------------------------------------------------------

    def block(self, frame, state, body):
        for s in body or []:
            if state.dead:
                after = state.copy()
                after.dead = False
                after.poison["*"] = _DEAD
                self.statement(frame, after, s)
                continue
            self.statement(frame, state, s)

    def statement(self, frame, state, s):
        self.tick()
        k, line = s.get("k"), s.get("line", 0)
        if k == "var":
            init = s.get("init")
            value = self.eval(frame, state, init) if init is not None else V.CONST
            if s.get("pattern") is not None:
                self.bind_pattern(frame, state, s["pattern"], value, line)
            elif s.get("name"):
                self.bind(frame, state, s["name"], s.get("sym"), value, line, step=init is not None and init.get("k") != "func")
        elif k == "assign":
            self.assign(frame, state, s["target"], s["value"], s.get("op", "="), line)
        elif k == "expr":
            e = s.get("e") or {}
            self.eval(frame, state, e)
            self.statement_check(frame, state, e, line)
        elif k == "return":
            if s.get("e") is not None:
                value = self.eval(frame, state, s["e"])
                self.calls.check_return(frame, self.poisoned(state, value), line)
                value = V.step(value, frame.rel, line, "returned")
                frame.summary.ret = V.join(frame.summary.ret, self.poisoned(state, value))
            state.dead = True
        elif k == "throw":
            frame.thrown.append(self.eval(frame, state, s.get("e") or {}))
            frame.summary.throws = True
            state.dead = True
        elif k == "if":
            self.branch(frame, state, s)
        elif k == "loop":
            self.loop(frame, state, s)
        elif k == "switch":
            self.switch(frame, state, s)
        elif k == "try":
            self.attempt(frame, state, s)
        elif k == "block":
            self.block(frame, state, s.get("body"))

    def assign(self, frame, state, target, value_expr, op, line) -> V.Val:
        value = self.eval(frame, state, value_expr)
        if op != "=":
            old = self.eval(frame, state, target)
            if op in ("+=",):
                value = V.as_text(V.join(old, value))
            elif op in ("||=", "&&=", "??="):
                value = V.join(old, value)
            else:
                value = V.CONST
        prop = target.get("prop") or (target.get("computed") or {}).get("v")
        if target.get("k") == "member" and isinstance(prop, str) and prop in self.calls.by_assign:
            self.calls.assigned(frame, state, target, prop, value, line)
        self.store(frame, state, target, value, line)
        return value

    def store(self, frame, state, target, value, line, alias=False):
        k = target.get("k")
        if k == "name":
            ident, sym = target.get("id", ""), target.get("sym")
            key = sym if self.program.declared(frame.fn.id, sym) else self.local_key(frame, state, ident, sym)
            if key is not None:
                self.bind(frame, state, ident, key, value, line)
                return
            found = self.declaration(frame, ident, sym)
            if found is not None:
                cell = found
                value = V.step(value, frame.rel, line, f"assigned to `{ident}`")
                if self.program.writes(*found) > 1:
                    value = V.doubt(value, f"`{ident}` is given more than one value")
                self.write_cell(cell, value)
                self.keep_write(frame, cell, value)
            return
        if k in ("obj", "arr"):
            self.bind_pattern(frame, state, target, value, line)
            return
        if k != "member":
            return
        path, e = [], target
        while e.get("k") == "member":
            prop = e.get("prop")
            if prop is None and (e.get("computed") or {}).get("k") in ("str", "num"):
                prop = str(e["computed"]["v"])
            elif prop is None:
                self.eval(frame, state, e.get("computed") or {"k": "null"})
            path.append(prop)
            e = e["obj"]
        path.reverse()
        if e.get("k") == "name" and e.get("id") in ("module", "exports") and not self.program.owner(
                frame.fn.id, e["id"], e.get("sym")):
            names = path[1:] if e["id"] == "module" and path[0] == "exports" else path if e["id"] == "exports" else None
            if names is not None:
                name = names[0] if names else "default"
                if name is not None:
                    self.write_cell(("export", frame.rel, name), V.set_path(V.CONST, tuple(names[1:]), value))
                return
        value = V.step(value, frame.rel, line, f"stored in `{_render(target)}`")
        if e.get("k") == "name" and e.get("id") == "this":
            cls = self.program.class_of(frame.fn.id)
            if cls is not None and path[0] is not None:
                key = ("this", cls, path[0])
                stored = V.set_path(V.CONST, tuple(path[1:]), value)
                self.write_cell(key, stored)
                self.keep_write(frame, key, stored)
            return
        if e.get("k") != "name":
            self.eval(frame, state, e)
            return
        if not alias:
            self.calls.store_aliases(frame, state, e, path, value, line)
        base = self.lookup(frame, state, e)
        self.calls.patched(base, path)
        self.calls.store_elsewhere(frame, state, base, path, value, line)
        new = V.set_path(base, tuple(path), value)
        key = self.local_key(frame, state, e.get("id"), e.get("sym"))
        if key is not None:
            state.env[key] = new
            frame.held(key, new)
            if self.program.captured(frame.fn.id, key) or frame.fn.id == self.program.top(frame.rel):
                self.write_cell((frame.fn.id, key), new)
            index = self.program.param_index(frame.fn, e.get("id"))
            if index is not None and not self.program.declared(frame.fn.id, e.get("sym")):
                self.keep_param_write(frame, index, tuple(path), value)
        else:
            found = self.declaration(frame, e.get("id", ""), e.get("sym"))
            if found is not None:
                stored = V.set_path(V.CONST, tuple(path), value)
                self.write_cell(found, stored)
                self.keep_write(frame, found, stored)

    def keep_write(self, frame, cell, value):
        if any(t.src[0] == "p" for t in V.flatten(value)[0].values()):
            old = frame.summary.writes.get(cell)
            frame.summary.writes[cell] = value if old is None else V.join(old, value)

    def keep_param_write(self, frame, index, path, value):
        key = (index, path)
        if len(key[1]) > V.MAX_DEPTH:  # as deep as a value goes; recursion would lengthen it for ever
            key, value = (key[0], key[1][:V.MAX_DEPTH - 1] + (None,)), V.flat(value)
        old = frame.summary.param_writes.get(key)
        frame.summary.param_writes[key] = value if old is None else V.join(old, value)

    def bind_pattern(self, frame, state, pattern, value, line):
        k = pattern.get("k")
        if k == "name":
            self.bind(frame, state, pattern.get("id"), pattern.get("sym"), value, line)
        elif k == "assignx":
            default = self.eval(frame, state, pattern.get("value") or {"k": "null"})
            self.bind_pattern(frame, state, pattern["target"], V.join(value, default), line)
        elif k == "obj":
            for pr in pattern.get("props") or []:
                if pr.get("spread"):
                    part = value
                elif pr.get("key") is not None:
                    part = self.calls.member(frame, value, pr["key"])
                    if value.obj is not None:
                        part = V.at_line(part, frame.rel, line)
                else:
                    part = V.elements(value)
                self.bind_pattern(frame, state, pr.get("value") or {}, part, line)
        elif k == "arr":
            for i, item in enumerate(pattern.get("items") or []):
                if item.get("k") == "spread":
                    self.bind_pattern(frame, state, item.get("e") or {}, _shifted(value) if i else value, line)
                else:
                    if value.fields and str(i) in value.fields:
                        part = value.fields[str(i)]
                    elif value.obj is None and any(x.src[0] == "p" for x in value.traces.values()):
                        # what a helper was given: its position there, and any other in doubt
                        part = V.join(V.member(value, str(i)), V.any_one(value))
                    else:
                        part = V.elements(value)
                    self.bind_pattern(frame, state, item, part, line)
        elif k == "spread":
            self.bind_pattern(frame, state, pattern.get("e") or {}, value, line)
        elif k == "member":
            self.store(frame, state, pattern, value, line)

    # -- branches -------------------------------------------------------------

    def path_value(self, frame, state, path) -> V.Val:
        name, props = path
        v = self.lookup(frame, state, name)
        for p in props:
            v = self.calls.member(frame, v, p)
        return v

    def facts(self, frame, state, cond):
        return narrow(cond, lambda p: self.path_value(frame, state, p),
                      lambda e: self.eval(frame, state.copy(), e))

    def apply_facts(self, frame, state, facts, line):
        for kind, path in facts:
            name, props = path
            v = self.path_value(frame, state, path)
            traces = V.flatten(v)[0]
            if not traces and v.unk is None:
                continue
            if kind == "fixed":
                self.put(frame, state, path, V.CONST)
                for t in traces.values():
                    state.poison.setdefault(t.src, f"checked on line {line}; only the name that was checked is limited")
            elif kind == "text":
                self.put(frame, state, path, V.as_text(v))
            else:
                label = ".".join((name.get("id", "?"),) + props)
                why = f"`{label}` is checked on line {line}; what the check allows is not proven"
                for t in traces.values():
                    state.poison.setdefault(t.src, why)

    def put(self, frame, state, path, value):
        name, props = path
        base = self.lookup(frame, state, name)
        key = self.local_key(frame, state, name.get("id"), name.get("sym")) or name.get("id")
        if not props:
            state.env[key] = value
        else:
            state.env[key] = V.set_path(base, props, value)

    def branch(self, frame, state, s):
        line = s.get("line", 0)
        cond = s.get("cond") or {}
        value = self.eval(frame, state, cond)
        fixed = self.truth(value, cond)
        true, false = self.facts(frame, state, cond)
        then, other = state.copy(), state.copy()
        # what is only tested holds on both sides, and after when the test could stop or change something
        self.apply_facts(frame, then, [f for f in true if f[0] != "checked"], line)
        self.apply_facts(frame, other, [f for f in false if f[0] != "checked"], line)
        tested = [f for f in true + false if f[0] == "checked"]
        self.apply_facts(frame, then, tested, line)
        self.apply_facts(frame, other, tested, line)
        if fixed is False:
            then.poison["*"] = _DEAD
        if fixed is True:
            other.poison["*"] = _DEAD
        self.block(frame, then, s.get("then"))
        self.block(frame, other, s.get("else"))
        sides = [x for x, never in ((then, fixed is False), (other, fixed is True)) if not x.dead and not never]
        state.merge(sides)
        stops = then.dead or other.dead or not (s.get("then") or s.get("else")) \
            or self.changes(s.get("then"), tested) or self.changes(s.get("else"), tested)
        if stops:
            self.apply_facts(frame, state, tested, line)
        elif sides:
            for key, why in state.poison.copy().items():
                if f"on line {line};" in why or why.startswith(f"checked on line {line};"):
                    del state.poison[key]
        # a test whose other side went on without stopping may have lost a `continue`
        if not (s.get("then") or s.get("else")):
            for f in true + false:
                if f[0] == "fixed":
                    for t in V.flatten(self.path_value(frame, state, f[1]))[0].values():
                        state.poison.setdefault(t.src, f"it is tested on line {line} and the branch is empty")

    def changes(self, body, tested) -> bool:
        names = {f[1][0].get("id") for f in tested}
        if not names:
            return False
        return any(d.get("k") in ("assign", "assignx") and (path_of(d.get("target")) or ({},))[0].get("id") in names
                   for d in _walk(body or []))

    def truth(self, value, cond):
        """True or False when the condition is always that, else None."""
        k = cond.get("k")
        if k == "unary" and cond.get("op") == "!":
            got = self.truth(value, cond.get("e") or {})
            return None if got is None else not got
        if k in ("bool", "num", "null", "str"):
            return bool(cond.get("v"))
        if k == "name" and value.lit is False:
            return False
        if k == "name" and value.lit is True:
            return True
        return None

    def element_of(self, frame, state, s):
        """The loop variable of a `for..of` gets one element of the list."""
        line = s.get("line", 0)
        self.tick()
        value = V.elements(self.eval(frame, state, s.get("init") or s.get("value") or {}))
        if s.get("pattern") is not None:
            self.bind_pattern(frame, state, s["pattern"], value, line)
        elif s.get("k") == "var" and s.get("name"):
            self.bind(frame, state, s["name"], s.get("sym"), value, line, step=True)
        elif s.get("target"):
            self.store(frame, state, s["target"], value, line)

    def loop(self, frame, state, s):
        each = s.get("of") or 0
        head = s.get("head") or []
        jumps = D.has_jump(self.model, frame.rel, s)
        seen: dict = {}
        frame.loops += 1
        if jumps:
            frame.mids.append(seen)
        try:
            # a value may move one variable along on each turn
            for turn in range(_TURNS.get(frame.loops, 1)):
                body = state.copy()
                for e in head:
                    self.eval(frame, body, e)
                for given in (s.get("body") or [])[:each]:
                    self.element_of(frame, body, given)
                self.block(frame, body, (s.get("body") or [])[each:])
                before = {k: V.signature(v) for k, v in state.env.items()}
                body.dead = False
                paths = [state.copy(), body]
                if jumps:
                    paths.append(_midway(seen, "a `break` or `continue` may leave this value in place"))
                state.merge(paths)
                if before == {k: V.signature(v) for k, v in state.env.items()}:
                    break
        finally:
            frame.loops -= 1
            if jumps:
                frame.mids.pop()

    def switch(self, frame, state, s):
        line = s.get("line", 0)
        subject = s.get("e") or {}
        self.eval(frame, state, subject)
        path = path_of(subject)
        ends, carried, default = [], None, False
        cases = s.get("cases") or []
        seen: dict = {}
        jumps = D.has_jump(self.model, frame.rel, s, len(cases))
        if jumps:
            frame.mids.append(seen)
        for case in cases:
            inner = state.copy()
            test = case.get("test")
            if test is None:
                default = True
            else:
                self.eval(frame, inner, test)
                if path and test.get("k") in ("str", "num"):
                    self.apply_facts(frame, inner, [("fixed", path)], line)
                    inner.poison = dict(state.poison)
            if carried is not None:
                inner.merge([inner.copy(), carried])
            self.block(frame, inner, case.get("body"))
            carried = None
            if not inner.dead:
                carried = inner
                ends.append(inner)
        if not default:
            ends.append(state.copy())
        if jumps:
            frame.mids.pop()
            ends.append(_midway(seen, "a `break` may leave this value in place"))
        state.merge(ends)

    def attempt(self, frame, state, s):
        before = state.copy()
        outer, frame.thrown = frame.thrown, []
        seen: dict = {}
        frame.mids.append(seen)
        try:
            self.block(frame, state, s.get("body"))
        finally:
            frame.mids.pop()
        midway = _midway(seen, "an error may leave the `try` while this value is held")
        thrown, frame.thrown = frame.thrown, outer
        paths = [] if state.dead else [state.copy()]
        if s.get("catch") is not None:
            caught = before.copy()
            caught.merge([before.copy(), State(dict(state.env), dict(state.poison)), midway])
            if s.get("param"):
                value = V.join_all(thrown)
                value = V.join(value, V.unknown("an error that was caught"))
                caught.env[s["param"]] = value
                for n in _walk(s.get("catch")):
                    if n.get("k") == "name" and n.get("id") == s["param"] and n.get("sym"):
                        caught.env[n["sym"]] = value
            self.block(frame, caught, s.get("catch"))
            if not caught.dead:
                paths.append(caught)
        else:
            frame.thrown += thrown
        state.merge(paths)
        if s.get("finally") is not None:
            dead, state.dead = state.dead, False
            state.merge([state.copy(), midway])
            self.block(frame, state, s.get("finally"))
            state.dead = state.dead or dead

    def statement_check(self, frame, state, e, line):
        """A call whose result is not used may be a check that throws."""
        while e.get("k") == "await":
            e = e.get("e") or {}
        if e.get("k") != "call":
            return
        name = self.calls.check_name(frame, state, e)
        if name is None:
            return
        for a in e.get("args") or []:
            p = path_of(a)
            if p is None:
                continue
            for t in V.flatten(self.path_value(frame, state, p))[0].values():
                state.poison.setdefault(t.src, f"`{name}` is called with it on line {line} and may refuse it")

    # -- expressions ----------------------------------------------------------

    def poisoned(self, state, value: V.Val) -> V.Val:
        if not state.poison:
            return value
        every = state.poison.get("*")

        def one(t):
            add = {w for src, w in state.poison.items() if src != "*" and _covers(src, t.src)}
            if every:
                add.add(every)
            return t._replace(doubts=t.doubts | add) if add - t.doubts else t

        return V.map_traces(value, one)

    def eval(self, frame, state, e) -> V.Val:
        if not isinstance(e, dict):
            return V.CONST
        self.tick()
        frame.depth += 1
        try:
            if frame.depth > MAX_EXPR_DEPTH:
                return self.shallow(frame, state, e)
            return self.expression(frame, state, e)
        finally:
            frame.depth -= 1

    def shallow(self, frame, state, e) -> V.Val:
        """An expression nested too deeply: everything it names."""
        values = [V.unknown("an expression nested too deeply to follow")]
        for d in _walk(e):
            if d.get("k") == "name":
                values.append(V.flat(self.lookup(frame, state, d)))
        self.gaps.setdefault((frame.rel, e.get("line", 0), "an expression is nested too deeply to follow"), None)
        return V.doubt(V.join_all(values), "an expression is nested too deeply to follow")

    def expression(self, frame, state, e) -> V.Val:
        k, line = e.get("k"), e.get("line", 0)
        if k == "name":
            return self.lookup(frame, state, e)
        if k == "str":
            return V.Val(lit=e.get("v", ""))
        if k in ("num", "bool", "null"):
            return V.Val(lit=e.get("v"))
        if k in ("regex", "meta"):
            return V.Val(closed=True, fields={})
        if k == "member":
            return self.read_member(frame, state, e)
        if k in ("call", "new"):
            return self.calls.call(frame, state, e)
        if k == "tpl":
            parts = [self.eval(frame, state, p) for p in e.get("parts") or [] if isinstance(p, dict)]
            if e.get("tag") is not None:
                return self.calls.tagged(frame, state, e, parts)
            return V.as_text(V.join_all(V.flat(p) for p in parts))
        if k == "obj":
            return self.object(frame, state, e)
        if k == "arr":
            fields, spread = {}, []
            for i, item in enumerate(e.get("items") or []):
                if item.get("k") == "spread":
                    spread.append(V.elements(self.eval(frame, state, item.get("e"))))
                elif i < V.MAX_FIELDS:
                    fields[str(i)] = self.eval(frame, state, item)
                else:
                    spread.append(self.eval(frame, state, item))
            if spread:
                fields["*"] = V.join_all(spread)
            return V.Val(fields=fields, closed=True)
        if k == "jsx":
            return V.join_all(V.flat(self.eval(frame, state, i)) for i in e.get("items") or [])
        if k == "func":
            return self.calls.closure(frame, state, e.get("ref"))
        if k == "class":
            found = self.program.class_named(frame.rel, e.get("ref", ""), line)
            return V.Val(cls=frozenset([found]) if found else frozenset())
        if k == "bin":
            return self.binary(frame, state, e)
        if k == "unary":
            value = self.eval(frame, state, e.get("e"))
            if e.get("op") in ("yield", "yield*"):
                # what a generator yields is what its caller gets, as if it were returned
                given = self.poisoned(state, V.step(value, frame.rel, line, "yielded"))
                frame.summary.ret = V.join(frame.summary.ret, given)
                return V.unknown("what `yield` answers")
            if e.get("op") == "!" and value.lit is not V.NOT_LITERAL:
                return V.Val(lit=not value.lit)
            if self.keep_converted and e.get("op") in ("+", "-"):
                return V.step(value, frame.rel, line, "converted to a number")
            return V.CONST
        if k == "cond":
            test = e.get("test") or {}
            seen = self.eval(frame, state, test)
            true, false = self.facts(frame, state, test)
            a, b = state.copy(), state.copy()
            self.apply_facts(frame, a, true, line)
            self.apply_facts(frame, b, false, line)
            fixed = self.truth(seen, test)
            if fixed is False:
                a.poison["*"] = _DEAD
            if fixed is True:
                b.poison["*"] = _DEAD
            x = self.poisoned(a, self.eval(frame, a, e.get("then")))
            y = self.poisoned(b, self.eval(frame, b, e.get("else")))
            return y if fixed is False else x if fixed is True else V.join(x, y)
        if k == "assignx":
            return self.assign(frame, state, e.get("target") or {}, e.get("value"), e.get("op", "="), line)
        if k == "await":
            return self.eval(frame, state, e.get("e"))
        if k == "spread":
            return self.eval(frame, state, e.get("e"))
        if k == "seq":
            out = V.CONST
            for item in e.get("items") or []:
                out = self.eval(frame, state, item)
            return out
        return V.unknown(f"`{e.get('text', k)}`, which is not read")

    def read_member(self, frame, state, e) -> V.Val:
        obj = e.get("obj") or {}
        prop = e.get("prop")
        computed = e.get("computed")
        if prop is None and isinstance(computed, dict) and computed.get("k") in ("str", "num"):
            prop = str(computed["v"])
        if obj.get("k") == "name" and obj.get("id") == "this" and prop is not None:
            return self.calls.this_member(frame, prop)
        base = self.eval(frame, state, obj)
        if prop is not None:
            got = self.calls.member(frame, base, prop)
            if base.obj is not None and (base.fields is None or prop not in base.fields):
                got = V.at_line(got, frame.rel, e.get("line", 0))
            return got
        key = self.eval(frame, state, computed) if isinstance(computed, dict) else V.CONST
        if key.lit is not V.NOT_LITERAL:
            return self.calls.member(frame, base, str(key.lit))
        if constant_table(base):  # the key only picks one of the values written in the code
            return V.Val(fields=None, unk=None)
        got = V.elements(base)
        if base.syms:
            got = got.with_(syms=frozenset((s, p + ("*",)) for s, p in base.syms))
        return got

    def object(self, frame, state, e) -> V.Val:
        fields: dict = {}
        out = V.Val(fields=fields, closed=True)
        extra: list = []
        for i, pr in enumerate(e.get("props") or []):
            value = self.eval(frame, state, pr.get("value"))
            key = pr.get("key")
            if key is not None and (pr.get("value") or {}).get("k") == "func":
                fid = pr["value"].get("ref")
                if fid in self.program.functions and D.is_getter(self.model, frame.rel, self.program.functions[fid][1], key):
                    value = self.calls.got(frame, fid)
            computed = pr.get("computed")
            if computed is not None:
                got = self.eval(frame, state, computed)
                key = str(got.lit) if got.lit is not V.NOT_LITERAL else None
            if pr.get("spread"):
                if value.fields is not None and value.closed:
                    fields.update(value.fields)
                else:
                    # a copy: each value stays under its own name
                    v = value if value.obj is None else V.join(value.obj.whole(), value.with_(obj=None))
                    traces = dict(out.traces)
                    for t in v.traces.values():
                        V.add(traces, t)
                    out = out.with_(traces=traces, unk=out.unk or v.unk, closed=False)
                    out.fields = fields
                    for name, got in (v.fields or {}).items():
                        if name in fields:
                            fields[name] = V.join(fields[name], got)
                        elif len(fields) < V.MAX_FIELDS:
                            fields[name] = got
                        else:
                            extra.append(got)
            elif key is None or len(fields) >= V.MAX_FIELDS:
                extra.append(value)
            else:
                fields[key] = value
        if extra:
            fields["*"] = V.join(fields.get("*", V.CONST), V.join_all(extra))
        return out

    def binary(self, frame, state, e) -> V.Val:
        op = e.get("op")
        if op == "+":
            # a long chain of `+` is read in a loop, not by recursion
            parts, stack = [], [e]
            while stack:
                n = stack.pop()
                if n.get("k") == "bin" and n.get("op") == "+":
                    stack += [n["r"], n["l"]]
                else:
                    parts.append(self.eval(frame, state, n))
            return V.as_text(V.join_all(V.flat(p) for p in parts))
        left = self.eval(frame, state, e.get("l"))
        right_state = state
        if op in ("&&", "||"):
            true, false = self.facts(frame, state, e.get("l") or {})
            right_state = state.copy()
            self.apply_facts(frame, right_state, true if op == "&&" else false, e.get("line", 0))
        right = self.poisoned(right_state, self.eval(frame, right_state, e.get("r")))
        if op in ("||", "??"):
            return V.join(left, right)
        if op == "&&":
            return right
        return V.CONST


def _midway(seen: dict, why: str) -> State:
    """The values held somewhere inside a loop or `try`."""
    return State({k: V.doubt(v, why) for k, v in seen.items()})


def _covers(checked: tuple, read: tuple) -> bool:
    """Is `read` what was checked, or a part of it?"""
    if checked == read:
        return True
    return checked[0] == "s" == read[0] and read[1].startswith(checked[1] + ".")


def constant_table(v: V.Val) -> bool:
    if not v.closed or v.fields is None:
        return False
    traces, unk = V.flatten(v)
    return not traces and unk is None and not v.funcs


def _render(e) -> str:
    if e.get("k") == "name":
        return e.get("id", "?")
    if e.get("k") == "member":
        return f"{_render(e['obj'])}.{e.get('prop') or '[...]'}"
    return "?"


# -- the public functions ------------------------------------------------------

def _tables(sanitizers, models):
    if sanitizers is None or models is None:
        from checks.jsengine import taint_tables

        sanitizers = taint_tables.SANITIZERS if sanitizers is None else sanitizers
        models = taint_tables.MODELS if models is None else models
    return tuple(sanitizers), tuple(models)


def flows(model, routes: list, sinks, sanitizers=None, models=None, keep_converted=False) -> list[Flow]:
    """The flows into `sinks`, cached on the model. `keep_converted`: what a unary `+` or a converting
    pipe makes of request data stays request data, as it does for the id of a record."""
    sinks = tuple(sinks)
    sanitizers, models = _tables(sanitizers, models)
    key = (sinks, sanitizers, models, tuple(id(r) for r in routes), keep_converted)
    cache = model.cache.setdefault("js_taint", {})
    if key not in cache:
        solver = Solver(model, routes, sinks, sanitizers, models, keep_converted)
        solver.solve()
        cache[key] = solver.result
        known = model.cache.setdefault("js_taint_gaps", {})
        known.update(solver.gaps)
    return cache[key]


def gaps(model) -> list[tuple[str, int, str]]:
    """(file, line, why) of what the data-flow analysis did not follow. A reason that holds for more than
    a few functions of a file is given once, at the first, with the lines of the others."""
    lines: dict = {}
    for rel, line, why in model.cache.get("js_taint_gaps", {}):
        lines.setdefault((rel, why), set()).add(line)
    out = set()
    for (rel, why), found in lines.items():
        first, *others = sorted(found)
        if len(others) < GAPS_APART:
            out.update((rel, line, why) for line in found)
        else:
            out.add((rel, first, f"{why}. The same holds in this file at lines {', '.join(map(str, others))}"))
    for rel, f in model.ir.items():
        if f.too_deep:
            out.add((rel, 1, "part of the file is nested too deeply to read; flows through it may be missing"))
    return sorted(out)


def _results(self) -> list:
    out = []
    self.calls.finish()
    for site in sorted(set(self.sites) | set(self.unknown_sites), key=repr):
        found = self.sites.get(site)
        if not found:
            sink, file, line = self.unknown_sites[site]
            out.append(Flow(sink, file, line, None, [], False,
                            ["the value is not a constant, and where it comes from was not traced"]))
            continue
        out += sorted(found.values(), key=lambda f: (len(f.doubts), f.source))[:MAX_FLOWS_PER_SITE]
    return sorted(out, key=lambda f: (f.file, f.line, f.sink.rule, f.source is None, len(f.doubts), str(f.source)))


