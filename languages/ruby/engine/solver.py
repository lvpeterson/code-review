"""Calls across methods, objects and files.

A method's `Summary` is what `taint.evaluate` says about its body over placeholder origins (`param`, `ivar`); a call
replaces them with the caller's values. Summaries are computed only for what is asked, without recursion: an evaluation
that needs a summary which does not exist yet is thrown away and run again after it. Only a cycle keeps a partial result
and is iterated. A summary is keyed by the method, the receiving class and the *shape* of the arguments (tag, class,
literal start), because what a sink does depends on those.

`solver_resolve.py` says which methods a call may reach."""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from languages.ruby.engine import lookups
from languages.ruby.engine.guards import HOOK
from languages.ruby.engine.identity import _memory_limit_mb, process_memory_mb
from languages.ruby.engine.ir import Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.rejects import leaves_in_production
from languages.ruby.engine.solver_resolve import Found, get_resolver
from languages.ruby.engine.taint import (MAX_ORIGINS, CallResult, Env, Frame, Hit, evaluate, merge, mentioned, plain,
                                         text)
from languages.ruby.engine.taint_values import (CLEAN, KEYS, PUT, RECORD, SERVER_PREFIX, Flow, Origin, Value, add_hop,
                                                state_key, substitute, weaken)

MAX_SHAPES = 6              # shapes of arguments summarised per method and class; further calls use the shapeless one
MAX_SHAPE_FIELDS = 16       # hash keys / array elements a shape keeps apart
MAX_HITS = 100              # hits one summary keeps one by one
MAX_SUMMARY_FIELDS = 64     # instance variables / keys a summary keeps apart
MAX_NESTING = 4             # objects inside objects a summary keeps apart
MIN_ROUNDS = 50             # evaluations of one summary in a cycle before the fallback: at least this many,
ROUNDS_PER_MEMBER = 3       # or this many per summary in cycles
JOIN_AFTER = 4              # from here on a cycle only adds, so that it ends
MAX_STATEMENTS = 1_500_000  # statements evaluated for summaries in one project
MEM_CHECK_EVERY = 256       # evaluations between two reads of the memory

BUDGET_GAP = "taint: the call analysis budget ran out; later calls are not followed"
_WEAK_WHY = "the method called is not certain"
_SHAPE_WHY = "the kind of the arguments was not followed"
_PENDING = Origin("pending", "", "", 0)     # the result of a summary not computed yet; never stored
_SERVED = {"ActionController::Base": "rails", "ActionController::API": "rails", "Sinatra::Base": "sinatra",
           "Sinatra::Application": "sinatra", "Grape::API": "grape", "Grape::API::Instance": "grape"}


@dataclass
class Summary:
    ret: Value = CLEAN
    hits: tuple = ()
    yields: tuple = ()
    param_out: dict = field(default_factory=dict)
    ivars_out: dict = field(default_factory=dict)
    ivars_read: frozenset = frozenset()
    failed: bool = False
    capped: bool = False
    checked: frozenset = frozenset()


_BOTTOM = Summary()
_WAIT = Summary(ret=Value({_PENDING: Flow()}))


class Budget:
    """Evaluated statements. The one counter of how much work summaries may take."""

    def __init__(self, limit: int = MAX_STATEMENTS):
        self.limit, self.used = limit, 0

    def spend(self, n: int) -> None:
        self.used += n

    def spent(self) -> bool:
        return self.used >= self.limit


@dataclass(frozen=True)
class _Unit:
    method: MethodIR
    cls: str | None
    singleton: bool
    framework: str
    helpers: dict


def _plain_name(param: str) -> str:
    return param.lstrip("*&").rstrip(":")


def _ivar(name: str) -> Origin:
    return Origin("ivar", name, "", 0)


def _param(method: MethodIR, name: str) -> Origin:
    return Origin("param", name, method.file, method.line)


def _body(method: MethodIR) -> list:
    return default_stmts(method) + method.body


def _stmts(stmts: list):
    """Every statement under `stmts`, block bodies included, each once and without recursion."""
    stack = list(stmts)
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            yield x
            stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
            stack += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
        else:
            stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]
            stack += x.block.body if x.block is not None else []


def _assigned(stmts: list, kinds: tuple) -> set:
    out: set = set()
    for s in _stmts(stmts):
        if s.target is not None and s.kind in ("assign", "opassign"):
            for t in (s.target.args if s.target.kind == "array" else [s.target]):
                if t.kind in kinds and (s.kind == "assign" or kinds == ("ivar", "cvar")):
                    out.add(str(t.value))
    return out


# -- shapes: what of an argument the callee's sinks can see --------------------------------------------------------------

def _literal(v: Value) -> str | None:
    if v.literal is not None:
        return v.literal[:80]
    return None if v.flows else SERVER_PREFIX


def shape_of(v: Value) -> tuple:
    keys = sorted(v.fields) if len(v.fields) <= MAX_SHAPE_FIELDS else [k for k in v.fields if k == KEYS]
    fields = tuple((k, bool(v.fields[k].flows), v.fields[k].tag, v.fields[k].cls, _literal(v.fields[k])) for k in keys)
    held = {o for k in keys for o in v.fields[k].flows}
    return (any(o not in held for o in v.flows), v.tag, v.cls, _literal(v), fields, v.rows)


def placeholder(method: MethodIR, name: str, shape: tuple | None) -> Value:
    """The value a parameter holds inside its summary. `shape` None: nothing is known about the argument."""
    if shape is None:
        return Value({_param(method, name): Flow()})
    own, tag, cls, literal, fields, rows = shape
    inner = {k: Value({_param(method, f"{name}\x01{k}"): Flow()} if t else {}, ftag, fcls, literal=lit)
             for k, t, ftag, fcls, lit in fields}
    flows = {o: f for k in sorted(inner) for o, f in inner[k].flows.items()}
    if own:
        flows[_param(method, name)] = Flow()
    return Value(flows, tag, cls, inner, literal, rows)


# -- binding arguments to parameters -------------------------------------------------------------------------------------

def _splat(e: Expr) -> bool:
    return e.kind == "other" and e.value in ("splat", "hash_splat")


def bind(method: MethodIR, exprs: list, args: list, kwargs: dict) -> dict:
    """{parameter name: (value, [the places of the call it came from])} for the parameters that get something."""
    params = method.params
    keywords = [p for p in params if p.endswith(":")]
    rest = next((p for p in params if p.startswith("*") and not p.startswith("**")), None)
    opts = next((p for p in params if p.startswith("**")), None)
    positional = [p for p in params if not p.startswith(("*", "&")) and not p.endswith(":")]
    given, loose = [], []
    for i, v in enumerate(args):
        if i < len(exprs) and _splat(exprs[i]):
            loose.append((v, i))
        else:
            given.append((v, i))
    bound: dict = {}
    left = dict(kwargs)
    for p in keywords:
        name = _plain_name(p)
        if name in left:
            bound[name] = (left.pop(name), [name])
    if left and opts:
        bound[_plain_name(opts)] = (Value(plain(*left.values()).flows, "hash", fields=dict(left)), sorted(left))
        left = {}
    if left and not keywords:       # without keyword parameters they arrive as one hash
        given.append((Value(plain(*left.values()).flows, "hash", fields=dict(left)), None))
        left = {}
    last = given[-1][0] if given else None
    if keywords and last is not None and last.tag == "hash" and len(given) > len(positional):
        v, at = given.pop()         # a hash passed last feeds the keyword parameters
        for p in keywords:
            name = _plain_name(p)
            if name not in bound:
                bound[name] = (v.fields.get(name) or weaken(plain(v)), [])
    required = [p for p in positional if p not in method.defaults]
    spare = max(0, len(given) - len(required))
    queue = list(given)
    after = params.index(rest) if rest else len(params)
    for p in positional:
        if rest and params.index(p) > after:
            continue
        if p in method.defaults:
            if not spare:
                continue
            spare -= 1
        if queue:
            v, at = queue.pop(0)
            bound[p] = (v, [] if at is None else [at])
    if rest:
        trailing = [p for p in positional if params.index(p) > after]
        for p in reversed(trailing):
            if queue:
                v, at = queue.pop()
                bound[p] = (v, [] if at is None else [at])
        if queue:
            bound[_plain_name(rest)] = (Value(plain(*[v for v, _ in queue]).flows, "array"),
                                        [at for _, at in queue if at is not None])
            queue = []
    extra = [v for v, _ in [*loose, *queue]] + list(left.values())
    if extra:       # an argument that matches nothing may be any of them
        spread = weaken(plain(*extra))
        if spread.flows:
            for p in params:
                name = _plain_name(p)
                old = bound.get(name)
                bound[name] = (merge(old[0], spread) if old else spread, old[1] if old else [])
    return bound


class Solver:
    def __init__(self, project, budget: Budget | None = None):
        self.project = project
        self.budget = budget or Budget()
        self.resolver = get_resolver(project)
        self.guard = HOOK
        self.done: dict = {}            # key -> Summary
        self.units: dict = {}           # key -> _Unit
        self.shapes: dict = {}          # (method, class) -> the shapes summarised
        self.users: dict = {}           # key -> {keys whose summary read it: None}
        self.rounds: dict = {}
        self.dirty: set = set()
        self.waiting: set = set()
        self.cyclic: set = set()
        self.evaluations = 0
        self.stopped = False
        self._frameworks: dict = {}
        self._reads: dict = {}
        self._current = None            # the key being evaluated
        self._missing: list = []
        self._used: list = []

    # -- public -----------------------------------------------------------------------------------------------------------
    def summary(self, method: MethodIR, cls: str | None) -> Summary:
        key = self._key(method, cls, method.singleton, None, {}, self.framework(method, cls))
        self._solve(key)
        return self.done[key]

    def prepare(self, methods) -> None:
        for method, cls in methods:
            self.summary(method, cls)

    # -- units ------------------------------------------------------------------------------------------------------------
    def framework(self, method: MethodIR, cls: str | None) -> str:
        key = (method.file, cls)
        if key not in self._frameworks:
            found = ""
            for a in self.project.ancestors(cls) if cls else []:
                found = found or _SERVED.get(a, "")
            path = "/" + method.file
            if not found and ("/app/controllers/" in path or "/app/helpers/" in path
                              or (cls or "").endswith("Controller")):
                found = "rails"
            self._frameworks[key] = found
        return self._frameworks[key]

    def _key(self, method: MethodIR, cls, singleton: bool, shape, helpers: dict, framework: str) -> tuple:
        mid = (method.file, method.line, method.end_line, method.owner, method.name, method.singleton,
               len(method.params))
        sig = tuple(sorted((n, m.file, m.line) for n, m in helpers.items()))
        key = (mid, cls or "", singleton, shape, sig, framework)
        if key not in self.units:
            self.units[key] = _Unit(method, cls, singleton, framework, helpers)
        return key

    def _ivar_names(self, method: MethodIR) -> list:
        key = (method.file, method.line, method.owner, method.name, len(method.params))
        if key not in self._reads:
            found = {str(e.value) for e in mentioned(_body(method)) if e.kind in ("ivar", "cvar")}
            self._reads[key] = sorted(found)
        return self._reads[key]

    # -- the schedule -----------------------------------------------------------------------------------------------------
    def _solve(self, root: tuple) -> None:
        stack = [root]
        while stack:
            key = stack.pop()
            if key in self.done and key not in self.dirty:
                continue
            self.dirty.discard(key)
            self.waiting.discard(key)
            if self._out_of_budget(self.units[key].method):
                self._store(key, self._fallback(key, self.done.get(key), failed=True), stack)
                continue
            rounds = self.rounds.get(key, 0)
            if rounds and rounds >= self._most_rounds(key):
                unit = self.units[key]
                self.project.gap(unit.method.file, unit.method.line,
                                 f"taint: no fixed point for {unit.method.name}")
                self.rounds[key] = None
                self._store(key, self._capped(key, self.done.get(key)), stack)
                continue
            summary = self._evaluate(key)
            need = [d for d in dict.fromkeys(self._missing)
                    if d not in self.done and d not in self.waiting and d != key]
            if need:
                self.waiting.add(key)
                stack.append(key)
                stack.extend(reversed(need))
                continue
            for d in self._used:
                self.users.setdefault(d, {})[key] = None
                if d == key or d in self.waiting:
                    self.cyclic.update((key, d))
            self.rounds[key] = rounds + 1
            if rounds >= JOIN_AFTER:
                summary = self._joined(self.done[key], summary)
            self._store(key, summary, stack)

    def _most_rounds(self, key: tuple) -> int:
        return max(MIN_ROUNDS, ROUNDS_PER_MEMBER * len(self.cyclic))

    def _capped(self, key: tuple, old: Summary | None) -> Summary:
        return self._fallback(key, old, capped=True)

    def _store(self, key: tuple, summary: Summary, stack: list) -> None:
        old = self.done.get(key, _BOTTOM)
        self.done[key] = summary
        if _state(old) == _state(summary) and old.failed == summary.failed:
            return
        for user in self.users.get(key, ()):
            if user in self.done and user not in self.dirty and self.rounds.get(user, 0) is not None:
                self.dirty.add(user)
                stack.append(user)

    def _out_of_budget(self, method: MethodIR) -> bool:
        if not self.stopped:
            stop = self.budget.spent()
            if not stop and self.evaluations % MEM_CHECK_EVERY == MEM_CHECK_EVERY - 1:
                mb = process_memory_mb()
                stop = mb is not None and mb >= _memory_limit_mb()
            if stop:
                self.stopped = True
                self.project.gap(method.file, method.line, BUDGET_GAP)
        return self.stopped

    def _need(self, key: tuple) -> Summary:
        if self._current is None:
            self._solve(key)
            return self.done[key]
        self._used.append(key)
        found = self.done.get(key)
        if found is not None:
            return found
        if key in self.waiting or key == self._current:
            return _BOTTOM
        self._missing.append(key)
        return _WAIT

    # -- one evaluation ---------------------------------------------------------------------------------------------------
    def _start(self, key: tuple) -> tuple[dict, dict, list]:
        """(parameter placeholders, ivar placeholders, the statements) of one summary."""
        unit, shape = self.units[key], key[3]
        method = unit.method
        names = [_plain_name(p) for p in method.params]
        values, defaults = {}, []
        for i, name in enumerate(names):
            entry = shape[i] if shape is not None else None
            if shape is None or entry is not None:
                values[name] = placeholder(method, name, entry)
        for s in default_stmts(method):
            if shape is None:
                defaults.append(replace(s, kind="opassign", op="||="))
            elif str(s.target.value) not in values:
                defaults.append(s)
        ivars = {n: Value({_ivar(n): Flow()}) for n in self._ivar_names(method)}
        return values, ivars, defaults + method.body

    def _evaluate(self, key: tuple) -> Summary:
        unit = self.units[key]
        method = unit.method
        outer = self._current
        self._current, self._missing, self._used = key, [], []
        try:
            values, ivars, stmts = self._start(key)
            frame = Frame(self.project, unit.cls, unit.singleton, method.file, unit.framework, unit.helpers, self.hook,
                          self.guard, method.partial)
            self.evaluations += 1
            out = evaluate(stmts, frame, Env(dict(values), dict(ivars)))
            self.budget.spend(max(1, out.steps))
            if self._missing:
                return _BOTTOM
            return self._summarise(method, values, ivars, out)
        except Exception as err:  # noqa: BLE001 -- one method lost is a gap and a weak result, never the scan
            self.budget.spend(1)
            self.project.gap(method.file, method.line, f"taint: method not summarised ({type(err).__name__})")
            return self._fallback(key, None, failed=True)
        finally:
            self._current = outer        # the schedule reads `_missing` and `_used` next

    def _summarise(self, method: MethodIR, values: dict, ivars: dict, out) -> Summary:
        names = [_plain_name(p) for p in method.params]
        rebound = _assigned(method.body, ("lvar",))
        param_out = {n: weaken(v) if n in rebound else v for n, v in sorted(out.env.mutations.items())
                     if n in names and v.flows}
        ivars_out = {}
        for n, v in sorted(out.env.ivars.items()):
            start = ivars.get(n)
            if v is start or set(v.flows) <= {_ivar(n)} and not (v.cls or v.tag or v.fields):
                continue
            ivars_out[n] = v
        yields = []
        for i in range(max((len(y) for y in out.yields), default=0)):
            yields.append(merge(*[y[i] for y in out.yields if i < len(y)]))
        yielded = bool(out.yields)
        if not yielded and any(p.startswith("&") for p in method.params):
            spread = weaken(plain(*values.values()))        # the block may be called with anything
            yields, yielded = ([spread], True) if spread.flows else ([], False)
        hits = self._compact(method, out.hits)
        ivars_out = self._cap_fields(method, {n: self._cap(method, v, 2) for n, v in ivars_out.items()})
        ret = self._cap(method, out.ret)
        read = set(ivars)
        for v in [ret, *ivars_out.values(), *param_out.values(), *yields]:
            read.update(o.detail for o in v.flows if o.kind == "ivar")
        read.update(h.origin.detail for h in hits if h.origin.kind == "ivar")
        if len(names) + len(read) > MAX_ORIGINS:
            self.project.gap(method.file, method.line, "taint: more parameters and instance variables than are followed")
        return Summary(ret, hits, (tuple(yields),) if yielded else (), param_out, ivars_out, frozenset(read),
                       checked=out.checked)

    def _cap_fields(self, method: MethodIR, table: dict) -> dict:
        """Over the cap the rest share one weak value: joined, not dropped."""
        if len(table) <= MAX_SUMMARY_FIELDS:
            return table
        names = sorted(table)
        rest = names[MAX_SUMMARY_FIELDS:]
        joined = Value({o: Flow(f.cleansed, True)        # no paths: one small value for all of them
                        for o, f in plain(*[table[n] for n in rest]).flows.items()})
        self.project.gap(method.file, method.line, "taint: more fields than a summary keeps were joined")
        return {**{n: table[n] for n in names[:MAX_SUMMARY_FIELDS]}, **{n: joined for n in rest}}

    def _cap(self, method: MethodIR, v: Value, depth: int = 1) -> Value:
        """Bounded in width and nesting: a recursive method could otherwise build an object a level per round."""
        if not v.fields:
            return v
        if depth > MAX_NESTING:
            below: dict = {}
            _origins(v, below)
            inner = Value({o: Flow(weak=True) for o in below if o not in v.flows})
            return replace(v, flows=merge(v, inner).flows, fields={})
        fields = {k: self._cap(method, x, depth + 1) for k, x in v.fields.items()}
        return replace(v, fields=self._cap_fields(method, fields))

    def _compact(self, method: MethodIR, hits: list) -> tuple:
        """One hit per sink line for request data; placeholder hits one by one up to the cap, then one per sink line
        for "any input of the call"."""
        best: dict = {}
        for h in sorted(hits, key=lambda h: (h.file, h.line, h.kind, h.review, h.origin)):
            held = h.origin.kind in ("param", "ivar")
            best.setdefault((h.kind, h.file, h.line, h.origin if held else h.origin.kind), h)
        kept, over, counts = [], {}, [0, 0, 0]
        for h in best.values():
            # lookups by another column are counted apart: they must not push out a lookup by id
            share = 2 if h.label.startswith(lookups.COLUMN) else int(h.kind == "lookup")
            if h.origin.kind not in ("param", "ivar") or counts[share] < MAX_HITS:
                counts[share] += 1
                kept.append(h)
            else:
                over.setdefault((h.kind, h.file, h.line), h)
        if over:
            self.project.gap(method.file, method.line, "taint: more hits than a summary keeps were joined")
            any_input = _param(method, "*")
            kept += [replace(h, origin=any_input, flow=Flow(path=h.flow.path), review=True, why=_WEAK_WHY)
                     for h in over.values()]
        return tuple(kept)

    def _fallback(self, key: tuple, old: Summary | None, failed: bool = False, capped: bool = False) -> Summary:
        """Every parameter flows, weak, into all the method may give back and every sink already seen."""
        method = self.units[key].method
        values, ivars, _ = self._start(key)
        spread = weaken(plain(*values.values()))
        hits: dict = {}
        for h in old.hits if old else ():
            for o in spread.flows:
                hits[(h.kind, h.file, h.line, o)] = Hit(h.kind, h.label, h.file, h.line, o, spread.flows[o], True,
                                                       _WEAK_WHY)
        param_out = {n: spread for n in values} if spread.flows else {}
        written = _assigned(method.body, ("ivar", "cvar"))
        ivars_out = {n: spread for n in sorted(written)} if spread.flows else {}
        yields = ((spread,),) if spread.flows and any(p.startswith("&") for p in method.params) else ()
        return Summary(spread, tuple(hits.values()), yields, param_out, ivars_out, frozenset(ivars), failed, capped)

    def _joined(self, old: Summary, new: Summary) -> Summary:
        def both(a: dict, b: dict) -> dict:
            return {k: merge(a.get(k), b.get(k)) for k in sorted({*a, *b})}

        hits: dict = {}
        for h in (*old.hits, *new.hits):
            key = (h.kind, h.file, h.line, h.origin)
            if key not in hits or h.review:
                hits[key] = h
        ys = [y[0] if y else () for y in (old.yields, new.yields)]
        width = max(len(ys[0]), len(ys[1]))
        yielded = bool(old.yields or new.yields)
        yields = tuple(merge(*[y[i] for y in ys if i < len(y)]) for i in range(width))
        return Summary(merge(old.ret, new.ret), tuple(hits.values()), (yields,) if yielded else (),
                       both(old.param_out, new.param_out), both(old.ivars_out, new.ivars_out),
                       old.ivars_read | new.ivars_read, old.failed or new.failed, checked=old.checked | new.checked)

    # -- the hook ---------------------------------------------------------------------------------------------------------
    def hook(self, frame: Frame, e: Expr, recv: Value, args: list, kwargs: dict, env: Env) -> CallResult | None:
        if self._current is not None and any(_PENDING in v.flows for v in [recv, *args, *kwargs.values()]):
            return CallResult(ret=_WAIT.ret)
        if e.name == "super" and e.receiver is None:
            return self._super(frame, e, args, kwargs, env)
        found = self.resolver.resolve(frame, e, recv)
        if found is None:
            return None
        if found.mode == "new":
            return self._construct(frame, e, found.cls, args, kwargs, env)
        results = [self._call(frame, e, t, found, e.args, recv, args, kwargs, env) for t in found.targets]
        out = self._combine(results, found.certain)
        out.leaves = any(leaves_in_production(self.project, m, cls) for m, cls, _ in found.targets)
        return out

    def _super(self, frame: Frame, e: Expr, args: list, kwargs: dict, env: Env) -> CallResult | None:
        cls = frame.cls
        here = self.units[self._current].method if self._current is not None else \
            self.resolver.enclosing(cls, frame.file, e.line)
        if here is None or cls is None:
            return None
        anc = self.project.ancestors(cls)
        start = anc.index(here.owner) + 1 if here.owner in anc else len(anc)
        for a in anc[start:]:
            members = self.resolver.members(a)
            defs = (members.sing if here.singleton else members.inst).get(here.name)
            if not defs:
                continue
            exprs, same = e.args, []
            if e.value == "zsuper":         # bare `super`: the same arguments, as they are now
                args, kwargs, exprs = [], {}, []
                for p in here.params:
                    name = _plain_name(p)
                    v = env.locals.get(name, CLEAN)
                    if p.endswith(":"):
                        kwargs[name] = v
                        same.append((name, name))
                    elif not p.startswith(("**", "&")):
                        same.append((len(args), name))
                        args.append(v)
            found = Found([(m, cls, here.singleton) for m in defs],
                          len(defs) == 1 and self.resolver.clear(cls, a, here.name), "self")
            results = [self._call(frame, e, t, found, exprs, CLEAN, args, kwargs, env) for t in found.targets]
            out = self._combine(results, found.certain)
            names = dict(same)
            out.arg_out = {f"${names[k]}" if k in names else k: v for k, v in out.arg_out.items()}
            return out
        return None

    def _construct(self, frame: Frame, e: Expr, cls: str, args: list, kwargs: dict, env: Env) -> CallResult:
        hit = self.resolver.lookup(cls, "initialize", False, len(args))
        if hit is None:
            return CallResult(ret=Value(weaken(plain(*args, *kwargs.values())).flows, "new", cls=cls))
        owner, defs = hit
        found = Found([(m, cls, False) for m in defs],
                      len(defs) == 1 and self.resolver.clear(cls, owner, "initialize"), "new")
        results = [self._call(frame, e, t, found, e.args, CLEAN, args, kwargs, env) for t in found.targets]
        out = self._combine(results, found.certain)
        fields = out.ivars_out
        held = weaken(plain(*fields.values(), out.ret if _PENDING in out.ret.flows else CLEAN))
        if not found.certain:
            held = merge(held, weaken(plain(*args, *kwargs.values())))
        out.ret, out.ivars_out, out.certain = Value(held.flows, "new", cls=cls, fields=fields), {}, True
        return out

    def _call(self, frame: Frame, e: Expr, target: tuple, found: Found, exprs: list, recv: Value, args: list,
              kwargs: dict, env: Env) -> CallResult:
        """One candidate's summary over the caller's values."""
        method, cls, singleton = target
        bound = bind(method, exprs, args, kwargs)
        shape = tuple(shape_of(bound[n][0]) if n in bound else None for n in map(_plain_name, method.params))
        seen = self.shapes.setdefault((method.file, method.line, method.name, cls or ""), {})
        generic = False
        if shape not in seen:
            if len(seen) >= MAX_SHAPES:
                shape, generic = None, True
            else:
                seen[shape] = None
        framework = self.framework(method, cls)
        helpers = frame.helpers if method.name in frame.helpers or cls is None else {}
        if frame.helpers and helpers:
            framework = frame.framework
        summary = self._need(self._key(method, cls, singleton, shape, helpers, framework))
        if summary is _WAIT:
            return CallResult(ret=_WAIT.ret)
        out = self._apply(frame, e, method, summary, found, bound, recv, args, kwargs, env, generic)
        out.method = method
        return out

    def _apply(self, frame: Frame, e: Expr, method: MethodIR, s: Summary, found: Found, bound: dict, recv: Value,
               args: list, kwargs: dict, env: Env, generic: bool) -> CallResult:
        hop = (frame.file, e.line, f"{e.name}({', '.join(text(a) for a in e.args[:3])})")
        mapping: dict = {}
        for name, (v, _) in bound.items():
            v = add_hop(v, *hop)
            mapping[_param(method, name)] = v
            for k, x in v.fields.items():
                mapping[_param(method, f"{name}\x01{k}")] = x
        every = weaken(plain(*args, *kwargs.values(), recv))
        mapping[_param(method, "*")] = add_hop(every, *hop)

        def ivar(name: str) -> Value | None:
            if found.mode == "self":
                v = env.ivars.get(name)
                if v is None:       # a summary passes it on to whoever calls it
                    return None if self._current is not None else CLEAN
            elif found.mode == "obj" and name == RECORD:
                v = weaken(plain(recv))
            elif found.mode == "obj":
                v = recv.fields.get(name)
                if v is None:
                    v = CLEAN if recv.fields else weaken(plain(recv))
                if PUT in recv.fields:
                    v = merge(v, weaken(recv.fields[PUT]))
            else:
                return CLEAN
            return add_hop(v, *hop)

        origins: dict = {}
        for v in [s.ret, *s.ivars_out.values(), *s.param_out.values(), *(y for ys in s.yields for y in ys)]:
            _origins(v, origins)
        for h in s.hits:
            origins[h.origin] = None
        for kind, detail in s.checked:
            if kind == "ivar":
                origins[_ivar(detail)] = None
        for o in origins:
            if o.kind == "param":
                mapping.setdefault(o, CLEAN)
            elif o.kind == "ivar":
                v = ivar(o.detail)
                if v is not None:
                    mapping[o] = v

        def sub(v: Value) -> Value:
            return substitute(v, mapping)

        hits = []
        for h in s.hits:
            why = _SHAPE_WHY if generic else h.why
            review = h.review or generic
            m = mapping.get(h.origin)
            if m is None:
                path = (hop,) + h.flow.path
                hits.append(replace(h, flow=replace(h.flow, path=path), review=review, why=why))
                continue
            for o, f in m.flows.items():
                flow = Flow(f.cleansed | h.flow.cleansed, f.weak or h.flow.weak, (f.path + h.flow.path)[-12:])
                hits.append(Hit(h.kind, h.label, h.file, h.line, o, flow, review, why))
        checked = set()
        for kind, detail in s.checked:
            if kind in ("param", "ivar"):
                base = detail.split("\x01")[0]
                o = _param(method, base) if kind == "param" else _ivar(detail)
                m = mapping.get(o)
                checked.update((x.kind, x.detail) for x in m.flows) if m is not None else checked.add((kind, detail))
            else:
                checked.add((kind, detail))

        arg_out: dict = {}
        for name, v in s.param_out.items():
            where = bound.get(name, (None, []))[1]
            added = sub(v)
            if not added.flows:
                continue
            for at in where:
                arg_out[at] = weaken(added) if len(where) > 1 else added
        written = {}
        for name, v in s.ivars_out.items():
            v = sub(v)
            if found.mode == "self" and self._current is not None and name not in env.ivars:
                v = merge(v, Value({_ivar(name): Flow(weak=True)}))     # it may not have been written
            written[name] = v
        ret = sub(s.ret)
        if method.visibility == "scope":
            ret = replace(ret, tag="relation", cls=method.owner)
        out = CallResult(ret=ret, hits=hits, yields=[[sub(y) for y in ys] for ys in s.yields], arg_out=arg_out,
                         checked=frozenset(checked), certain=not (s.failed or s.capped))
        if found.mode == "obj" and written:
            fields = dict(recv.fields)
            for name, v in written.items():
                fields[name] = merge(fields.get(name), v)
            out.recv_out = replace(recv, flows=merge(recv, weaken(plain(*written.values()))).flows, fields=fields)
        elif found.mode in ("self", "new"):
            out.ivars_out = written
        return out

    @staticmethod
    def _combine(results: list, certain: bool) -> CallResult:
        certain = certain and len(results) == 1 and results[0].certain
        if len(results) == 1:
            out = results[0]
        else:
            def table(name: str) -> dict:
                keys = {k: None for r in results for k in getattr(r, name)}
                return {k: merge(*[getattr(r, name).get(k) for r in results]) for k in keys}

            width = max((len(y) for r in results for y in r.yields), default=0)
            yields = [[merge(*[y[i] for r in results for y in r.yields if i < len(y)]) for i in range(width)]]
            recvs = [r.recv_out for r in results if r.recv_out is not None]
            out = CallResult(merge(*[r.ret for r in results]), [h for r in results for h in r.hits],
                             yields if any(r.yields for r in results) else [], table("arg_out"), merge(*recvs) if recvs else None,
                             table("ivars_out"), checked=frozenset().union(*[r.checked for r in results]))
        out.candidates, out.certain = len(results), certain
        if not certain:
            out.ret = weaken(out.ret)
            out.hits = [replace(h, review=True, why=h.why or _WEAK_WHY) for h in out.hits]
            out.yields = [[weaken(v) for v in y] for y in out.yields]
            out.arg_out = {k: weaken(v) for k, v in out.arg_out.items()}
            out.ivars_out = {k: weaken(v) for k, v in out.ivars_out.items()}
            if out.recv_out is not None:
                out.recv_out = weaken(out.recv_out)
        return out


def _origins(v: Value, into: dict) -> None:
    for o in v.flows:
        into[o] = None
    for x in v.fields.values():
        _origins(x, into)


def _state(s: Summary) -> tuple:
    def table(t: dict) -> tuple:
        return tuple(sorted((k, state_key(v)) for k, v in t.items()))

    hits = tuple(sorted((h.kind, h.file, h.line, h.origin, h.review, tuple(sorted(h.flow.cleansed)), h.flow.weak)
                        for h in s.hits))
    return (state_key(s.ret), hits, tuple(tuple(state_key(v) for v in y) for y in s.yields), table(s.param_out),
            table(s.ivars_out), tuple(sorted(s.ivars_read)), tuple(sorted(s.checked)))


def get_solver(project) -> Solver:
    if "rb_solver" not in project.cache:
        project.cache["rb_solver"] = Solver(project)
    return project.cache["rb_solver"]
