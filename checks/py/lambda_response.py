"""Event data in the response a Lambda handler returns to API Gateway, an ALB or a function URL.

The proxy response is a dict: `body` sent with an HTML Content-Type is XSS (PY-XSS-003), and event
data in a `Location` header is an open redirect (REDIRECT-001). This module follows the *shape* of
what a handler returns -- dict literals, `dict(...)`, stores, `update`, unpacking, and helpers in
any project module whose value is returned (or that are handed the dict) -- one state per path, so
a type set on one branch is not read as set on another. It runs no taint analysis of its own: what
each value expression carries comes from the taint solver (`analyze_function(..., probe=...)`).

Sure needs a proven HTML type (body) or a certain `Location` key. Anything that cannot be read --
a missing or non-constant type, an unknown dict merged in, too many paths -- is REVIEW. A constant
JSON or plain-text type clears the body, and so does `json.dumps` with no type when the headers are
readable. A `Location` redirects only with a 3xx status; an unreadable status is REVIEW.

A reply that cannot be followed (a library response object, a call that does not resolve, a handler
under an unknown decorator) is listed in one scan note, and is REVIEW when event data went into it.
Instances of project classes and their methods are in `lambda_objects`, with a net under them: a
field that may hold event data is REVIEW unless the methods that write it were run.
"""
from __future__ import annotations

import ast
from http import HTTPStatus
from typing import Optional

from checks.py import taint_tables as T
from checks.py.aws_clients import _bindings, service_of
from checks.py.callgraph import _dotted, find_method, resolve_call
from checks.py.entry import entries_for_lambda, entry_self_taint
from checks.py.lambda_objects import Objects, _Obj, class_info
from checks.py.project import PyProject, Symbol
from checks.py.summaries import get_summaries
from checks.py.taint import (NO_TAINT, Label, SinkHit, _resolve_class, _Solver, analyze_function, effective_labels,
                             is_plain_method, is_static, unsanitize)

_MAX_STATES = 24
_MAX_DEPTH = 5
_MAX_CALLS = 200
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_RESPONSE_KEYS = ("statusCode", "body", "headers", "multiValueHeaders")
_HEADER_KEYS = ("headers", "multiValueHeaders")
# Calls that only read a dict handed to them; any other unresolved call may change it.
_READERS = frozenset({"dumps", "str", "repr", "len", "print", "list", "sorted", "debug", "info", "warning", "warn",
                      "error", "exception", "critical", "log", "isinstance"})
# Calls whose result is data, never a reply object: a reply built from one needs no following.
_DATA_CALLS = _READERS | frozenset({
    "loads", "int", "float", "bool", "round", "format", "join", "lower", "upper", "strip", "lstrip", "rstrip",
    "replace", "split", "encode", "decode", "hexdigest", "b64encode", "b64decode", "escape", "get", "items",
    "keys", "values", "pop", "copy", "deepcopy"})
# Decorators that leave the reply alone: Powertools' (methods of a Logger, Tracer or Metrics, or
# anything imported from the package) and the method kinds.
_KEEPS_REPLY = frozenset({"inject_lambda_context", "capture_lambda_handler", "log_metrics", "capture_method",
                          "capture_cold_start", "staticmethod", "classmethod"})
_SAFE_TYPES = ("application/json", "text/plain", "text/csv", "application/pdf", "application/octet-stream")


class _Ctx:
    """One analysed function (or module): where its expressions are and what each one carries."""

    def __init__(self, sym: Symbol, taints: Optional[dict], failed: bool = False):
        self.sym = sym
        self.taints = taints if taints is not None else {}
        self.failed = failed

    def taint(self, node) -> frozenset:
        if self.failed:
            return frozenset({Label("unknown", f"{self.sym.qualname}:analysis-failed")})
        return self.taints.get(id(node), NO_TAINT)


class _Leaf:
    """A value that is not a container. `node` produced it; `use` is the name that read it here
    (it sees guards applied after the assignment); `parts` are earlier values it was built from."""

    def __init__(self, node, ctx: _Ctx, use: Optional[tuple] = None, parts: tuple = ()):
        self.node, self.ctx, self.use, self.parts = node, ctx, use, parts
        self.unfollowed = False  # a value the reader cannot follow: it may be a reply of any shape
        self.built = False  # an augmented value: `node` is only its last addition
        self.review = False  # stands for what an unproven object may hold: never sure
        self.net: frozenset = NO_TAINT  # the net's label, when the leaf only stands for it
        self.fixed = False  # read from another object's field: a later name keeps these labels
        self.loose: frozenset = NO_TAINT  # read from an escaped object

    def labels(self, kind: str) -> frozenset:
        return self.value_labels(kind) | effective_labels(self.loose, kind)

    def value_labels(self, kind: str) -> frozenset:
        own = NO_TAINT
        if self.node is not None:
            own = effective_labels(self.ctx.taint(self.node), kind)
        for p in self.parts:
            own |= p.labels(kind)
        if self.use is None:
            return own
        if self.node is not None and not own:
            return NO_TAINT  # this path assigned a clean value, whatever the name holds elsewhere
        return effective_labels(self.use[1].taint(self.use[0]), kind)

    def site(self) -> tuple:
        return self.use if self.use is not None else (self.node, self.ctx)

    def sig(self) -> tuple:
        return (id(self.node), id(self.use[0]) if self.use else 0, id(self.ctx), tuple(p.sig() for p in self.parts),
                bool(self.loose))


def _flat(leaf: _Leaf) -> tuple:
    """`leaf` and its parts as parts with none of their own, so a long `b += v` chain does not
    nest. A part that carries nothing, or what another part already carries, adds nothing."""
    out: dict = {}
    for p in leaf.parts + (leaf,):
        own = p.ctx.taint(p.node) if p.node is not None else NO_TAINT
        if own or p.loose:
            key = (own, None if p.use is None else p.use[1].taint(p.use[0]), p.loose)
            flat = p
            if p.parts:
                flat = _Leaf(p.node, p.ctx, p.use)
                flat.loose = p.loose
            out.setdefault(key, flat)
    return tuple(out.values())


class _Dict:
    def __init__(self, fields=None, extra=(), opened=False, shadow=frozenset()):
        self.fields: dict = dict(fields or {})   # constant key -> ref
        self.extra: tuple = tuple(extra)         # refs that may sit under any key
        self.opened = opened                     # other keys may exist
        self.shadow: frozenset = shadow          # keys an unknown merge may have replaced

    def copy(self) -> "_Dict":
        return _Dict(self.fields, self.extra, self.opened, self.shadow)

    def set(self, key: str, ref: int) -> None:
        self.fields[key] = ref
        self.shadow = self.shadow - {key}

    def open_with(self, ref: Optional[int]) -> None:
        self.opened = True
        self.shadow = frozenset(self.fields)
        if ref is not None and ref not in self.extra:
            self.extra = self.extra + (ref,)

    def merge(self, other: "_Dict") -> None:
        """`{**self, **other}`."""
        self.extra = self.extra + tuple(r for r in other.extra if r not in self.extra)
        if other.opened:
            self.opened = True
            self.shadow = self.shadow | (frozenset(self.fields) - frozenset(other.fields))
        for k, r in other.fields.items():
            self.fields[k] = r
            self.shadow = (self.shadow | {k}) if k in other.shadow else (self.shadow - {k})


class _Seq:
    """A list, a tuple, or (`choice`) one of several values after paths were joined."""

    def __init__(self, items=(), choice: bool = False):
        self.items: tuple = tuple(items)
        self.choice = choice


class _State:
    def __init__(self, env=None, heap=None, imprecise: bool = False):
        self.env: dict = dict(env or {})
        self.heap: dict = dict(heap or {})  # ref -> object; objects are replaced, never changed
        self.imprecise = imprecise

    def fork(self) -> "_State":
        return _State(self.env, self.heap, self.imprecise)

    def sig(self) -> tuple:
        seen: set = set()

        def of(ref):
            obj = self.heap.get(ref)
            if isinstance(obj, _Leaf):
                return obj.sig()
            if ref in seen or obj is None:
                return (ref,)
            seen.add(ref)
            if isinstance(obj, _Obj):
                out = (id(obj.info.sym.node), tuple((k, of(r)) for k, r in sorted(obj.fields.items())),
                       tuple(of(r) for r in obj.bag), obj.dirty)
            elif isinstance(obj, _Dict):
                out = (tuple((k, of(r)) for k, r in sorted(obj.fields.items())), tuple(of(r) for r in obj.extra),
                       obj.opened, tuple(sorted(obj.shadow)))
            else:
                out = tuple(of(r) for r in obj.items)
            seen.discard(ref)
            return out

        return tuple((n, of(r)) for n, r in sorted(self.env.items()))


class _Frame:
    def __init__(self, ctx: _Ctx, fn, relevant: frozenset, depth: int, local_defs: dict, method=None, cls=None):
        self.method = method  # (receiver name, class of the instance, class defining this method)
        self.cls = cls  # (first parameter of a classmethod, its class)
        self.class_body = False  # reading a class attribute: names are the module's
        self.params = frozenset() if fn is None else frozenset(
            a.arg for a in ast.walk(fn.args) if isinstance(a, ast.arg))
        self.ctx, self.fn, self.relevant, self.depth = ctx, fn, relevant, depth
        self.returns: list = []  # (state, ref or None)
        self.local_defs = local_defs
        self.joined = False  # past the path cap: every later branch is joined at once


def _structural(expr) -> set:
    """Names whose container shape the value of `expr` may carry."""
    out: set = set()
    stack = [expr]
    while stack:
        e = stack.pop()
        if isinstance(e, ast.Name):
            out.add(e.id)
        elif isinstance(e, ast.Dict):
            stack += e.values
        elif isinstance(e, (ast.List, ast.Tuple)):
            stack += e.elts
        elif isinstance(e, ast.IfExp):
            stack += [e.body, e.orelse]
        elif isinstance(e, ast.BoolOp):
            stack += e.values
        elif isinstance(e, ast.BinOp):
            stack += [e.left, e.right]
        elif isinstance(e, (ast.Subscript, ast.Attribute, ast.Starred, ast.Await, ast.NamedExpr)):
            stack.append(e.value)
        elif isinstance(e, ast.Call):
            stack += list(e.args) + [k.value for k in e.keywords]
            if isinstance(e.func, ast.Attribute):
                stack.append(e.func.value)
    return out


def _root(node) -> Optional[str]:
    while isinstance(node, (ast.Subscript, ast.Attribute, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_alias(value) -> bool:
    """`value` may be an object another name holds, not a new one."""
    if isinstance(value, ast.Call):
        return isinstance(value.func, ast.Attribute) and value.func.attr in ("get", "setdefault")
    return isinstance(value, (ast.Name, ast.Subscript, ast.Attribute))


def _relevant(fn) -> frozenset:
    """Names that can reach a dict the caller sees; other assignments are not tracked. That is
    what a return carries, key names, the parameters (the caller's objects) and every name the
    function does not bind itself (a module's dict)."""
    args = {a.arg for a in ast.walk(fn.args) if isinstance(a, ast.arg)}
    bound = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    names: set = set(args)
    names |= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id not in bound}
    flows: list = []  # (target root, value)
    for n in ast.walk(fn):
        if isinstance(n, ast.Dict):
            names |= {k.id for k in n.keys if isinstance(k, ast.Name)}
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Name):
            names.add(n.slice.id)
        if isinstance(n, ast.Return) and n.value is not None:
            names |= _structural(n.value)
        elif isinstance(n, ast.Assign):
            flows += [(_root(t), n.value) for t in n.targets]
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            flows.append((_root(n.target), n.value))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            flows += [(_root(n.func.value), a) for a in list(n.args) + [k.value for k in n.keywords]]
    while True:
        before = len(names)
        for target, value in flows:
            if target in names:
                names |= _structural(value)
            elif target and _is_alias(value) and _root(value) in names:
                names.add(target)  # an alias: a store through it changes the returned dict
        if len(names) == before:
            return frozenset(names)


class _Walker(Objects):
    def __init__(self, project: PyProject):
        self.project = project
        self.next_ref = 0
        self.calls = 0
        self.ctxs: dict = {}
        self.modules: dict = {}
        self.evaluated: dict = {}  # (module, name) -> (ref, the objects under it)
        self.solvers: dict = {}
        self.found: dict = {}  # (rule, file, line) -> [review, source, node, kind, sink]
        self.unchecked: set = set()  # (file, line) of replies that were not followed
        self.netted_only: list = []  # what only the net saw in the reply being judged
        self.seen_rules: set = set()  # the rules the reader itself found in it
        self.entry_params: frozenset = frozenset()  # the running handler's parameter names
        self.aliases: dict = {}
        self.synthetic: list = []  # nodes made here, kept so their ids stay their own
        self.relevants: dict = {}
        self.bound: dict = {}
        self.init_objects()

    def module_frame(self, module: str) -> _Frame:
        """A frame for module-level and class-body expressions."""
        mod = self.project.module(module)
        ctx = self.ctxs.get(("<module>", module))
        if ctx is None:
            ctx = self.ctxs[("<module>", module)] = _Ctx(Symbol(mod.name, "<module>", "class", mod.pf.tree), {})
        return _Frame(ctx, None, frozenset(), 0, {})

    # -- objects ----------------------------------------------------------

    def new(self, state: _State, obj) -> int:
        self.next_ref += 1
        state.heap[self.next_ref] = obj
        return self.next_ref

    def leaf(self, state: _State, frame: _Frame, node, unfollowed: bool = False) -> int:
        obj = _Leaf(node, frame.ctx)
        obj.unfollowed = unfollowed
        return self.new(state, obj)

    def holds_dicts(self, state: _State, ref: int) -> bool:
        obj = state.heap.get(ref)
        if isinstance(obj, _Dict):
            return any(isinstance(state.heap.get(r), _Dict) for r in obj.fields.values())
        return isinstance(obj, _Seq) and not obj.choice and any(isinstance(state.heap.get(r), _Dict) for r in obj.items)

    def spread(self, state: _State, d: _Dict, ref: int) -> None:
        """`{**d, **<ref>}`: a value that is not a known dict may hold any key."""
        other = state.heap.get(ref)
        if isinstance(other, _Dict):
            d.merge(other)
        else:
            d.open_with(ref)

    def as_dict(self, state: _State, ref: int) -> Optional[_Dict]:
        """A private, writable copy of the dict at `ref` (an unknown value becomes an open dict)."""
        obj = state.heap.get(ref)
        if isinstance(obj, _Dict):
            out = obj.copy()
        elif isinstance(obj, _Leaf):
            out = _Dict(opened=True, extra=(self.new(state, obj),))
        elif (isinstance(obj, _Seq) and obj.choice
              and any(isinstance(state.heap.get(r), _Dict) for r in obj.items)):
            out = _Dict()  # one of several dicts: a store goes into whichever it is
            for r in obj.items:
                item = state.heap.get(r)
                if isinstance(item, _Dict):
                    self.either(state, out, item)
                else:
                    out.opened, out.extra = True, out.extra + (r,)
            state.imprecise = True
        else:
            return None
        state.heap[ref] = out
        return out

    # -- analysis ---------------------------------------------------------

    def context(self, sym: Symbol, seeds: dict, self_taint: Optional[dict] = None,
                request_params: frozenset = frozenset()) -> _Ctx:
        key = (id(sym.node), frozenset(seeds.items()),
               None if self_taint is None else frozenset(self_taint.items()))
        ctx = self.ctxs.get(key)
        if ctx is None:
            cache = get_summaries(self.project)
            probe: dict = {}
            try:
                if self_taint is None:
                    self_taint = cache.self_taint(sym) if sym.kind == "method" else {}
                analyze_function(self.project, sym, seeds, cache.summary, self_taint, request_params, probe=probe)
                ctx = _Ctx(sym, probe)
            except Exception:
                cache.failed.append(sym)
                ctx = _Ctx(sym, None, failed=True)
            self.ctxs[key] = ctx
        return ctx

    def run_function(self, ctx: _Ctx, fn, state: _State, depth: int, outer: Optional[_Frame] = None,
                     method=None, cls=None) -> list:
        """[(state, ref or None)] for every way `fn` returns, starting from `state`."""
        local = {n.name: n for n in ast.walk(fn) if isinstance(n, _FUNCS) and n is not fn}
        relevant = self.relevants.get(id(fn))
        if relevant is None:
            relevant = self.relevants[id(fn)] = _relevant(fn)
        if outer is not None:
            method, cls = outer.method, outer.cls
        frame = _Frame(ctx, fn, relevant, depth, {**(outer.local_defs if outer else {}), **local}, method, cls)
        for live in self.body(frame, fn.body, [state]):
            frame.returns.append((live, None))
        return frame.returns

    def body(self, frame: _Frame, body: list, states: list) -> list:
        for st in body:
            if not states:
                break
            states = self.limit(frame, self.stmt(frame, st, states))
        return states

    def limit(self, frame: _Frame, states: list) -> list:
        if len(states) < 2:
            return states
        if frame.joined:  # comparing states costs their size at every statement
            return [self.join(states, frame.method is not None)]
        unique: dict = {}
        for s in states:
            unique.setdefault((s.sig(), s.imprecise), s)
        states = list(unique.values())
        if len(states) <= _MAX_STATES:
            return states
        frame.joined = True
        return [self.join(states, frame.method is not None)]

    def join(self, states: list, by_field: bool = False) -> _State:
        """One state for many paths. Which value goes with which is lost, so it is imprecise when
        a name or a dict differs between them; when only objects' fields do, each field holds what
        any path left and nothing of a reply's shape is mixed. `by_field` (the paths of an object's
        methods) also allows one differing key of a dict and names that hold no dict with keys."""
        out = _State(heap=states[0].heap, imprecise=any(s.imprecise for s in states))

        def shaped(refs) -> bool:
            return any(isinstance(o, _Dict) and o.fields
                       or isinstance(o, _Seq) and o.choice and shaped(o.items)
                       for o in (out.heap.get(r) for r in refs))
        for s in states[1:]:
            for ref, obj in s.heap.items():
                have = out.heap.get(ref)
                if have is obj:
                    continue
                if have is None:
                    out.heap[ref] = obj
                elif isinstance(obj, _Obj):
                    if isinstance(have, _Obj):
                        merged = have.copy()
                        for name, r in obj.fields.items():
                            old = merged.fields.get(name)
                            merged.fields[name] = r if old in (None, r) else self.choice(out, (old, r))
                            self.field_refs.add(merged.fields[name])
                        merged.dirty = merged.dirty or obj.dirty
                        merged.bag = tuple(dict.fromkeys(merged.bag + obj.bag))
                        obj = merged
                    out.heap[ref] = obj
                elif isinstance(obj, _Dict):  # over a leaf, the dict made from it holds it too
                    if isinstance(have, _Dict):
                        out.imprecise |= not by_field or have.fields.keys() != obj.fields.keys() \
                            or (have.opened, have.shadow, have.extra) != (obj.opened, obj.shadow, obj.extra) \
                            or sum(have.fields[k] != r for k, r in obj.fields.items()) > 1
                    else:
                        out.imprecise |= not by_field or bool(obj.fields)
                    if isinstance(have, _Dict):
                        merged = have.copy()
                        self.either(out, merged, obj)
                        obj = merged
                    out.heap[ref] = obj
                elif isinstance(obj, _Seq) and isinstance(have, _Seq) and not obj.choice:
                    out.heap[ref] = _Seq(dict.fromkeys(have.items + obj.items), have.choice)
        for name in {n for s in states for n in s.env}:
            refs = tuple(dict.fromkeys(s.env[name] for s in states if name in s.env))
            out.env[name] = refs[0] if len(refs) == 1 else self.choice(out, refs)
            out.imprecise |= len(refs) > 1 and (not by_field or shaped(refs))
        return out

    def squash(self, pairs: list) -> list:
        """(state, ref) pairs, joined into one when there are more than the cap: never dropped."""
        return pairs if len(pairs) <= _MAX_STATES else [self.one(pairs)]

    def one_dict(self, step: list) -> tuple:
        """(state, dict) holding every dict of `step`: a key with several values holds a choice."""
        state = self.join([s for s, _ in step])
        out = _Dict()
        for _, d in step:
            self.either(state, out, d)
        return state, out

    def either(self, state: _State, into: _Dict, other: _Dict) -> None:
        """`into` now stands for itself or `other`: a key with two values holds a choice."""
        into.opened = into.opened or other.opened
        into.shadow = into.shadow | other.shadow
        into.extra = into.extra + tuple(r for r in other.extra if r not in into.extra)
        for key, ref in other.fields.items():
            old = into.fields.get(key)
            into.fields[key] = ref if old is None or old == ref else self.choice(state, (old, ref))

    def choice(self, state: _State, refs) -> int:
        flat: list = []
        for r in refs:
            obj = state.heap.get(r)
            flat += obj.items if isinstance(obj, _Seq) and obj.choice else [r]
        return self.new(state, _Seq(dict.fromkeys(flat), choice=True))

    # -- statements -------------------------------------------------------

    def stmt(self, frame: _Frame, st, states: list) -> list:
        for s in states:
            self.expose(frame, st, s)
        if isinstance(st, ast.Return):
            for s in states:
                if st.value is None:
                    frame.returns.append((s, None))
                else:
                    frame.returns += self.eval(frame, st.value, s)
            return []
        if isinstance(st, ast.Raise):
            return []
        if isinstance(st, ast.Assert):
            for s in states:
                self.effects(frame, st.test, s)
            return states
        if isinstance(st, (ast.Assign, ast.AnnAssign)):
            if st.value is None:
                return states
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            if not isinstance(st.value, (ast.Call, ast.Await)) and not any(
                    _root(t) in frame.relevant or isinstance(t, (ast.Tuple, ast.List)) for t in targets):
                for s in states:
                    self.effects(frame, st.value, s)
                return states
            out: list = []
            for s in states:
                for s2, ref in self.eval(frame, st.value, s):
                    for t in targets:
                        self.store(frame, s2, t, ref, st.value)
                    out.append(s2)
            return out
        if isinstance(st, ast.AugAssign):
            if _root(st.target) not in frame.relevant:
                for s in states:
                    self.effects(frame, st.value, s)
                return states
            out = []
            for s in states:
                for s2, ref in self.eval(frame, st.value, s):
                    out.append(self.augment(frame, s2, st, ref))
            return out
        if isinstance(st, ast.Expr):
            out = []
            for s in states:
                out += [s2 for s2, _ in self.eval(frame, st.value, s)]
            return out
        if isinstance(st, ast.Delete):
            for s in states:
                for t in st.targets:
                    if isinstance(t, ast.Subscript):
                        self.delete(frame, s, t)
            return states
        if isinstance(st, ast.If):
            for walrus in (n for n in ast.walk(st.test) if isinstance(n, ast.NamedExpr)):
                states = [self.one(self.eval(frame, walrus, s))[0] for s in states]
            for s in states:
                self.effects(frame, st.test, s)
            held = [(s, self.truth(frame, s, st.test)) for s in states]
            return (self.body(frame, st.body, [s.fork() for s, t in held if t is not False])
                    + self.body(frame, st.orelse, [s.fork() for s, t in held if t is not True]))
        if isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
            for s in states:
                self.effects(frame, st.test if isinstance(st, ast.While) else st.iter, s)
            self.looping += 1
            for _ in range(2):  # none, one and two passes of the loop
                entry = [s.fork() for s in states]
                if not isinstance(st, ast.While):
                    for s in entry:
                        self.store(frame, s, st.target, None, st.iter)
                states = self.limit(frame, states + self.body(frame, st.body, entry))
            self.looping -= 1
            return self.body(frame, st.orelse, states)
        if isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                if item.optional_vars is None:
                    for s in states:
                        self.effects(frame, item.context_expr, s)
                if item.optional_vars is not None:
                    for s in states:
                        entered = self.receiver(frame, s, item.context_expr)
                        ref = None
                        if entered is not None:  # `with A(v) as a`: the instance itself
                            s.heap, ref = entered[0].heap, entered[1]
                        else:
                            self.effects(frame, item.context_expr, s)
                        self.store(frame, s, item.optional_vars, ref, item.context_expr)
            return self.body(frame, st.body, states)
        if isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            mark = len(frame.returns)
            seen = [s.fork() for s in states]
            live = states
            goes_on = any(not isinstance(h.body[-1], (ast.Return, ast.Raise)) for h in st.handlers) \
                or any(isinstance(n, ast.Return) for f in st.finalbody for n in ast.walk(f))
            self.cut_short += goes_on
            if goes_on and frame.method:  # this method's own writes may be left half done
                me, info, _ = frame.method
                for s in states:
                    self.voided.update({(s.env.get(me), id(frame.fn)), (-id(info.sym.node), id(frame.fn))})
            for inner in st.body:
                live = self.limit(frame, self.stmt(frame, inner, live)) if live else []
                seen = self.limit(frame, seen + [s.fork() for s in live])
            self.cut_short -= goes_on
            out = self.body(frame, st.orelse, live)
            for h in st.handlers:
                out += self.body(frame, h.body, [s.fork() for s in seen])
            if st.finalbody:
                for s, _ in frame.returns[mark:]:
                    for after in self.body(frame, st.finalbody, [s.fork()])[:1]:
                        s.heap, s.env = after.heap, after.env
                out = self.body(frame, st.finalbody, out)
            return out
        if isinstance(st, ast.Match):
            for s in states:
                self.effects(frame, st.subject, s)
            out = [s.fork() for s in states]
            for case in st.cases:
                if case.guard is not None:
                    for s in states:
                        self.effects(frame, case.guard, s)
                out += self.body(frame, case.body, [s.fork() for s in states])
            return out
        return states

    def truth(self, frame: _Frame, state: _State, test) -> Optional[bool]:
        """What `test` is on this path when it tests a tracked name bound to a constant, else None."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            got = self.truth(frame, state, test.operand)
            return None if got is None else not got
        is_none = None
        if (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Is, ast.IsNot))
                and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None):
            is_none, test = isinstance(test.ops[0], ast.Is), test.left
        # only a tracked name: every one of its assignments was followed on this path
        if not (isinstance(test, ast.Name) and test.id in frame.relevant and test.id in state.env):
            return None
        obj = state.heap.get(state.env[test.id])
        if not (isinstance(obj, _Leaf) and isinstance(obj.node, ast.Constant) and not obj.parts):
            return None
        return bool(obj.node.value) if is_none is None else (obj.node.value is None) == is_none

    def store(self, frame: _Frame, state: _State, target, ref: Optional[int], value) -> None:
        if isinstance(target, ast.Name):
            state.env[target.id] = ref if ref is not None else self.leaf(state, frame, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            obj = state.heap.get(ref) if ref is not None else None
            elts = obj.items if isinstance(obj, _Seq) and not obj.choice and len(obj.items) == len(target.elts) else None
            for i, t in enumerate(target.elts):
                self.store(frame, state, t, elts[i] if elts else None, value)
        elif isinstance(target, ast.Attribute):
            self.store_attribute(frame, state, target, ref if ref is not None else self.leaf(state, frame, value))
        elif isinstance(target, ast.Subscript):
            box = self.lookup(frame, state, target.value)
            d = self.as_dict(state, box) if box is not None else None
            if d is None:
                if box is not None and box in self.field_refs:
                    self.absorb(state, box, [ref if ref is not None else self.leaf(state, frame, value)])
                return
            ref = ref if ref is not None else self.leaf(state, frame, value)
            key = self.constant(frame, state, target.slice)
            if key is None:
                d.open_with(ref)
            else:
                d.set(key, ref)

    def augment(self, frame: _Frame, state: _State, st: ast.AugAssign, ref: int) -> _State:
        box = self.lookup(frame, state, st.target)
        obj = state.heap.get(box) if box is not None else None
        if isinstance(obj, _Dict) and isinstance(st.op, ast.BitOr):
            self.spread(state, self.as_dict(state, box), ref)
            return state
        old = _flat(obj) if isinstance(obj, _Leaf) else ()
        leaf = _Leaf(st.value, frame.ctx, parts=old)
        leaf.built = True
        leaf.loose = self.mentions(frame, state, st.value)
        self.store(frame, state, st.target, self.new(state, leaf), st.value)
        return state

    def delete(self, frame: _Frame, state: _State, target: ast.Subscript) -> None:
        box = self.lookup(frame, state, target.value)
        key = self.constant(frame, state, target.slice)
        if box is not None and key is not None and isinstance(state.heap.get(box), _Dict):
            self.as_dict(state, box).fields.pop(key, None)

    def lookup(self, frame: _Frame, state: _State, expr) -> Optional[int]:
        """The object a store goes into: a name, or a key or `.get` chain below one."""
        if isinstance(expr, ast.Name):
            if expr.id not in state.env:
                ref = self.module_value(state, frame.ctx.sym.module, expr.id)
                state.env[expr.id] = ref if ref is not None else self.leaf(state, frame, expr)
            return state.env[expr.id]
        if isinstance(expr, ast.Attribute):
            return self.attribute_box(frame, state, expr)
        if isinstance(expr, ast.Subscript):
            box = self.lookup(frame, state, expr.value)
            key = self.constant(frame, state, expr.slice)
            if box is None or key is None:
                return None
            obj = state.heap.get(box)
            if isinstance(obj, _Dict) and key in obj.fields:
                return obj.fields[key]
            d = self.as_dict(state, box)
            if d is None:
                return None
            child = self.new(state, _Dict(opened=d.opened))
            d.fields[key] = child
            return child
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                and expr.func.attr in ("get", "setdefault")):
            got = self.method(frame, expr, state)  # `r.setdefault('headers', {})['Location'] = v`
            return got[0][1] if got else None
        return None

    # -- values -----------------------------------------------------------

    def constant(self, frame: _Frame, state: _State, node) -> Optional[str]:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            ref = state.env.get(node.id)
            if ref is None:
                ref = self.module_value(state, frame.ctx.sym.module, node.id)
            obj = state.heap.get(ref)
            if isinstance(obj, _Leaf) and isinstance(obj.node, ast.Constant) and isinstance(obj.node.value, str):
                return obj.node.value
        return None

    def module_value(self, state: _State, module: str, name: str, depth: int = 0) -> Optional[int]:
        """A module-level (or imported) constant, dict or list; None when it is not one."""
        mod = self.project.module(module)
        if mod is None or depth > 3:
            return None
        info = self.modules.get(mod.name)
        if info is None:
            values: dict = {}
            for st in mod.pf.tree.body:
                if isinstance(st, ast.Assign):
                    for t in st.targets:
                        if isinstance(t, ast.Name):
                            values.setdefault(t.id, []).append(st.value)
            changed: set = set()
            for fn in (n for n in ast.walk(mod.pf.tree) if isinstance(n, _FUNCS)):
                for n in ast.walk(fn):
                    if isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)):
                        changed.add(_root(n))
                    elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                          and n.func.attr in ("update", "setdefault", "pop", "clear")):
                        changed.add(_root(n.func.value))
                    elif isinstance(n, ast.Global):
                        changed.update(n.names)
            info = self.modules[mod.name] = (values, changed)
        values, changed = info
        bound = values.get(name)
        if bound is None:
            other = self.project.resolve(mod.name, name)
            if other is not None and other.kind == "assign" and other.module != mod.name:
                return self.module_value(state, other.module, other.qualname, depth + 1)
            return None
        key = (mod.name, name)
        held = f"<{mod.name}.{name}>"  # a module instance is part of what tells paths apart
        if key in self.evaluated:
            ref, objects = self.evaluated[key]
            if ref not in state.heap:
                state.heap.update(objects)
            if isinstance(state.heap.get(ref), _Obj):
                state.env[held] = ref
            return ref
        if len(bound) != 1 or not isinstance(bound[0], (ast.Constant, ast.Dict, ast.List, ast.Call, ast.BinOp)):
            return None
        frame = self.module_frame(mod.name)
        if not (isinstance(bound[0], ast.Call) and self.builds_instance(frame, bound[0])):
            frame.depth = _MAX_DEPTH  # only what makes an instance is run; other calls are not inlined
        self.evaluated[key] = (None, {})  # `A.x = A()` style cycles end here
        ran, made = set(self.ran), set(self.made)
        got = self.eval(frame, bound[0], state.fork())
        self.module_ran |= self.ran - ran
        self.module_made.update((r, i) for r, i in self.made.items() if r not in made)
        if not got:
            del self.evaluated[key]
            return None
        after, ref = self.one(got)
        state.heap.update(after.heap)
        if name in changed:
            d = self.as_dict(state, ref)
            if d is not None:
                d.open_with(None)
        objects: dict = {}
        stack = [ref]
        while stack:
            r = stack.pop()
            obj = state.heap.get(r)
            if r in objects or obj is None:
                continue
            objects[r] = obj
            if isinstance(obj, _Obj):
                stack += [obj.origin, *obj.fields.values(), *obj.bag]
            elif isinstance(obj, _Dict):
                stack += [*obj.fields.values(), *obj.extra]
            elif isinstance(obj, _Seq):
                stack += obj.items
        self.evaluated[key] = (ref, objects)
        if isinstance(state.heap.get(ref), _Obj):
            state.env[held] = ref
        return ref

    def used(self, frame: _Frame, expr, state: _State, ref: int) -> int:
        """The value at `ref` as `expr` reads it: it sees guards applied after the assignment, and
        is reported where it is read."""
        obj = state.heap.get(ref)
        if not isinstance(obj, _Leaf) or isinstance(obj.node, ast.Constant):
            return ref
        if isinstance(obj.node, ast.Name) and obj.use is None and obj.node is expr:
            return ref
        if obj.fixed and not frame.ctx.taint(expr):
            return ref
        new = _Leaf(obj.node, obj.ctx, (expr, frame.ctx), obj.parts)
        new.unfollowed, new.built, new.review, new.fixed = obj.unfollowed, obj.built, obj.review, obj.fixed
        new.loose = obj.loose
        return self.new(state, new)

    def builds_instance(self, frame: _Frame, call: ast.Call) -> bool:
        """A constructor, or a project function that returns one."""
        if self.class_of(frame, call):
            return True
        sym = self.resolve(frame, call)
        if sym is None or not isinstance(sym.node, _FUNCS):
            return False
        inside = _Frame(_Ctx(sym, {}), None, frozenset(), 0, {})
        return any(isinstance(n, ast.Return) and isinstance(n.value, ast.Call) and self.class_of(inside, n.value)
                   for n in ast.walk(sym.node))

    def eval(self, frame: _Frame, expr, state: _State) -> list:
        """[(state, ref)]: the value of `expr`, one entry per path through it."""
        if isinstance(expr, ast.Name):
            ref = state.env.get(expr.id)
            if ref is None:
                local = self.is_local(frame, expr.id)
                ref = None if local else self.module_value(state, frame.ctx.sym.module, expr.id)
                if ref is None:
                    return [(state, self.leaf(state, frame, expr))]
            return [(state, self.used(frame, expr, state, ref))]
        if isinstance(expr, ast.Dict):
            out = [(state, _Dict())]
            for k, v in zip(expr.keys, expr.values):
                step: list = []
                for s, d in out:
                    for s2, ref in self.eval(frame, v, s):
                        d2 = d.copy()
                        key = None if k is None else self.constant(frame, s2, k)
                        if k is None:
                            self.spread(s2, d2, ref)
                        elif key is None:
                            d2.open_with(ref)
                        else:
                            d2.set(key, ref)
                        step.append((s2, d2))
                out = step if len(step) <= _MAX_STATES else [self.one_dict(step)]
            return [(s, self.new(s, d)) for s, d in out]
        if isinstance(expr, (ast.List, ast.Tuple)):
            refs = []
            for e in expr.elts:
                state, ref = self.one(self.eval(frame, e, state))
                refs.append(ref)
            return [(state, self.new(state, _Seq(refs)))]
        if isinstance(expr, ast.IfExp):
            self.effects(frame, expr.test, state)
            return self.eval(frame, expr.body, state.fork()) + self.eval(frame, expr.orelse, state.fork())
        if isinstance(expr, ast.BoolOp):
            out = []
            pending = [state]
            for i, v in enumerate(expr.values):
                last = i == len(expr.values) - 1
                still: list = []
                for p in pending:
                    known = self.truth(frame, p, v)
                    if not last and known is (not isinstance(expr.op, ast.Or)):
                        still.append(p)  # falsy in `or`, truthy in `and`: the next value decides
                        continue
                    got = self.eval(frame, v, p.fork())
                    out += got
                    if known is None:  # the next value is read after what this one did
                        still += [s.fork() for s, _ in got]
                if len(still) > _MAX_STATES:
                    still = [self.join(still, frame.method is not None)]
                pending = still
            return out
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            out = []
            for s, left in self.eval(frame, expr.left, state):
                for s2, right in self.eval(frame, expr.right, s):
                    a, b = s2.heap.get(left), s2.heap.get(right)
                    if isinstance(a, _Dict) or isinstance(b, _Dict):
                        d = a.copy() if isinstance(a, _Dict) else _Dict(opened=True, extra=(left,))
                        self.spread(s2, d, right)
                        out.append((s2, self.new(s2, d)))
                    else:
                        out.append((s2, self.leaf(s2, frame, expr)))
            return out
        if isinstance(expr, ast.Await):
            return self.eval(frame, expr.value, state)
        if isinstance(expr, ast.NamedExpr):
            out = self.eval(frame, expr.value, state)
            for s, ref in out:
                self.store(frame, s, expr.target, ref, expr.value)
            return out
        if isinstance(expr, ast.Subscript):
            out = []
            self.effects(frame, expr.slice, state)
            for s, box in self.eval(frame, expr.value, state):
                obj = s.heap.get(box)
                key = self.constant(frame, s, expr.slice)
                if isinstance(obj, _Dict) and key in obj.fields and key not in obj.shadow:
                    out.append((s, obj.fields[key]))
                elif isinstance(obj, _Leaf) and obj.unfollowed:
                    out.append((s, box))  # a part of an unread reply is as unread as the whole
                else:
                    picked = (key is None or isinstance(obj, _Seq)) and self.holds_dicts(s, box)
                    out.append((s, self.leaf(s, frame, expr, picked)))
            return [(s, self.loosen(frame, s, expr, r, self.mentions(frame, s, expr))) for s, r in out]
        if isinstance(expr, ast.Call):
            return self.call(frame, expr, state)
        if isinstance(expr, ast.Attribute):
            got = self.receiver(frame, state, expr.value)
            if got is not None:
                return self.read(frame, expr, *got)
            self.effects(frame, expr.value, state)
            sym = self.resolve(frame, ast.Call(func=expr, args=[], keywords=[]))
            prop = sym is not None and sym.kind == "method" and any(
                _dotted(d) == "property" for d in sym.node.decorator_list)
            return [(state, self.leaf(state, frame, expr, prop))]  # a property is a call that is not followed
        self.effects(frame, expr, state)
        ref = self.overridden_results(frame, expr, state)
        ref = self.leaf(state, frame, expr) if ref is None else ref
        return [(state, self.loosen(frame, state, expr, ref, self.mentions(frame, state, expr)))]

    # -- calls ------------------------------------------------------------

    def arguments(self, frame: _Frame, call: ast.Call, state: _State) -> tuple:
        """(state, [(None | keyword | "**" | "*", ref)])"""
        out: list = []
        for a in call.args:
            state, ref = self.one(self.eval(frame, a.value if isinstance(a, ast.Starred) else a, state))
            out.append(("*" if isinstance(a, ast.Starred) else None, ref))
        for k in call.keywords:
            state, ref = self.one(self.eval(frame, k.value, state))
            out.append((k.arg or "**", ref))
        return state, out

    def call(self, frame: _Frame, call: ast.Call, state: _State) -> list:
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in ("run", "run_until_complete") and len(call.args) == 1 and isinstance(call.args[0], ast.Call):
            return self.call(frame, call.args[0], state)  # asyncio.run(main(event))
        if name == "getattr" and len(call.args) == 2 and self.constant(frame, state, call.args[1]) is not None:
            owner = self.held_object(frame, state, call.args[0])
            if owner is not None and isinstance(func, ast.Name):
                read = ast.copy_location(ast.Attribute(value=call.args[0], attr=self.constant(
                    frame, state, call.args[1]), ctx=ast.Load()), call)
                self.synthetic.append(read)
                if not frame.ctx.taint(call):
                    return self.read(frame, read, state, owner)
        done = self.object_call(frame, call, state)
        if done is not None:
            return done
        if isinstance(func, ast.Name) and name == "dict":
            state, args = self.arguments(frame, call, state)
            d = _Dict()
            for key, ref in args:
                if key not in (None, "*", "**"):
                    d.set(key, ref)
                else:
                    self.spread(state, d, ref)
            return [(state, self.new(state, d))]
        if isinstance(func, ast.Attribute):
            done = self.method(frame, call, state)
            if done is not None:
                return done
            self.effects(frame, func.value, state)  # `fill(o, event).endswith('/')`
        if name in ("copy", "deepcopy") and len(call.args) == 1:
            out = self.eval(frame, call.args[0], state)
            return [(s, self.new(s, s.heap[r].copy()) if isinstance(s.heap.get(r), _Dict) else r) for s, r in out]
        target = self.target(frame, call)
        state, args = self.arguments(frame, call, state)
        if target is not None:
            got = self.inline(frame, call, target, state, args)
            if got is not None:
                return got
        if name not in _READERS:
            self.open_dicts(state, args)
            for _, ref in args:
                for one in self.instances(state, ref):  # unread code may write anything into it
                    self.lose(state, one, [r for _, r in args])
        unread = name not in _DATA_CALLS and not (
            isinstance(func, ast.Attribute) and self.is_sdk(frame.ctx.sym, func.value))
        if isinstance(func, ast.Attribute) and self.held_object(frame, state, func.value) is None:
            self.mark_named(func.attr)  # the receiver may be an instance the reader lost track of
        plain = self.leaf(state, frame, call, unread)
        # a callee picked at run time may be any method of an object that holds event data
        picked = (not isinstance(func, (ast.Name, ast.Attribute))
                  or isinstance(func, ast.Name) and func.id in self.local_names(frame)
                  or isinstance(func, ast.Attribute) and self.held_object(frame, state, func.value) is not None)
        if unread and picked and not self.carries(state, plain):
            taint = self.held_taint(state)
            if taint:
                plain = self.review_leaf(state, frame, call, taint)
        return [(state, self.loosen(frame, state, call, plain, self.mentions(frame, state, call)))]

    def local_names(self, frame: _Frame) -> frozenset:
        """The names the function binds itself: parameters and stores."""
        names = self.bound.get(id(frame.fn))
        if names is None:
            names = self.bound[id(frame.fn)] = frame.params | frozenset(
                n.id for n in (ast.walk(frame.fn) if frame.fn else ()) if isinstance(n, ast.Name)
                and isinstance(n.ctx, ast.Store))
        return names

    def open_dicts(self, state: _State, args: list) -> None:
        """Code that is not read may have written any other argument under any key of a dict it
        was handed."""
        others = [r for _, r in args if not isinstance(state.heap.get(r), _Dict)]
        for _, ref in args:
            if isinstance(state.heap.get(ref), _Dict):
                d = self.as_dict(state, ref)
                for other in others or [None]:
                    d.open_with(other)

    def is_sdk(self, sym: Symbol, expr, depth: int = 0) -> bool:
        """A boto3 client or resource, or something one built (`Table(...)`): what it returns is AWS's
        answer, never a proxy reply."""
        if service_of(self.project, sym, expr) is not None:
            return True
        if depth > 2:
            return False
        if isinstance(expr, ast.Call):
            return isinstance(expr.func, ast.Attribute) and self.is_sdk(sym, expr.func.value, depth + 1)
        name = _dotted(expr)
        values, scope = _bindings(self.project, sym, name) if name else ([], sym)
        return bool(values) and all(v is not None and self.is_sdk(scope, v, depth + 1) for v in values)

    def method(self, frame: _Frame, call: ast.Call, state: _State) -> Optional[list]:
        """`d.get/copy/update/setdefault/pop` and `l.append` on a tracked container, else None."""
        func = call.func
        if func.attr in ("append", "appendleft", "extend", "add", "insert", "update", "write", "push") \
                and _root(func.value) in frame.relevant:
            box = self.lookup(frame, state, func.value)
            if box in self.field_refs and not isinstance(state.heap.get(box), _Dict):
                state, args = self.arguments(frame, call, state)
                self.absorb(state, box, [r for _, r in args])
                return [(state, self.leaf(state, frame, call))]
        if (func.attr not in ("get", "copy", "update", "setdefault", "pop", "append", "__setitem__")
                or _root(func.value) is None):
            return None
        if _root(func.value) not in frame.relevant:
            return None
        box = self.lookup(frame, state, func.value)
        obj = state.heap.get(box) if box is not None else None
        if func.attr == "append" and isinstance(obj, _Seq):
            state, args = self.arguments(frame, call, state)
            state.heap[box] = _Seq(obj.items + tuple(r for _, r in args), obj.choice)
            return [(state, self.leaf(state, frame, call))]
        if not isinstance(obj, _Dict):
            return None
        key = self.constant(frame, state, call.args[0]) if call.args else None
        if func.attr == "copy":
            return [(state, self.new(state, obj.copy()))]
        if func.attr == "get":
            if key in obj.fields and key not in obj.shadow:
                return [(state, obj.fields[key])]
            if key is None and self.holds_dicts(state, box):  # one reply of a table
                return [(state, self.leaf(state, frame, call, True))]
            return None
        state, args = self.arguments(frame, call, state)
        d = self.as_dict(state, box)
        if func.attr == "update":
            for k, ref in args:
                if k not in (None, "*", "**"):
                    d.set(k, ref)
                else:
                    self.spread(state, d, ref)
        elif func.attr == "__setitem__" and len(args) == 2:
            if key is None:
                d.open_with(args[1][1])
            else:
                d.set(key, args[1][1])
        elif func.attr == "setdefault" and key is not None:
            if key not in d.fields:
                d.set(key, args[1][1] if len(args) > 1 else self.leaf(state, frame, call))
            return [(state, d.fields[key])]
        elif func.attr == "pop" and key is not None:
            ref = d.fields.pop(key, None)
            if ref is not None:
                return [(state, ref)]
        return [(state, self.leaf(state, frame, call))]

    def target(self, frame: _Frame, call: ast.Call):
        """(function node, symbol or None for a local def, the callee expression) of a project call,
        else None."""
        func = call.func
        if isinstance(func, ast.Name) and func.id in frame.local_defs:
            return frame.local_defs[func.id], None, func
        sym = self.resolve(frame, call)
        if sym is None:
            func = self.unalias(frame, func)
            if func is not call.func:
                sym = self.resolve(frame, ast.Call(func=func, args=call.args, keywords=call.keywords))
        if sym is None or sym.kind == "class" or not isinstance(sym.node, _FUNCS):
            return None
        return sym.node, sym, func

    def resolve(self, frame: _Frame, call: ast.Call) -> Optional[Symbol]:
        sym = resolve_call(self.project, frame.ctx.sym, call)
        if sym is None and isinstance(call.func, ast.Attribute):
            solver = self.solvers.get(id(frame.ctx.sym.node))  # building one walks the function
            if solver is None:
                solver = self.solvers[id(frame.ctx.sym.node)] = _Solver(
                    self.project, frame.ctx.sym, {}, lambda s: None, None, frozenset())
            found = solver._instance_methods(call.func)
            sym = found[0] if len(found) == 1 else None
        return sym

    def unalias(self, frame: _Frame, expr, depth: int = 0):
        """`expr` with a name bound once to another name or attribute (`f = R.ok`) replaced by it."""
        if depth > 3:
            return expr
        if isinstance(expr, ast.Attribute):
            base = self.unalias(frame, expr.value, depth + 1)
            return expr if base is expr.value else ast.Attribute(value=base, attr=expr.attr, ctx=ast.Load())
        if not isinstance(expr, ast.Name):
            return expr
        key = (id(frame.fn), frame.ctx.sym.module)
        names = self.aliases.get(key)
        if names is None:
            module = self.project.module(frame.ctx.sym.module)
            found: dict = {}
            for st in (list(module.pf.tree.body) if module else []) + (list(ast.walk(frame.fn)) if frame.fn else []):
                if isinstance(st, ast.Assign):
                    for t in st.targets:
                        if isinstance(t, ast.Name):
                            found.setdefault(t.id, []).append(st.value)
            names = self.aliases[key] = {n: v[0] for n, v in found.items()
                                         if len(v) == 1 and isinstance(v[0], (ast.Name, ast.Attribute))}
        value = names.get(expr.id)
        return expr if value is None else self.unalias(frame, value, depth + 1)

    def inline(self, frame: _Frame, call: ast.Call, target: tuple, state: _State, args: list,
               recv: Optional[int] = None, info=None) -> Optional[list]:
        fn, sym, func = target
        self.calls += 1
        if frame.depth >= _MAX_DEPTH or self.calls > _MAX_CALLS:
            return None
        if fn in self.running and (info is not None or recv is not None):
            return None  # recursion through an object
        a = fn.args
        params = [p.arg for p in a.posonlyargs + a.args]
        positional = [ref for k, ref in args if k is None]
        me, held = None, NO_TAINT  # the receiver parameter and what the object holds
        method = cls = None
        if sym is not None and sym.kind == "method" and params and not is_static(sym):
            me, params = params[0], params[1:]
            if recv is None and is_plain_method(sym) and positional and isinstance(func, ast.Attribute) \
                    and _resolve_class(self.project, frame.ctx.sym.module, func.value) is not None \
                    and self.instances(state, positional[0]):
                recv, positional = self.instances(state, positional[0])[0], positional[1:]  # Class.method(obj)
                info = state.heap[recv].info
            if not is_plain_method(sym):
                if info is None and isinstance(func, ast.Attribute):
                    owner = _resolve_class(self.project, frame.ctx.sym.module, func.value)
                    info = None if owner is None else class_info(self.project, owner)
                if info is not None:
                    cls = (me, info)
            elif recv is not None:
                method = (me, info, info.owners.get(id(fn)))
                if state.heap[recv].unproven or self.uses_self(fn):  # the solver's own view of it
                    held = frame.ctx.taint(func) | (
                        frame.ctx.taint(func.value) if isinstance(func, ast.Attribute) else NO_TAINT)
            elif isinstance(func, ast.Attribute):
                if _resolve_class(self.project, frame.ctx.sym.module, func.value) is None:
                    # the attribute's own taint covers `self.m()`, where `self` is not read by itself
                    held = frame.ctx.taint(func.value) | frame.ctx.taint(func)
                elif positional:  # Class.method(obj, ...)
                    held, positional = self.taint_of(state, positional[0]), positional[1:]
        if recv is not None:
            self.ran_method(recv, info, fn)
        bound: dict = {}
        if method is not None:
            bound[me] = recv
        for name, ref in zip(params, positional):
            bound[name] = ref
        names = params + [p.arg for p in a.kwonlyargs]
        for key, ref in args:
            if key in ("*", "**"):
                for name in names:
                    bound.setdefault(name, ref)
            elif key is not None and key in names:
                bound[key] = ref
        if a.vararg:
            bound[a.vararg.arg] = self.new(state, _Seq(positional[len(params):]))
        if a.kwarg:
            rest = _Dict({k: r for k, r in args if k not in (None, "*", "**") and k not in names})
            bound[a.kwarg.arg] = self.new(state, rest)
        pos = a.posonlyargs + a.args
        defaults = dict(zip([p.arg for p in pos[len(pos) - len(a.defaults):]], a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        for name, node in defaults.items():
            if name not in bound:
                got = self.constant(frame, state, node)
                if got is not None or isinstance(node, ast.Constant):
                    bound[name] = self.new(state, _Leaf(node, _Ctx(frame.ctx.sym, {})))
        if sym is None:  # a nested def reads the names around it
            ctx, env = frame.ctx, dict(state.env)
        else:
            seeds = {n: t for n, t in ((n, self.taint_of(state, r)) for n, r in bound.items()
                                       if method is None or n != me) if t}
            if held:
                seeds[me] = held  # `self.<attr>` set by the constructor or an earlier call
            self_taint = None
            if method is not None:
                self_taint = self.field_taint(frame, state, sym, fn, recv)
            ctx, env = self.context(sym, seeds, self_taint), {}
        inner = _State({**env, **bound}, state.heap, state.imprecise)
        out: list = []
        fresh = fn not in self.running
        self.running.add(fn)
        try:
            returned = self.run_function(ctx, fn, inner, frame.depth + 1, frame if sym is None else None, method, cls)
        finally:
            if fresh:
                self.running.discard(fn)
        for s, ref in returned:
            back = _State(state.env, s.heap, s.imprecise)
            back.env.update((n, r) for n, r in s.env.items() if n.startswith("<"))
            out.append((back, ref if ref is not None else self.leaf(back, frame, call)))
        out = self.squash(out)
        return out or [(state, self.leaf(state, frame, call))]

    def taint_of(self, state: _State, ref: int) -> frozenset:
        out: set = set()
        for leaf in self.leaves(state, ref, True):
            out |= leaf.ctx.taint(leaf.node) if leaf.use is None else leaf.use[1].taint(leaf.use[0])
            out |= leaf.loose
            for p in leaf.parts:
                out |= p.ctx.taint(p.node)
        return frozenset(out)

    def leaves(self, state: _State, ref: int, inside: bool = False) -> list:
        out: list = []
        stack, seen = [ref], set()
        while stack:
            r = stack.pop()
            if r in seen:
                continue
            seen.add(r)
            obj = state.heap.get(r)
            if isinstance(obj, _Leaf):
                out.append(obj)
            elif isinstance(obj, _Obj):  # as a value it reads as its constructor call did
                stack += [obj.origin, *obj.bag, *(obj.fields.values() if inside else ())]
            elif isinstance(obj, _Dict):
                stack += list(obj.fields.values()) + list(obj.extra)
            elif isinstance(obj, _Seq):
                stack += list(obj.items)
        return out

    # -- verdicts ---------------------------------------------------------

    def judge_reply(self, state: _State, ref: int) -> None:
        """`judge`, then what only the net saw, for the rules the reader itself found nothing of."""
        self.netted_only, self.seen_rules = [], set()
        self.judge(state, ref)
        for key, row in self.netted_only:
            if key[0] not in self.seen_rules:
                self.add(key, row)
                self.unchecked.add(key[1:])

    def add(self, key: tuple, row: list) -> None:
        have = self.found.get(key)
        if have is None or (have[0] and not row[0]):
            self.found[key] = row

    def judge(self, state: _State, ref: int, depth: int = 0) -> None:
        obj = state.heap.get(ref)
        if isinstance(obj, _Seq) and obj.choice and depth < 3:
            for r in obj.items:
                self.judge(state, r, depth + 1)
            return
        if isinstance(obj, _Obj):  # the instance itself is returned: not a reply the reader knows
            origin = state.heap[obj.origin]
            taint = self.taint_of(state, ref)
            leaf = _Leaf(origin.node, _Ctx(origin.ctx.sym, {**origin.ctx.taints, id(origin.node): taint}))
            leaf.unfollowed = True
            self.cannot_follow(leaf)
            return
        if isinstance(obj, _Leaf) and obj.unfollowed:
            self.cannot_follow(obj)
        if not isinstance(obj, _Dict):
            return
        reply = any(k in obj.fields for k in _RESPONSE_KEYS)
        for r in obj.extra:
            part = state.heap.get(r)
            if isinstance(part, _Leaf) and part.unfollowed and not (part.net and reply):
                self.cannot_follow(part)
        if not reply:
            return
        types: list = []
        places: list = []  # (ref, certain): values sent as Location
        unread: list = []  # refs that may be sent as any header
        sure_type = not obj.opened or all(k in obj.fields and k not in obj.shadow for k in _HEADER_KEYS[:1])
        for field in _HEADER_KEYS:
            if field not in obj.fields:
                continue
            for headers, choice in self.alternatives(state, obj.fields[field]):
                if isinstance(headers, _Dict):
                    for key, r in headers.fields.items():
                        certain = key not in headers.shadow and field not in obj.shadow and not choice
                        if key.lower() == "content-type":
                            values = self.values(state, r)
                            types += [self.content_type(state, v) if certain else None for v in values]
                        elif key.lower() == "location":
                            places += [(v, certain) for v in self.values(state, r)]
                    unread += headers.extra
                    if headers.opened:
                        if not any(k.lower() == "content-type" and k not in headers.shadow for k in headers.fields):
                            types.append(None)
                else:
                    none = isinstance(headers, _Leaf) and isinstance(headers.node, ast.Constant)
                    if not none:
                        types.append(None)
                        unread += [obj.fields[field]]
        kinds = {self.kind_of(t) for t in types}
        verdict = kinds.pop() if len(kinds) == 1 and sure_type else "unknown"
        status = self.status(state, obj)
        if status == "none":
            places, unread = [], []
        if "body" in obj.fields and verdict != "safe":
            sure = verdict == "html" and "body" not in obj.shadow and not state.imprecise
            untyped = not types and not obj.opened  # every header is known and none sets a type
            for leaf in self.leaves(state, obj.fields["body"]):
                if untyped and self.is_json(leaf):
                    continue
                self.report("PY-XSS-003", "html", leaf, leaf.labels("html"), sure, "the response body")
        for r, certain in places:
            for leaf in self.leaves(state, r):
                signed = self.presigned(leaf)
                if signed != "s3":
                    self.report("REDIRECT-001", "redirect", leaf, leaf.labels("redirect"),
                                certain and signed is None and status == "redirect" and not state.imprecise,
                                "the Location header")
        for r in unread + (list(obj.extra) if status != "none" else []):
            for leaf in self.leaves(state, r):
                self.report("REDIRECT-001", "redirect", leaf, leaf.labels("redirect"), False, "the response headers")
        for r in obj.extra:
            for leaf in self.leaves(state, r):
                if verdict != "safe":
                    self.report("PY-XSS-003", "html", leaf, leaf.labels("html"), False, "the response")

    def status(self, state: _State, obj: _Dict) -> str:
        """"redirect" when some path sends a 3xx, "none" when every path sends another status, else
        "unknown"."""
        ref = obj.fields.get("statusCode")
        if ref is None:
            return "unknown"
        codes = [self.status_code(o) for o, _ in self.alternatives(state, ref)]
        if any(c is not None and 300 <= c < 400 for c in codes):
            return "redirect"
        if None in codes or "statusCode" in obj.shadow or state.imprecise:
            return "unknown"
        return "none"

    def status_code(self, obj) -> Optional[int]:
        if not isinstance(obj, _Leaf) or obj.built or obj.node is None:
            return None
        node = obj.node
        if isinstance(node, ast.Constant):
            value = str(node.value)
            return int(value) if value.isascii() and value.isdigit() and len(value) == 3 else None
        if isinstance(node, ast.Call) and _dotted(node.func) == "int" and len(node.args) == 1 and not node.keywords:
            node = node.args[0]
        name = _dotted(node)
        full = self.project.qualify(obj.ctx.sym.module, name) if name else ""
        full = full.removesuffix(".value")  # `HTTPStatus.X.value` is the same number
        member = HTTPStatus.__members__.get(full[len("http.HTTPStatus."):]) if full.startswith("http.HTTPStatus.") else None
        return int(member) if member is not None else None

    def is_json(self, leaf: _Leaf) -> bool:
        if leaf.built or not isinstance(leaf.node, ast.Call):
            return False
        name = _dotted(leaf.node.func)
        return bool(name) and self.project.qualify(leaf.ctx.sym.module, name) == "json.dumps"

    def cannot_follow(self, leaf: _Leaf) -> None:
        """A returned value the reader could not read: listed, and REVIEW when event data went into it."""
        from checks.py.rules_taint import _rel
        node, ctx = leaf.node, leaf.ctx
        if node is None or leaf.net and all(self.proven(unsanitize(lab)) for lab in leaf.net):
            return
        self.unchecked.add((_rel(self.project, ctx.sym.module), node.lineno))
        if self.dispatches(leaf):
            return
        exprs = [node]
        if isinstance(node, ast.Call):  # `build = partial(f, v); build()` carries it in the callee
            exprs += [node.func, *node.args, *(k.value for k in node.keywords)]
        for rule, kind in (("PY-XSS-003", "html"), ("REDIRECT-001", "redirect")):
            labels = leaf.labels(kind).union(*(effective_labels(ctx.taint(e), kind) for e in exprs))
            if labels:
                self.report(rule, kind, leaf, labels, False, "the reply of a call that was not followed")
                return

    def dispatches(self, leaf: _Leaf) -> bool:
        """The whole event handed to a library (`app.resolve(event, context)`): the reply is the
        library's, built by handlers judged on their own."""
        node, ctx = leaf.node, leaf.ctx
        if not isinstance(node, ast.Call) or any(isinstance(n, ast.Subscript) for n in ast.walk(node.func)):
            return False
        carried = [a for a in [*node.args, *(k.value for k in node.keywords)] if ctx.taint(a)]
        if not carried or not all(isinstance(a, ast.Name) and a.id in self.entry_params for a in carried):
            return False
        root = _root(node.func)
        if root is None or resolve_call(self.project, ctx.sym, node) is not None:
            return False
        if any(isinstance(n, ast.arg) and n.arg == root
               or isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == root
               for n in ast.walk(ctx.sym.node)):
            return False
        if self.project.qualify(ctx.sym.module, root) == root and self.project.resolve(ctx.sym.module, root) is None:
            return False
        return True

    def alternatives(self, state: _State, ref: int) -> list:
        """[(object, one of several)]"""
        obj = state.heap.get(ref)
        if isinstance(obj, _Seq) and obj.choice:
            return [(state.heap.get(r), True) for r in obj.items]
        return [(obj, False)]

    def values(self, state: _State, ref: int) -> list:
        """The refs of a header value: itself, or the items of a multi-value list."""
        obj = state.heap.get(ref)
        return [v for r in obj.items for v in self.values(state, r)] if isinstance(obj, _Seq) else [ref]

    def content_type(self, state: _State, ref: int) -> Optional[str]:
        obj = state.heap.get(ref)
        if isinstance(obj, _Leaf) and isinstance(obj.node, ast.Constant) and isinstance(obj.node.value, str):
            return obj.node.value
        return None

    @staticmethod
    def kind_of(value: Optional[str]) -> str:
        if value is None:
            return "unknown"
        base = value.split(";", 1)[0].strip().lower()
        if "html" in base or "svg" in base:
            return "html"
        if base in _SAFE_TYPES or (base.startswith("application/") and base.endswith("+json")):
            return "safe"
        return "safe" if base.startswith("image/") else "unknown"

    def presigned(self, leaf: _Leaf) -> Optional[str]:
        """"s3" for a URL boto3's S3 client signed (the host is not the caller's), "other" for a
        call of that name on an unproven receiver, else None."""
        node = leaf.node
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "generate_presigned_url"):
            return None
        return "s3" if service_of(self.project, leaf.ctx.sym, node.func.value) == "s3" else "other"

    def report(self, rule: str, kind: str, leaf: _Leaf, labels: frozenset, sure: bool, sink: str) -> None:
        from checks.py.rules_taint import _classify, _rel
        node, ctx = leaf.site()
        netted = {lab for lab in labels if lab.origin.startswith("net:")}
        labels -= {lab for lab in netted if self.proven(lab)}
        if not labels or node is None:
            return
        got = _classify(SinkHit(T.SinkSpec(rule, kind, ("*",), review_only=not sure), node, ctx.sym.module,
                                ctx.sym.qualname, labels, False))
        if got is None:
            return
        rule, review, source = got
        review = review or leaf.review
        key = (rule, _rel(self.project, ctx.sym.module), node.lineno)
        if netted and labels <= netted:
            self.netted_only.append((key, [True, source, kind, sink]))
            return
        self.seen_rules.add(rule)
        if leaf.review:
            self.unchecked.add(key[1:])
        self.add(key, [review, source, kind, sink])


def _rewrites_reply(project: PyProject, module: str, handler) -> bool:
    """The handler has a decorator that is not known to leave what it returns alone."""
    for dec in handler.decorator_list:
        name = _dotted(dec.func if isinstance(dec, ast.Call) else dec)
        if (name.rpartition(".")[2] not in _KEEPS_REPLY
                and project.qualify(module, name).split(".")[0] != "aws_lambda_powertools"):
            return True
    return False


def reply_note(project: PyProject) -> Optional[str]:
    """One scan note for the replies `response_findings` could not follow."""
    places = sorted(project.__dict__.get("_unchecked_replies", ()))
    if not places:
        return None
    shown = ", ".join(f"{file}:{line}" for file, line in places[:5])
    return (f"{len(places)} Lambda {'reply' if len(places) == 1 else 'replies'} could not be followed by the response "
            "reader (a library response object, a call it cannot resolve, or a handler under an unknown "
            f"decorator) and were not checked for HTML or redirects: {shown}"
            f"{', ...' if len(places) > 5 else ''}")


def response_findings(project: PyProject, handlers: list) -> list:
    """PY-XSS-003 and REDIRECT-001 for the responses the Lambda `handlers` return."""
    from checks.py.rules_taint import build_finding
    walker = _Walker(project)
    cache = get_summaries(project)
    for handler in handlers:
        try:
            if _rewrites_reply(project, handler.module, handler.node):
                from checks.py.rules_taint import _rel
                walker.unchecked.add((_rel(project, handler.module), handler.node.lineno))
            self_taint = cache.self_taint(handler) if handler.kind == "method" else {}
            for entry in entries_for_lambda(project, handler.module, handler):
                walker.calls = 0
                walker.ran, walker.in_loop, walker.voided = set(walker.module_ran), set(), set()
                walker.made, walker.looping, walker.cut_short = dict(walker.module_made), 0, 0
                walker.running, walker.loose = set(), set()
                walker.entry_params = frozenset(a.arg for a in ast.walk(handler.node.args) if isinstance(a, ast.arg))
                ctx = walker.context(handler, entry.seeds, entry_self_taint(project, entry, handler) or self_taint,
                                     entry.request_params)
                for state, ref in walker.run_function(ctx, handler.node, _State(), 0):
                    if ref is not None:
                        walker.judge_reply(state, ref)
        except Exception:
            cache.failed.append(handler)
    project.__dict__["_unchecked_replies"] = walker.unchecked
    out: list = []
    for (rule, file, line), (review, source, kind, sink) in walker.found.items():
        f = build_finding(rule, kind, source, review, sink, file, line, [])
        if review and kind == "html":
            f.severity = "low"
        out.append(f)
    return out
