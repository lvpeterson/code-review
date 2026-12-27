"""The net under the Lambda reply reader's object state (`lambda_objects`): it does not depend on
the paths the reader follows, so a path it misses is REVIEW and not silence.

`may_hold` says, for each field of a class, whether any write in any method may hold unescaped
event data. A read of such a field also carries a `net:` label unless every method that writes it
was run by the reader on that instance. A method held as a value, or named in a comprehension or
lambda, is never counted as run. `_Walker.report` drops the label once the whole handler has been
read and the writers did run; what only the net saw is REVIEW.
"""
from __future__ import annotations

import ast
from typing import Optional

from checks.py.callgraph import _dotted
from checks.py.lambda_escape import LOOSE
from checks.py.taint import NO_TAINT, Label, analyze_function, effective_labels, mark_sanitized

_KINDS = ("html", "redirect")
_LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.comprehension)


def _me(fn) -> Optional[str]:
    args = fn.args.posonlyargs + fn.args.args
    return args[0].arg if args else None


def field_writes(fn) -> dict:
    """field -> (the values `fn` may write into it, a value reads a field, a write is in a loop). A
    store at or below the field, a call on it and a call handed it count, through local aliases."""
    me = _me(fn)
    alias: dict = {}
    out: dict = {}

    def own(node) -> bool:
        return isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == me

    def field(node) -> Optional[str]:
        while isinstance(node, (ast.Subscript, ast.Attribute, ast.Call, ast.Starred)) and not own(node):
            node = node.func if isinstance(node, ast.Call) else node.value
        return node.attr if own(node) else alias.get(node.id) if isinstance(node, ast.Name) else None

    def write(name: Optional[str], values: list, looped: bool) -> None:
        if name and values:
            have = out.get(name, ((), False, False))
            copies = any(own(e) or isinstance(e, ast.Name) and e.id in alias for v in values for e in ast.walk(v))
            out[name] = (have[0] + tuple(values), have[1] or copies, have[2] or looped)

    def store(target, value, looped: bool, augmented: bool = False) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                store(e, value, looped)
        elif not isinstance(target, ast.Name) or augmented:
            write(field(target), [value], looped)

    nodes, stack = [], [(n, False) for n in fn.body]
    while stack:  # in source order, so an alias is known before it is written through
        n, looped = stack.pop()
        nodes.append((n, looped or isinstance(n, _LOOPS)))
        stack += [(c, nodes[-1][1]) for c in reversed(list(ast.iter_child_nodes(n)))]
    for n, looped in nodes:
        if isinstance(n, ast.Assign):
            if field(n.value):
                alias.update((t.id, field(n.value)) for t in n.targets if isinstance(t, ast.Name))
            for t in n.targets:
                store(t, n.value, looped)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
            store(n.target, n.value, looped, isinstance(n, ast.AugAssign))
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            store(n.target, n.iter, True)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            store(n.optional_vars, n.context_expr, looped)
        elif isinstance(n, ast.Call):
            args = [*n.args, *(k.value for k in n.keywords)]
            if isinstance(n.func, ast.Attribute):
                write(field(n.func.value), args, looped)
            for a in args:
                write(field(a), [b for b in args if b is not a], looped)
    return out


def may_hold(project, info) -> dict:
    """field -> the sink kinds for which some write in some method may hold event data: each method
    is read with every parameter taken as the event, until the fields stop changing."""
    from checks.py.summaries import get_summaries
    cache = project.__dict__.setdefault("_lambda_may_hold", {})
    done = cache.get(id(info.sym.node))
    if done is not None:
        return done
    event = frozenset({Label("event", "event")})
    methods: dict = {}
    for name, writers in info.written.items():
        for sym, values, _, _ in writers:
            methods.setdefault(id(sym.node), (sym, []))[1].append((name, values))
    held: dict = {}
    for _ in range(8):
        before = dict(held)
        for sym, writes in methods.values():
            seeds = {a.arg: event for a in ast.walk(sym.node.args)
                     if isinstance(a, ast.arg) and a.arg != _me(sym.node)}
            probe: dict = {}
            try:
                analyze_function(project, sym, seeds, get_summaries(project).summary, dict(held), probe=probe)
            except Exception:
                probe = {id(v): event for _, values in writes for v in values}
            for name, values in writes:
                held[name] = held.get(name, NO_TAINT).union(*(probe.get(id(v), NO_TAINT) for v in values))
        if held == before:
            break
    done = cache[id(info.sym.node)] = {n: frozenset(k for k in _KINDS if effective_labels(t, k))
                                       for n, t in held.items()}
    return done


def _swallows(project, info, decorator) -> bool:
    """A project decorator with a `try` in it: the method may stop half way."""
    sym = project.resolve(info.sym.module, _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator))
    return sym is not None and any(isinstance(n, ast.Try) for n in ast.walk(sym.node))


class Net:
    """The net half of the reply reader (mixed into its `_Walker` through `Objects`). A run is kept
    under its instance and under its class (negative), for a class attribute every instance shares."""

    def init_net(self) -> None:
        self.ran: set = set()         # (owner, id(method)) run by the handler being read
        self.module_ran: set = set()  # those run while a module value was made
        self.in_loop: set = set()     # those run inside a loop
        self.voided: set = set()      # those that may also run where the reader does not look
        self.net_info: dict = {}      # owner -> its class, for the `net:` labels
        self.made: dict = {}          # instance -> its class, for the handler being read
        self.module_made: dict = {}   # those a module value holds
        self.looping = 0
        self.cut_short = 0        # inside a `try` whose failure does not leave the function

    def mark_named(self, name: str) -> None:
        """A method call on an unresolved receiver: a writer of that name may have run on any
        instance."""
        for ref, info in self.made.items():
            found = info.methods.get(name)
            if found and name in info.writers:
                self.voided.update({(ref, id(found[0].node)), (-id(info.sym.node), id(found[0].node))})

    def ran_method(self, ref: int, info, fn) -> None:
        for key in ((ref, id(fn)), (-id(info.sym.node), id(fn))):
            self.ran.add(key)
            if self.cut_short or any(_swallows(self.project, info, d) for d in fn.decorator_list):
                self.voided.add(key)
            if self.looping:
                self.in_loop.add(key)

    def mark_value(self, frame, expr: ast.Attribute, state) -> None:
        """A method held as a value may run at any time: never proven."""
        owner = self.held_object(frame, state, expr.value)
        for one in [] if owner is None else self.instances(state, owner):
            info = state.heap[one].info
            found = info.methods.get(expr.attr)
            if found and found[1] != "property":
                self.voided.update({(one, id(found[0].node)), (-id(info.sym.node), id(found[0].node))})

    def net(self, ref: int, info, name: str) -> frozenset:
        """The `net:` label of field `name`: it may hold event data and a method that writes it has
        not been run (so far)."""
        if any((id(cls.node), name) in self.class_refs for cls in info.mro):
            ref = -id(info.sym.node)
        self.net_info[ref] = info
        label = Label("unknown", f"net:{ref}:{name}")
        kinds = None if self.proven(label) else may_hold(self.project, info).get(name)
        if not kinds:
            return NO_TAINT
        out = frozenset({label})
        for kind in set(_KINDS) - kinds:
            out = mark_sanitized(out, kind)
        return out

    def proven(self, label) -> bool:
        """A `net:` label whose field's writers were all run, so the reader's own value stands. A
        field copied from a field in a loop is not proven: the loop is only run twice."""
        if label.kind != "unknown" or not label.origin.startswith("net:") or label in LOOSE:
            return False
        _, ref, name = label.origin.split(":", 2)
        for sym, _, copies, looped in self.net_info[int(ref)].written.get(name, ()):
            key = (int(ref), id(sym.node))
            if key not in self.ran or key in self.voided or copies and (looped or key in self.in_loop):
                return False
        return True

    def carries(self, state, ref: int) -> bool:
        """The solver saw data at `ref`, and not only the net's label."""
        return any(not lab.origin.startswith("net:") for lab in self.taint_of(state, ref))

    def netted(self, state, frame, expr, ref: int, info, owner: int, name: str) -> int:
        """The value at `ref`, read from field `name`, with what the net says may also be in it. A
        dict or list keeps its identity, so a later store still reaches the field."""
        from checks.py.lambda_response import _Ctx, _Dict, _Leaf, _Seq
        labels = self.net(owner, info, name)
        obj = state.heap.get(ref)
        held = obj.extra if isinstance(obj, _Dict) else obj.items if isinstance(obj, _Seq) else ()
        if not labels or any(getattr(state.heap.get(r), "net", None) == labels for r in held):
            return ref
        leaf = _Leaf(expr, _Ctx(frame.ctx.sym, {id(expr): labels}))
        leaf.unfollowed = leaf.fixed = True
        leaf.net = labels
        added = self.new(state, leaf)
        if isinstance(obj, _Dict):
            obj = state.heap[ref] = obj.copy()
            obj.extra += (added,)
        elif isinstance(obj, _Seq) and not obj.choice:
            state.heap[ref] = _Seq(obj.items + (added,))
        else:
            ref = self.choice(state, (ref, added))
        return ref

    def held_taint(self, state) -> frozenset:
        """The event data held by any instance: what a call to a method picked at run time can
        read."""
        out: set = set()
        for obj in list(state.heap.values()):
            if hasattr(obj, "bag"):
                out |= self.bag_taint(state, obj)
        return frozenset(out)
