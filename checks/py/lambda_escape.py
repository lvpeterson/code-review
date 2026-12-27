"""The escape rule of the Lambda reply reader's object state: one floor under every path followed.

An instance escapes when it is handed to code that is not proven to only read it (a function, or a
method outside its class: as receiver, argument, inside a container, through an alias or closure),
or a field is set or read under a name that is not a literal. If event data can reach that code,
every field may hold it from then on, so what is built from the object is at least REVIEW. It is
looked at statement by statement, before the statement runs, so it does not depend on what is
followed inside it.
"""
from __future__ import annotations

import ast
import copy

from checks.py.callgraph import _dotted
from checks.py.taint import Label, _resolve_class, effective_labels, mark_sanitized

LOOSE = frozenset({Label("unknown", "net:loose")})
_SCALAR = frozenset({"dumps", "str", "repr", "len", "isinstance", "bool", "int", "float", "hash", "id", "type",
                     "print", "debug", "info", "warning", "warn", "error", "exception", "critical", "log"})
# calls that take an object and change nothing of it; `run` only runs the call inside it
_CLEAN = _SCALAR | {"list", "sorted", "dict", "tuple", "set", "frozenset", "enumerate", "zip", "reversed", "any", "all",
                    "run", "run_until_complete", "nullcontext"}
_READS = frozenset({"get", "items", "keys", "values", "lower", "upper", "strip", "lstrip", "rstrip", "split", "join",
                    "startswith", "endswith", "format", "encode", "decode", "isdigit", "count", "index", "replace",
                    "title", "copy", "isoformat"})
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _root(node):
    while isinstance(node, (ast.Subscript, ast.Attribute, ast.Starred, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def _sources(fn) -> dict:
    """name -> the expressions whose objects it may hold, wherever in `fn` they are put into it."""
    out: dict = {}
    for n in ast.walk(fn):
        pairs: list = []
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            pairs = [(t, n.value) for t in (n.targets if isinstance(n, ast.Assign) else [n.target])]
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs = [(n.target, n.iter)]
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            pairs = [(n.optional_vars, n.context_expr)]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in ("append", "add", "insert", "extend", "update", "setdefault"):
            pairs = [(n.func.value, a) for a in n.args]
        elif isinstance(n, _FUNCS) and n is not fn:
            out.setdefault(n.name, []).extend(x for st in n.body for x in ast.walk(st) if isinstance(x, ast.Name))
        for target, value in pairs:
            for t in target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]:
                out.setdefault(_root(t), []).append(value)
    return out


class Escape:
    """The escape half of the reply reader (mixed into its `_Walker` through `Objects`)."""

    def held(self, frame, state, expr, owners: bool = True) -> tuple:
        """(the instances `expr` may hand over, the names it was looked for under). `owners`: a list
        or dict of an object can be written through, so the object goes with it."""
        found: set = set()
        names: set = set()
        todo, refs = [expr], []
        table = {} if frame.fn is None else self.sources.get(frame.fn)
        if table is None:
            table = self.sources[frame.fn] = _sources(frame.fn)
        while todo:
            e = todo.pop()
            if isinstance(e, ast.Name):
                if e.id not in names:
                    names.add(e.id)
                    todo += table.get(e.id, [])
                    ref = state.env.get(e.id)
                    if ref is None and not self.is_local(frame, e.id):
                        ref = self.module_value(state, frame.ctx.sym.module, e.id)
                    refs.append(ref)
            elif isinstance(e, ast.Attribute) and e.attr != "__dict__" and isinstance(e.value, (ast.Name, ast.Attribute)):
                owner = self.held_object(frame, state, e.value)
                for one in [] if owner is None else self.instances(state, owner):
                    ref = state.heap[one].fields.get(e.attr)
                    value = state.heap.get(ref)
                    refs.append(ref)
                    found_method = state.heap[one].info.methods.get(e.attr)
                    if ref is None and found_method and found_method[1] != "property":
                        refs.append(one)  # a bound method held as a value
                    if owners and value is not None and (not hasattr(value, "node") or isinstance(value.node, ast.Call)):
                        refs.append(one)
            elif isinstance(e, ast.Lambda):  # a closure holds all it names
                todo += [n for n in ast.walk(e.body) if isinstance(n, ast.Name)]
            elif isinstance(e, ast.Call):
                if _dotted(e.func).rpartition(".")[2] in _SCALAR:
                    continue
                todo += [*e.args, *(k.value for k in e.keywords)]
                if isinstance(e.func, ast.Attribute):
                    method = self.own_method(frame, state, e.func)
                    if method is None or any(isinstance(n, ast.Return) and isinstance(n.value, ast.Name)
                                             and n.value.id == "self" for n in ast.walk(method[0].node)):
                        todo.append(e.func.value)
            else:
                todo += list(ast.iter_child_nodes(e))
        while refs:
            ref = refs.pop()
            obj = state.heap.get(ref)
            if obj is None or ref in found:
                continue
            if hasattr(obj, "info"):
                found.add(ref)
                refs += obj.fields.values()
            refs += [*getattr(obj, "extra", ()), *getattr(obj, "items", ())]
            if isinstance(getattr(obj, "fields", None), dict) and not hasattr(obj, "info"):
                refs += obj.fields.values()
        return found, names

    def own_method(self, frame, state, func):
        """(symbol, kind) of the method `func` names on an instance, else None."""
        owner = self.held_object(frame, state, func.value)
        for one in [] if owner is None else self.instances(state, owner):
            obj = state.heap[one]
            if func.attr in obj.info.methods and func.attr not in obj.fields:
                return obj.info.methods[func.attr]
        return None

    def passed(self, frame, call, state) -> tuple:
        """(the instances `call` hands to code that may write them, the names involved)."""
        func, name = call.func, _dotted(call.func).rpartition(".")[2]
        method = self.own_method(frame, state, func) if isinstance(func, ast.Attribute) else None
        receiver, positional = func.value if method else None, call.args
        if method is None and isinstance(func, ast.Attribute) and positional \
                and _resolve_class(self.project, frame.ctx.sym.module, func.value) is not None:
            method = self.own_method(frame, state, ast.Attribute(positional[0], func.attr, ast.Load()))
            if method is not None:  # `B.add(b, v)`: the method of `b` itself
                receiver, positional = positional[0], positional[1:]
        out: set = set()
        names: set = set()

        def take(expr, owners: bool = True) -> set:
            found, more = self.held(frame, state, expr, owners)
            names.update(more)
            return found

        for arg in [*positional, *(k.value for k in call.keywords)]:
            out |= take(arg)
        info = self.class_of(frame, call)
        if method is not None:
            sym = method[0]
        elif info is not None:
            sym = info.methods["__init__"][0] if "__init__" in info.methods else None
            if sym is None:  # a record: the fields are followed
                return set(), names
        else:
            target = self.target(frame, call)
            if target is None:
                if name in _CLEAN:
                    return set(), names
                return out | take(func.value if isinstance(func, ast.Attribute) else func, False), names
            sym = target[1]
        fn = sym.node if sym is not None else self.target(frame, call)[0]
        owner = self.held_object(frame, state, receiver) if receiver is not None else None
        for one in [] if owner is None else self.instances(state, owner):  # held by the callee's object
            out.update(r for r in state.heap[one].fields.values() if hasattr(state.heap.get(r), "info"))
        bound = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        bound |= {p.arg for p in ast.walk(fn.args) if isinstance(p, ast.arg)}
        for free in {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} - bound:
            if sym is None:  # a closure
                names.add(free)
                out |= take(ast.Name(free, ast.Load()))
            else:
                out.update(self.instances(state, self.module_value(state, sym.module, free)))
        if not out:
            return out, names
        quiet = {m for r in out for m in state.heap[r].info.methods if m not in state.heap[r].info.writers}
        return set() if self.writes_nothing(sym or frame.ctx.sym, fn, quiet, set()) else out, names

    def writes_nothing(self, sym, fn, quiet: set, seen: set) -> bool:
        """`fn` is proven to change nothing but its own literals: no other store, and every call
        only reads or is a project function that writes nothing."""
        if fn in seen:
            return True
        seen.add(fn)
        literals = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Dict, ast.List))
                    and not any(isinstance(x, ast.Name) for x in ast.walk(n.value))
                    for t in n.targets if isinstance(t, ast.Name)}
        for n in ast.walk(fn):
            if isinstance(n, (ast.Attribute, ast.Subscript)) and not isinstance(n.ctx, ast.Load) and not (
                    isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id in literals):
                return False
            if isinstance(n, ast.AugAssign) and not isinstance(n.value, (ast.Constant, ast.JoinedStr)):
                return False
            if isinstance(n, ast.Call):
                name = _dotted(n.func)
                last = name.rpartition(".")[2] if name else getattr(n.func, "attr", "")
                got = self.project.resolve(sym.module, name) if name else None
                if got is not None and got.kind != "class" and isinstance(got.node, _FUNCS):
                    if not self.writes_nothing(got, got.node, quiet, seen):
                        return False
                elif not (last in _CLEAN | _READS | quiet or name == "getattr" and len(n.args) > 1
                          and isinstance(n.args[1], ast.Constant)):
                    return False
        return True

    def expose(self, frame, statement, state) -> None:
        """Mark the instances that escape in `statement`."""
        heads: list = []
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.expr):
                heads.append(child)
            elif isinstance(child, ast.withitem):
                heads.append(child.context_expr)
            elif type(child).__name__ == "match_case" and child.guard is not None:
                heads.append(child.guard)
        for node in (n for head in heads for n in ast.walk(head)):
            target, owners = None, True  # the object written in a way the reader does not follow
            if isinstance(node, ast.Attribute) and node.attr in ("__dict__", "__setattr__"):
                target = node.value
                if _dotted(node) == "object.__setattr__":
                    continue
            elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, ast.Store):
                # `o.x = v` where `o` is not the object itself: a loop variable, an element, an alias
                root = node.value if isinstance(node, ast.Attribute) else ast.Name(_root(node), ast.Load())
                if _root(node) is not None and self.held_object(frame, state, root) is None \
                        or isinstance(node, ast.Subscript) and self.held_object(frame, state, node.value) is not None:
                    target, owners = node.value, False
            elif isinstance(node, ast.Lambda):  # it may run at any time
                if not self.writes_nothing(frame.ctx.sym, node, set(), set()):
                    target = node
            elif isinstance(node, ast.Call):
                name, args = _dotted(node.func), node.args
                if args and (name in ("vars", "setattr", "delattr", "object.__setattr__")
                             or name == "getattr" and len(args) > 1 and not isinstance(args[1], ast.Constant)):
                    target = args[0]
                else:
                    objs, names = self.passed(frame, node, state)
                    if objs and self.reached(frame, state, node, objs, names):
                        self.loose |= objs
            if target is not None:
                objs = self.held(frame, state, target, owners)[0]
                if objs and (any(frame.ctx.taints.values()) or self.reached(frame, state, node, objs, set(state.env))):
                    self.loose |= objs

    def reached(self, frame, state, node, objs: set, names: set) -> bool:
        """Event data can reach the code `node` runs."""
        return (any(frame.ctx.taint(n) for n in ast.walk(node)) or bool(names & self.entry_params)
                or any(self.taint_of(state, r) for r in (*objs, *(state.env[n] for n in names if n in state.env))))

    def stored(self, state, ref) -> frozenset:
        """LOOSE for the kinds the value at `ref` is tainted for: REVIEW where a field is read in a
        way the solver does not see."""
        taint = self.taint_of(state, ref)
        kinds = [k for k in ("html", "redirect") if effective_labels(taint, k)]
        out = LOOSE if kinds else frozenset()
        for kind in {"html", "redirect"} - set(kinds):
            out = mark_sanitized(out, kind)
        return out

    def mentions(self, frame, state, expr) -> frozenset:
        """The label of an expression that is built from an object's fields."""
        out: frozenset = frozenset()
        stack = [expr]
        while stack:
            e = stack.pop()
            if isinstance(e, ast.Call):
                name = _dotted(e.func)
                if name in ("len", "int", "float", "bool", "isinstance", "hash"):
                    continue
                last = name.rpartition(".")[2]
                safe = "html" if last == "escape" else "redirect" if last in ("quote", "quote_plus", "urlencode") else ""
                if safe:
                    for a in e.args:
                        out |= mark_sanitized(self.mentions(frame, state, a), safe)
                    continue
            if isinstance(e, (ast.Name, ast.Attribute)):
                ref = state.env.get(e.id) if isinstance(e, ast.Name) else None
                if isinstance(e, ast.Attribute):
                    owner = self.held_object(frame, state, e.value)
                    if owner is None:
                        stack.append(e.value)
                        continue
                    for one in self.instances(state, owner):
                        ref = state.heap[one].fields.get(e.attr, ref)
                        out |= LOOSE if one in self.loose else self.stored(state, state.heap[one].fields.get(e.attr))
                if self.loose & set(self.instances(state, ref)) or LOOSE & self.taint_of(state, ref):
                    out |= LOOSE
                continue
            stack += list(ast.iter_child_nodes(e))
        return out

    def loosen(self, frame, state, expr, ref: int, labels: frozenset) -> int:
        """The value at `ref`, which may also hold what `labels` stand for. A leaf keeps its node, so
        a constant status or type is still read; a dict or list keeps its identity."""
        obj = state.heap.get(ref)
        if not labels or obj is None or hasattr(obj, "info"):
            return ref
        if hasattr(obj, "node"):
            if labels <= obj.loose:
                return ref
            new = copy.copy(obj)
            new.loose = obj.loose | labels
            return self.new(state, new)
        held = obj.extra if hasattr(obj, "extra") else obj.items
        if any(labels <= getattr(state.heap.get(r), "loose", frozenset()) for r in held):
            return ref
        added = self.leaf(state, frame, expr)
        state.heap[added].loose = labels
        if hasattr(obj, "extra"):
            obj = state.heap[ref] = obj.copy()
            obj.extra += (added,)
        else:
            state.heap[ref] = type(obj)(obj.items + (added,), obj.choice)
        return ref
