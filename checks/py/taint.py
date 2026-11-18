"""Intraprocedural taint solver for the Python engine.

`analyze_function` walks one function body, tracks taint per local name, and
records a `SinkHit` at every call that matches a sink row. The walk is flow
sensitive for plain-name assignment (a straight-line `v = int(v)` replaces the
taint of `v`), merges branches by union, and iterates loops to a fixpoint, so a
sanitizer on only one branch never cleans the merge. Attribute/subscript stores
and nested-function parameters are weak (union) updates.

Design rules:
- A false "safe" is the worst outcome. A call that does not resolve returns the
  union of its argument taint, and it is still checked as a sink by qualified
  name. A sink whose arguments are not provably constant is reported with
  `constant=False` even when no label reaches it (the findings layer turns that
  into REVIEW).
- Sanitizers never erase taint outright (a branch that skips the sanitizer must
  still be reported). A kind sanitizer rewrites each label to
  `Label("sanitized:<kinds>", "<orig kind>:<orig origin>")`; a sink of kind K
  ignores labels sanitized for K and sees the rest (see `effective_labels`).
  Type sanitizers (`int`, `float`, ...) return `NO_TAINT`.
- Resolved callees are handed to `summary_of`. `None` means "no summary"
  (budget cut-off, recursion): conservative union plus a call-site sink check.
  A non-None summary goes through `_apply_summary`, the hook Task 4 fills in.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable, Optional

from checks.py import taint_tables as T
from checks.py.callgraph import _self_names, call_name, resolve_call
from checks.py.project import PyProject, Symbol
from checks.py.taint_tables import SinkSpec


@dataclass(frozen=True)
class Label:
    kind: str    # "request" | "upstream" | "event" | "param" | "sanitized:<kinds>"
    origin: str  # "param" labels: "p0", "p1", "kw:name", "self:attr"


Taint = frozenset
NO_TAINT: frozenset = frozenset()


@dataclass
class SinkHit:
    spec: SinkSpec
    node: ast.Call
    module: str
    func: str
    labels: frozenset
    constant: bool


@dataclass
class FunctionResult:
    hits: list = field(default_factory=list)
    returns: frozenset = NO_TAINT
    self_stores: dict = field(default_factory=dict)
    unresolved_calls: int = 0


# --- sanitized labels --------------------------------------------------------

_SAN = "sanitized:"


def sanitized_kinds(label: Label) -> frozenset:
    return frozenset(label.kind[len(_SAN):].split(",")) if label.kind.startswith(_SAN) else frozenset()


def unsanitize(label: Label) -> Label:
    """The original label behind a sanitized one (identity for plain labels)."""
    if not label.kind.startswith(_SAN):
        return label
    kind, _, origin = label.origin.partition(":")
    return Label(kind, origin)


def mark_sanitized(taint: frozenset, kind: str) -> frozenset:
    out = set()
    for lab in taint:
        if lab.kind.startswith(_SAN):
            kinds = sanitized_kinds(lab) | {kind}
            out.add(Label(_SAN + ",".join(sorted(kinds)), lab.origin))
        else:
            out.add(Label(_SAN + kind, f"{lab.kind}:{lab.origin}"))
    return frozenset(out)


def effective_labels(taint: frozenset, kind: str) -> frozenset:
    """Labels a sink of `kind` still sees: labels sanitized for `kind` drop out,
    labels sanitized only for other kinds come back as their original label."""
    out = set()
    for lab in taint:
        if lab.kind.startswith(_SAN):
            if kind in sanitized_kinds(lab):
                continue
            out.add(unsanitize(lab))
        else:
            out.add(lab)
    return frozenset(out)


_SANITIZER_KINDS: dict = {}
for _k, _names in T.SANITIZERS.items():
    for _n in _names:
        _SANITIZER_KINDS.setdefault(_n, []).append(_k)

# Builtins whose result cannot carry attacker-controlled text.
_NON_PROPAGATING = frozenset({"len", "isinstance", "issubclass", "hasattr", "callable", "id"})
# Calls that propagate by definition; not counted as unresolved.
_PROPAGATING_METHODS = frozenset({
    "strip", "lstrip", "rstrip", "lower", "upper", "replace", "encode", "decode", "split", "rsplit",
    "splitlines", "join", "format", "get", "items", "values", "keys", "copy", "title", "capitalize",
    "partition", "rpartition", "append", "extend", "add", "update", "pop", "setdefault", "read",
    "getlist", "json", "startswith", "endswith", "casefold", "swapcase", "zfill", "ljust", "rjust",
})
_PROPAGATING_NAMES = frozenset({
    "str", "repr", "bytes", "bytearray", "list", "tuple", "dict", "set", "frozenset", "sorted",
    "reversed", "enumerate", "zip", "map", "filter", "iter", "next", "min", "max", "sum", "any", "all",
    "range", "print", "getattr", "format", "abs", "round", "type", "vars", "dir",
})


def _hook_summary(summary, callee, call, recv, pos, kws) -> frozenset:
    """Task 4 hook: apply a callee `Summary` (argument taint to return value; the
    callee's parameter sinks are reported at the callee's sink node with the
    caller's labels). Until then a summary is treated like no summary: the union
    of every input, which is never cleaner than the truth."""
    out = set(recv)
    for _, t in pos:
        out |= t
    for _, t in kws:
        out |= t
    return frozenset(out)


_apply_summary = _hook_summary


# --- constants ---------------------------------------------------------------

def _module_const_table(project: PyProject, module: str) -> dict:
    """name -> list of assigned value nodes, or None when bound any other way."""
    cache = project.__dict__.setdefault("_taint_mod_consts", {})
    m = project.module(module)
    if m is None:
        return {}
    hit = cache.get(m.name)
    if hit is not None:
        return hit
    table: dict = {}

    def bad(name: str) -> None:
        table[name] = None

    def put(name: str, value) -> None:
        if _has_mutable(value):
            bad(name)
        elif table.get(name, []) is not None:
            table.setdefault(name, []).append(value)

    def visit(body: list) -> None:
        for st in body:
            if isinstance(st, ast.Assign) and all(isinstance(t, ast.Name) for t in st.targets):
                for t in st.targets:
                    put(t.id, st.value)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                put(st.target.id, st.value)
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bad(st.name)
            elif isinstance(st, (ast.Import, ast.ImportFrom)):
                for a in st.names:
                    bad((a.asname or a.name).split(".")[0])
            elif isinstance(st, ast.If):
                visit(st.body)
                visit(st.orelse)
            elif isinstance(st, ast.Try):
                visit(st.body)
                for h in st.handlers:
                    visit(h.body)
                visit(st.orelse)
                visit(st.finalbody)
            else:
                for n in ast.walk(st):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                        bad(n.id)

    visit(m.pf.tree.body)
    for n in ast.walk(m.pf.tree):  # `global X` anywhere: X can be rebound at run time
        if isinstance(n, ast.Global):
            for name in n.names:
                bad(name)
    cache[m.name] = table
    return table


def _module_name_const(project: PyProject, module: str, name: str, seen: frozenset) -> bool:
    key = (module, name)
    if key in seen:
        return False
    seen = seen | {key}
    values = _module_const_table(project, module).get(name)
    if not values:
        return False
    return all(_is_const(v, project, module, frozenset(), frozenset(), seen) for v in values)


def _is_const(node, project: PyProject, module: str, local_consts: frozenset,
              local_names: frozenset = frozenset(), seen: frozenset = frozenset()) -> bool:
    """Provably constant: literals, f-strings/concatenations/%-formats/tuples of
    constants, module-level constant names, locals only ever assigned constants."""
    def rec(n) -> bool:
        return _is_const(n, project, module, local_consts, local_names, seen)

    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(rec(v) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return rec(node.value) and rec(node.format_spec)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod, ast.Mult)):
        return rec(node.left) and rec(node.right)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(rec(e) for e in node.elts)
    if isinstance(node, ast.Name):
        if node.id in local_consts:
            return True
        if node.id in local_names:
            return False
        sym = project.resolve(module, node.id)
        if sym is None:
            return _module_name_const(project, module, node.id, seen)
        if sym.kind == "assign":
            return _module_name_const(project, sym.module, sym.qualname, seen)
        return False
    if isinstance(node, ast.Call):
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in ("format", "join"):
            return rec(f.value) and all(rec(a) for a in node.args) and all(rec(k.value) for k in node.keywords)
        if isinstance(f, ast.Name) and f.id == "str" and len(node.args) == 1 and not node.keywords:
            return rec(node.args[0])
    return False


_MUTABLE = (ast.List, ast.Set, ast.Dict, ast.ListComp, ast.SetComp, ast.DictComp)


def _has_mutable(node) -> bool:
    """A name bound to a mutable container is never a constant: it can be filled
    later in place, by this function or by a callee it is passed to."""
    return any(isinstance(n, _MUTABLE) for n in ast.walk(node))


_MUTATORS = frozenset({"append", "extend", "insert", "add", "update", "setdefault", "__setitem__",
                       "appendleft", "extendleft", "write", "writelines"})


def _non_simple_bound(fn: ast.AST) -> set:
    """Names bound by anything other than a plain `name = value` assignment."""
    out: set = set()

    def names_in(t: ast.AST) -> None:
        for x in ast.walk(t):
            if isinstance(x, ast.Name):
                out.add(x.id)

    for n in ast.walk(fn):
        if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension, ast.AugAssign, ast.NamedExpr)):
            names_in(n.target)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for it in n.items:
                if it.optional_vars is not None:
                    names_in(it.optional_vars)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if not isinstance(t, ast.Name):
                    names_in(t)
        elif isinstance(n, ast.AnnAssign) and (not isinstance(n.target, ast.Name) or n.value is None):
            names_in(n.target)
        elif isinstance(n, ast.Delete):
            for t in n.targets:
                names_in(t)
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            out.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            out.add(n.rest)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            out.update(n.names)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not fn:
            out.add(n.name)
        elif isinstance(n, ast.arg):
            out.add(n.arg)
    return out


def _local_consts(project: PyProject, module: str, fn: ast.AST) -> frozenset:
    """Names assigned only constants anywhere in the function and never bound otherwise."""
    values: dict = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and all(isinstance(t, ast.Name) for t in n.targets):
            for t in n.targets:
                values.setdefault(t.id, []).append(n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            values.setdefault(n.target.id, []).append(n.value)
    other = _non_simple_bound(fn)
    cand = {k for k in values if k not in other and not any(_has_mutable(v) for v in values[k])}
    changed = True
    while changed:
        changed = False
        cur = frozenset(cand)
        for k in list(cand):
            if not all(_is_const(v, project, module, cur) for v in values[k]):
                cand.discard(k)
                changed = True
    return frozenset(cand)


def _module_imports(project: PyProject, module: str) -> frozenset:
    cache = project.__dict__.setdefault("_taint_mod_imports", {})
    m = project.module(module)
    if m is None:
        return frozenset()
    hit = cache.get(m.name)
    if hit is None:
        names: set = set()
        for n in ast.walk(m.pf.tree):
            if isinstance(n, ast.Import):
                names.update(a.name for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if base:
                    names.add(base)
                    names.update(f"{base}.{a.name}" for a in n.names)
        hit = cache[m.name] = frozenset(names)
    return hit


# --- the solver --------------------------------------------------------------

def _dotted(node: ast.AST) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _root_name(node: ast.AST) -> Optional[str]:
    while True:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return None


class _Solver:
    def __init__(self, project, sym, seeds, summary_of, self_taint, request_params):
        self.project = project
        self.sym = sym
        self.summary_of = summary_of
        self.self_taint = dict(self_taint or {})
        self.seed_env: dict = {k: frozenset(v) for k, v in seeds.items()}
        self.env: dict = dict(self.seed_env)
        self.param_taint: dict = {}
        self.seen_env: dict = {}  # union of every state reached so far (closures read it)
        self.try_accs: list = []
        self.self_stores: dict = {}
        self.returns: frozenset = NO_TAINT
        self.ret_stack: list = []
        self.nested_ret: dict = {}
        self.collecting = False
        self.hit_map: dict = {}
        self.unresolved_nodes: set = set()
        self.self_names = _self_names(sym)
        self.module_imports = _module_imports(project, sym.module)
        node = sym.node
        self.fn = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
        self.req_vars: set = set(request_params)
        self.local_names: set = set()
        self.local_defs: dict = {}
        for n in ast.walk(self.fn if self.fn is not None else node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                self.local_names.add(n.id)
            elif isinstance(n, ast.arg):
                self.local_names.add(n.arg)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not self.fn:
                self.local_names.add(n.name)
                self.local_defs.setdefault(n.name, []).append(n)
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Lambda):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.local_defs.setdefault(t.id, []).append(n.value)
        self.local_consts = (_local_consts(project, sym.module, self.fn)
                             if self.fn is not None else frozenset())
        self.nonconst_names = frozenset(self.local_names) - self.local_consts

    # -- environment ------------------------------------------------------

    def _add(self, name: str, t: frozenset) -> None:
        if t:
            cur = self.env.get(name, NO_TAINT)
            if not t <= cur:
                self.env[name] = cur | t

    def _snapshot(self):
        return (dict(self.self_stores), self.returns, dict(self.nested_ret), dict(self.param_taint),
                dict(self.seen_env))

    @staticmethod
    def _merge(a: dict, b: dict) -> dict:
        out = dict(a)
        for k, v in b.items():
            out[k] = out.get(k, NO_TAINT) | v
        return out

    def bind(self, target: ast.AST, t: frozenset, weak: bool = False) -> None:
        if isinstance(target, ast.Name):
            if weak:
                self._add(target.id, t)
            else:
                self.env[target.id] = t
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self.bind(e, t, weak)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, t, weak)
        elif isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name) and target.value.id in self.self_names:
                cur = self.self_stores.get(target.attr, NO_TAINT)
                self.self_stores[target.attr] = cur | t
            else:
                root = _root_name(target)
                if root is not None:
                    self._add(root, t)
        elif isinstance(target, ast.Subscript):
            self.ev(target.slice)
            if isinstance(target.value, ast.Attribute):
                self.bind(target.value, t, True)  # self.cache[k] = v stores into the attribute
            else:
                root = _root_name(target)
                if root is not None:
                    self._add(root, t)

    # -- sources ----------------------------------------------------------

    def _global_source(self, node) -> Optional[Label]:
        name = _dotted(node)
        if not name:
            return None
        if name.split(".")[0] in self.local_names:
            return None
        q = self.project.qualify(self.sym.module, name)
        parts = q.split(".")
        for i in range(len(parts), 0, -1):
            kind = T.GLOBAL_SOURCES.get(".".join(parts[:i]))
            if kind is not None:
                return Label(kind, f"{q}:{node.lineno}")
        return None

    # -- expressions ------------------------------------------------------

    def ev(self, node) -> frozenset:
        if node is None:
            return NO_TAINT
        m = getattr(self, "_ev_" + type(node).__name__, None)
        if m is not None:
            return m(node)
        return self._union(c for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))

    def _union(self, nodes) -> frozenset:
        out: set = set()
        for n in nodes:
            out |= self.ev(n)
        return frozenset(out)

    def _ev_Constant(self, n):
        return NO_TAINT

    def _ev_Name(self, n):
        t = self.env.get(n.id, NO_TAINT)
        src = self._global_source(n)
        return t | {src} if src else t

    def _ev_Attribute(self, n):
        src = self._global_source(n)
        if src is not None:
            return frozenset({src})
        v = n.value
        if isinstance(v, ast.Name):
            if v.id in self.self_names:
                return (self.self_taint.get(n.attr, NO_TAINT) | self.self_stores.get(n.attr, NO_TAINT)
                        | self.env.get(v.id, NO_TAINT))
            if v.id in self.req_vars and v.id in self.local_names:
                t = self.env.get(v.id, NO_TAINT)
                if n.attr in T.REQUEST_OBJECT_ATTRS:
                    t = t | {Label("request", f"{v.id}.{n.attr}:{n.lineno}")}
                return t
        if T.match_upstream(n):
            return self.ev(v) | {Label("upstream", f"{_dotted(n) or n.attr}:{n.lineno}")}
        return self.ev(v)

    def _ev_Subscript(self, n):
        idx = self.ev(n.slice)  # visits calls in the index
        # A lookup key does not taint the result (ALLOWED[key]); a slice does derive from the value.
        return self.ev(n.value) | (idx if isinstance(n.slice, ast.Slice) else NO_TAINT)

    def _ev_Slice(self, n):
        return self._union([x for x in (n.lower, n.upper, n.step) if x is not None])

    def _ev_BinOp(self, n):
        return self.ev(n.left) | self.ev(n.right)

    def _ev_BoolOp(self, n):
        return self._union(n.values)

    def _ev_UnaryOp(self, n):
        return self.ev(n.operand)

    def _ev_Compare(self, n):
        self._union([n.left] + list(n.comparators))
        return NO_TAINT

    def _ev_IfExp(self, n):
        self.ev(n.test)
        return self.ev(n.body) | self.ev(n.orelse)

    def _ev_JoinedStr(self, n):
        return self._union(n.values)

    def _ev_FormattedValue(self, n):
        return self.ev(n.value) | self.ev(n.format_spec)

    def _ev_Dict(self, n):
        return self._union([k for k in n.keys if k is not None] + list(n.values))

    def _ev_Starred(self, n):
        return self.ev(n.value)

    def _ev_Await(self, n):
        return self.ev(n.value)

    def _ev_Yield(self, n):
        t = self.ev(n.value)
        self._ret(t)
        return t

    _ev_YieldFrom = _ev_Yield

    def _ev_NamedExpr(self, n):
        t = self.ev(n.value)
        self.bind(n.target, t, True)
        return t

    def _ev_Lambda(self, n):
        saved = self.env
        self.env = self._merge(saved, self.seen_env)
        for p in self._all_params(n):
            self._add(p, self.param_taint.get(p, NO_TAINT))
        try:
            return self.ev(n.body)
        finally:
            self.env = saved

    def _comp(self, n, elts):
        for g in n.generators:
            self.bind(g.target, self.ev(g.iter), True)
            self._union(g.ifs)
        return self._union(elts)

    def _ev_ListComp(self, n):
        return self._comp(n, [n.elt])

    _ev_SetComp = _ev_GeneratorExp = _ev_ListComp

    def _ev_DictComp(self, n):
        return self._comp(n, [n.key, n.value])

    # -- calls ------------------------------------------------------------

    @staticmethod
    def _params_of(defn):
        a = defn.args
        return a.posonlyargs + a.args

    @staticmethod
    def _all_params(defn) -> list:
        a = defn.args
        out = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]
        out += [x.arg for x in (a.vararg, a.kwarg) if x is not None]
        return out

    def _set_param(self, name: str, t: frozenset) -> None:
        if t:
            self.param_taint[name] = self.param_taint.get(name, NO_TAINT) | t
            self._add(name, t)

    def _bind_callable(self, defn, pos, kws, spread: frozenset) -> None:
        """Give a nested def / lambda the taint of the arguments it is called with."""
        a = defn.args
        star = any(s for s, _ in pos) or any(k is None for k, _ in kws)
        for i, p in enumerate(self._params_of(defn)):
            t = spread if star else (pos[i][1] if i < len(pos) else NO_TAINT)
            for k, kt in kws:
                if k == p.arg:
                    t = t | kt
            self._set_param(p.arg, t)
        for p in a.kwonlyargs:
            t = spread if star else NO_TAINT
            for k, kt in kws:
                if k == p.arg:
                    t = t | kt
            self._set_param(p.arg, t)
        if a.vararg:
            self._set_param(a.vararg.arg, spread)
        if a.kwarg:
            self._set_param(a.kwarg.arg, spread)

    def _prop_taint(self, arg, t) -> frozenset:
        """Taint an argument contributes to a call's result. A bare request object
        passed on is request taint: an unresolved callee can read its body."""
        inner = arg.value if isinstance(arg, ast.Starred) else arg
        if isinstance(inner, ast.Name) and inner.id in self.req_vars and inner.id in self.local_names:
            return t | {Label("request", f"{inner.id}:{inner.lineno}")}
        return t

    def _ev_Call(self, node):
        func = node.func
        recv = self.ev(func)
        pos = [(isinstance(a, ast.Starred), self.ev(a)) for a in node.args]
        kws = [(k.arg, self.ev(k.value)) for k in node.keywords]
        prop_pos = [(s, self._prop_taint(a, t)) for (s, t), a in zip(pos, node.args)]
        prop_kws = [(k, self._prop_taint(kw.value, t)) for (k, t), kw in zip(kws, node.keywords)]
        spread = set(recv)
        for _, t in prop_pos + prop_kws:
            spread |= t
        spread = frozenset(spread)

        # Callables passed as arguments get the other arguments' taint (callbacks, threads).
        for a in list(node.args) + [k.value for k in node.keywords]:
            ds = (self.local_defs.get(a.id, []) if isinstance(a, ast.Name)
                  else ([a] if isinstance(a, ast.Lambda) else []))
            for d in ds:
                self._bind_callable(d, [(True, spread)], [(None, spread)], spread)
        if isinstance(func, ast.Lambda):
            self._bind_callable(func, prop_pos, prop_kws, spread)
            return self.ev(func.body) | spread

        q = call_name(self.project, self.sym, node)

        if isinstance(func, ast.Attribute) and func.attr in _MUTATORS:
            argt = frozenset().union(*[t for _, t in prop_pos + prop_kws]) if (prop_pos or prop_kws) else NO_TAINT
            if argt:
                self.bind(func.value, argt, True)  # the receiver now holds the argument

        if isinstance(func, ast.Name) and func.id in self.local_defs:
            ds = self.local_defs[func.id]
            for d in ds:
                self._bind_callable(d, prop_pos, prop_kws, spread)
            ret = self.nested_ret.get(func.id, NO_TAINT)
            return (ret | recv) if any(isinstance(d, ast.Lambda) for d in ds) else ret

        callee = resolve_call(self.project, self.sym, node)
        if callee is None:
            if T.is_type_sanitizer(q):
                return NO_TAINT
            kinds = _SANITIZER_KINDS.get(q)
            if kinds:
                out = spread
                for k in kinds:
                    out = mark_sanitized(out, k)
                return out
            if q in _NON_PROPAGATING:
                return NO_TAINT

        summary = self.summary_of(callee) if callee is not None else None
        if summary is not None:
            return _apply_summary(summary, callee, node, recv, prop_pos, prop_kws)

        self._check_sinks(node, q, pos, kws)
        if callee is None and self.collecting:
            self._count_unresolved(node, q)

        if T.is_upstream_response_call(node) or T.match_upstream(node):
            return frozenset({Label("upstream", f"{q or _dotted(func) or 'call'}:{node.lineno}")})
        return spread

    def _count_unresolved(self, node, q) -> None:
        func = node.func
        if T.match_sinks(q, node, self.module_imports):
            return
        if isinstance(func, ast.Name) and func.id in _PROPAGATING_NAMES:
            return
        if isinstance(func, ast.Attribute) and func.attr in _PROPAGATING_METHODS:
            return
        self.unresolved_nodes.add(id(node))

    # -- sinks ------------------------------------------------------------

    @staticmethod
    def _triggers(node, spec, pos, kws) -> list:
        """(expr, taint) pairs for the arguments this sink row watches."""
        out: list = []
        seen: set = set()

        def take(expr, t):
            if id(expr) not in seen:
                seen.add(id(expr))
                out.append((expr, t))

        args = node.args
        kwn = node.keywords
        first_star = next((i for i, (s, _) in enumerate(pos) if s), None)
        for sel in spec.args:
            if sel == "*":
                for (_, t), e in zip(pos, args):
                    take(e, t)
                for (_, t), kn in zip(kws, kwn):
                    take(kn.value, t)
            elif isinstance(sel, int):
                if first_star is not None and sel >= first_star:
                    for (_, t), e in list(zip(pos, args))[first_star:]:
                        take(e, t)
                elif sel < len(pos):
                    take(args[sel], pos[sel][1])
                for (k, t), kn in zip(kws, kwn):
                    if k is None:  # **opts may carry it
                        take(kn.value, t)
            else:
                for (k, t), kn in zip(kws, kwn):
                    if k == sel or k is None:
                        take(kn.value, t)
        return out

    def _check_sinks(self, node, q, pos, kws) -> None:
        if not self.collecting:
            return
        for spec in T.match_sinks(q, node, self.module_imports):
            trig = self._triggers(node, spec, pos, kws)
            raw = frozenset().union(*[t for _, t in trig]) if trig else NO_TAINT
            eff = effective_labels(raw, spec.kind)
            if raw and not eff:
                continue  # sanitized for this kind
            if spec.kind == "sql_order" and not eff:
                continue  # order-by fires only for a tainted string argument
            const = all(_is_const(e, self.project, self.sym.module, self.local_consts, self.nonconst_names)
                        for e, _ in trig)
            key = (id(node), spec)
            prev = self.hit_map.get(key)
            if prev is None:
                self.hit_map[key] = SinkHit(spec, node, self.sym.module, self.sym.qualname, eff, const)
            else:
                prev.labels = prev.labels | eff
                prev.constant = prev.constant and const

    # -- statements -------------------------------------------------------

    def _ret(self, t: frozenset) -> None:
        if self.ret_stack:
            self.ret_stack[-1] |= t
        else:
            self.returns = self.returns | t

    def run_body(self, body: list) -> None:
        for st in body:
            self.stmt(st)
            self._observe()

    def _observe(self) -> None:
        for k, v in self.env.items():
            if v:
                cur = self.seen_env.get(k)
                if cur is None or not v <= cur:
                    self.seen_env[k] = (cur or NO_TAINT) | v
        for acc in self.try_accs:
            for k, v in self.env.items():
                acc[k] = acc.get(k, NO_TAINT) | v

    def stmt(self, st) -> None:
        m = getattr(self, "_st_" + type(st).__name__, None)
        if m is not None:
            m(st)
            return
        # Unknown statement kind: visit every expression and body so no call is skipped.
        for child in ast.iter_child_nodes(st):
            if isinstance(child, ast.expr):
                self.ev(child)
            elif isinstance(child, ast.stmt):
                self.stmt(child)

    def _alias_req(self, target, value) -> None:
        if isinstance(value, ast.Name) and value.id in self.req_vars and isinstance(target, ast.Name):
            self.req_vars.add(target.id)

    def _st_Assign(self, st):
        t = self.ev(st.value)
        for tg in st.targets:
            self.bind(tg, t)
            self._alias_req(tg, st.value)

    def _st_AugAssign(self, st):
        self.bind(st.target, self.ev(st.value) | self.ev(st.target))

    def _st_AnnAssign(self, st):
        if st.value is not None:
            self.bind(st.target, self.ev(st.value))
            self._alias_req(st.target, st.value)

    def _st_Expr(self, st):
        self.ev(st.value)

    def _st_Return(self, st):
        self._ret(self.ev(st.value))

    def _st_Raise(self, st):
        self.ev(st.exc)
        self.ev(st.cause)

    def _st_Assert(self, st):
        self.ev(st.test)
        self.ev(st.msg)

    def _branches(self, runs) -> None:
        """Run each callable from the current env; the result is the union of their exits."""
        pre = self.env
        outs = []
        for run in runs:
            self.env = dict(pre)
            run()
            outs.append(self.env)
        merged: dict = {}
        for o in outs:
            merged = self._merge(merged, o)
        self.env = merged

    def _st_If(self, st):
        self.ev(st.test)
        self._branches([lambda: self.run_body(st.body), lambda: self.run_body(st.orelse)])

    def _loop(self, st, header) -> None:
        cur = dict(self.env)
        for _ in range(20):  # taint sets only grow: the merge reaches a fixpoint
            self.env = dict(cur)
            header()
            self.run_body(st.body)
            new = self._merge(cur, self.env)
            if new == cur:
                break
            cur = new
        self.env = cur  # includes the zero-iteration path
        self.run_body(st.orelse)

    def _st_While(self, st):
        self._loop(st, lambda: self.ev(st.test))

    def _st_For(self, st):
        self._loop(st, lambda: self.bind(st.target, self.ev(st.iter)))

    _st_AsyncFor = _st_For

    def _st_With(self, st):
        for it in st.items:
            t = self.ev(it.context_expr)
            if it.optional_vars is not None:
                self.bind(it.optional_vars, t)
        self.run_body(st.body)

    _st_AsyncWith = _st_With

    def _st_Try(self, st):
        acc = dict(self.env)  # handlers see the state after every statement of the body
        self.try_accs.append(acc)
        try:
            self.run_body(st.body)
        finally:
            self.try_accs.pop()
        after_body = self.env
        outs = []
        for h in st.handlers:
            self.env = dict(acc)
            self.ev(h.type)
            self.run_body(h.body)
            outs.append(self.env)
        self.env = dict(after_body)
        self.run_body(st.orelse)
        outs.append(self.env)
        merged: dict = {}
        for o in outs:
            merged = self._merge(merged, o)
        self.env = merged
        self.run_body(st.finalbody)

    _st_TryStar = _st_Try

    def _scoped(self, run) -> None:
        """Run a nested scope on the shared env, merging weakly so its locals
        never erase an outer name's taint."""
        saved = dict(self.env)
        run()
        self.env = self._merge(saved, self.env)

    def _st_FunctionDef(self, st):
        for d in st.decorator_list:
            self.ev(d)
        for d in st.args.defaults + [x for x in st.args.kw_defaults if x is not None]:
            self.ev(d)

        def body():
            self.env = self._merge(self.env, self.seen_env)  # closure may run at any later point
            for p in self._all_params(st):
                self.env[p] = self.param_taint.get(p, NO_TAINT)
            self.ret_stack.append(NO_TAINT)
            try:
                self.run_body(st.body)
            finally:
                r = self.ret_stack.pop()
            if r:
                self.nested_ret[st.name] = self.nested_ret.get(st.name, NO_TAINT) | r

        self._scoped(body)

    _st_AsyncFunctionDef = _st_FunctionDef

    def _st_ClassDef(self, st):
        for d in st.decorator_list:
            self.ev(d)
        self._scoped(lambda: self.run_body(st.body))

    def _st_Match(self, st):
        t = self.ev(st.subject)

        def case_run(case):
            def run():
                for n in ast.walk(case.pattern):
                    if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                        self.env[n.name] = t
                    elif isinstance(n, ast.MatchMapping) and n.rest:
                        self.env[n.rest] = t
                self.ev(case.guard)
                self.run_body(case.body)
            return run

        self._branches([case_run(c) for c in st.cases] + [lambda: None])

    def _st_Pass(self, st):
        pass

    _st_Import = _st_ImportFrom = _st_Global = _st_Nonlocal = _st_Break = _st_Continue = _st_Delete = _st_Pass

    # -- driver -----------------------------------------------------------

    def run_once(self) -> None:
        node = self.sym.node
        if self.fn is not None:
            for d in self.fn.args.defaults + [x for x in self.fn.args.kw_defaults if x is not None]:
                self.ev(d)
            self.run_body(self.fn.body)
        elif isinstance(node, ast.ClassDef):
            self.run_body(node.body)

    def solve(self) -> FunctionResult:
        for _ in range(60):
            before = self._snapshot()
            self.env = dict(self.seed_env)
            self.run_once()
            if self._snapshot() == before:
                break
        self.collecting = True
        self.env = dict(self.seed_env)
        self.run_once()
        return FunctionResult(list(self.hit_map.values()), self.returns, dict(self.self_stores),
                              len(self.unresolved_nodes))


def analyze_function(project: PyProject, sym: Symbol, seeds: dict,
                     summary_of: Callable[[Symbol], "Optional[object]"],
                     self_taint: Optional[dict] = None,
                     request_params: frozenset = frozenset()) -> FunctionResult:
    return _Solver(project, sym, seeds, summary_of, self_taint, request_params).solve()
