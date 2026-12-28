"""Function summaries for the Python taint engine, computed lazily over the call graph.

A `Summary` says what a call to one function does, in terms of its parameters:

- `param_to_return`: parameter keys whose taint reaches the return value
  (`param_return_sanitized` keeps the kinds a parameter is sanitized for on every
  return path, so `def clean(x): return shlex.quote(x)` stays a sanitizer);
- `param_sinks`: sinks inside the callee (or deeper) a parameter reaches;
- `param_to_self`: `self` attributes a parameter is stored into;
- `param_to_param`: parameters whose container a parameter's taint is added to
  in place (`def h(l, v): l.append(v)`);
- `returns_sources`: non-parameter labels (global / upstream sources) it returns.

Parameter keys are the `Label.origin` of the `param` labels the callee is analyzed
with: `p<i>` (positional, self/cls excluded), `kw:<name>` (keyword-only), `va`
(`*args`), `kw:**` (`**kwargs`) and `self:<attr>` (an attribute of the receiver).

Computation is lazy and memoized and never recurses with call depth: an
explicit-stack Tarjan walk over the call graph solves strongly connected
components callee-first. Members of a component start from a conservative
summary (every parameter flows to the return, no sinks) and are re-solved until
nothing changes (cap max(50, 3 * size); hitting it sets `non_converged`). A budget bounds the work; past it `summary()`
returns None and callers fall back to the conservative unresolved-call handling
(taint flows through, the call is still checked as a sink by name).
"""
from __future__ import annotations

import ast
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from checks.py.callgraph import class_bases, enclosing_class
from checks.py.project import PyProject, Symbol
from checks.py.taint import (
    NO_TAINT, Label, SinkHit, analyze_function, call_targets, class_methods, layout_keys, param_layout,
    sanitized_kinds, unsanitize,
)

_MIN_ITER_CAP = 50
_ITER_FACTOR = 3
_DEFAULT_MAX_FUNCTIONS = 20000
_DEFAULT_SECONDS = 120.0


@dataclass
class ParamSink:
    param: str
    hit: SinkHit


@dataclass
class Summary:
    param_to_return: frozenset = frozenset()
    param_sinks: list = field(default_factory=list)
    param_to_self: dict = field(default_factory=dict)
    returns_sources: frozenset = NO_TAINT
    param_to_param: dict = field(default_factory=dict)
    param_return_sanitized: dict = field(default_factory=dict)


def _signature(s: Summary):
    return (
        s.param_to_return,
        frozenset((p.param, id(p.hit.node), p.hit.spec, p.hit.constant) for p in s.param_sinks),
        frozenset((k, v) for k, v in s.param_to_self.items()),
        s.returns_sources,
        frozenset((k, v) for k, v in s.param_to_param.items()),
        frozenset((k, v) for k, v in s.param_return_sanitized.items()),
    )


def _env_number(name: str, default, cast):
    try:
        v = cast(os.environ.get(name, ""))
        return v if v >= 0 else default
    except ValueError:
        return default


class SummaryCache:
    def __init__(self, project: PyProject):
        self.project = project
        self.max_functions: int = _env_number("APPSEC_PY_TAINT_MAX_FUNCTIONS", _DEFAULT_MAX_FUNCTIONS, int)
        self.max_seconds: float = _env_number("APPSEC_PY_TAINT_SECONDS", _DEFAULT_SECONDS, float)
        self.cut_off = False
        self.non_converged = False
        self.computed = 0
        self.failed: list = []  # symbols whose analysis raised (treated as unsummarized)
        self._t0: Optional[float] = None
        self._elapsed = 0.0
        self._done: dict = {}
        self._prov: dict = {}        # members of the SCC being solved -> provisional summary
        self._read: set = set()      # provisional members read while solving the current SCC
        self._edge_cache: dict = {}
        self._attrs: dict = {}
        self._consts: dict = {}
        self._consts_busy: set = set()

    # -- public ------------------------------------------------------------

    def summary(self, sym: Symbol) -> Optional[Summary]:
        if sym.kind not in ("function", "method"):
            return None
        if sym in self._done:
            return self._done[sym]
        prov = self._prov.get(sym)
        if prov is not None:  # recursion inside the SCC being solved
            self._read.add(sym)
            return prov
        if self._t0 is None:
            self._t0 = time.monotonic()
        if self._over_budget():
            return None
        self._solve(sym)
        return self._done.get(sym)

    def cut_off_note(self) -> Optional[str]:
        parts: list = []
        if self.cut_off:
            parts.append(
                f"Python taint analysis stopped after {self.computed} functions / {int(round(self._elapsed))}s (budget); "
                "functions not summarized were treated as unresolved (taint passes through, sinks reported as REVIEW). "
                "Raise APPSEC_PY_TAINT_SECONDS / APPSEC_PY_TAINT_MAX_FUNCTIONS to analyze further.")
        if self.non_converged:
            parts.append("Some recursive call cycles did not converge within the iteration cap; "
                         "their summaries may be incomplete.")
        return " ".join(parts) or None

    def failed_note(self) -> Optional[str]:
        n = len(set(self.failed))
        if not n:
            return None
        return (f"{n} Python functions could not be analyzed (internal analysis error) and were treated as "
                "unresolved; their sinks are reported by the project-wide pass as REVIEW at most.")

    def self_taint(self, sym: Symbol) -> dict:
        """attr -> non-parameter taint stored into `self.<attr>` by any method of the
        class (and its bases): feed it as `self_taint` when analyzing a method as an entry."""
        cls = enclosing_class(self.project, sym)
        if sym.kind != "method" or cls is None:
            return {}
        return {a: t for a, t in self._class_consts(cls).items() if t}

    # -- budget ------------------------------------------------------------

    def _over_budget(self) -> bool:
        if self._t0 is not None:
            self._elapsed = time.monotonic() - self._t0
        if self.cut_off or self.computed >= self.max_functions or (
                self._t0 is not None and self._elapsed >= self.max_seconds):
            self.cut_off = True
        return self.cut_off

    # -- strongly connected components (explicit stack, no call-depth recursion) --

    def _edges(self, sym: Symbol) -> list:
        hit = self._edge_cache.get(sym)
        if hit is None:
            try:
                hit = [t for t in call_targets(self.project, sym) if t.kind in ("function", "method")]
            except Exception:
                hit = []
            if sym.kind == "method":
                cls = enclosing_class(self.project, sym)
                if cls is not None:  # class-level self stores couple the methods of a class
                    for c in self._class_group(cls):
                        for m in class_methods(self.project, c):
                            if m != sym and m not in hit:
                                hit.append(m)
            self._edge_cache[sym] = hit
        return hit

    def _solve(self, root: Symbol) -> None:
        """Tarjan from `root` over the not-yet-summarized call graph; each SCC is
        solved as soon as it closes, so callees are always finished before callers."""
        index: dict = {root: 0}
        low: dict = {root: 0}
        stack: list = [root]
        onstack = {root}
        work: list = [(root, iter(self._edges(root)))]
        while work:
            node, it = work[-1]
            pushed = False
            for w in it:
                if w in self._done or w in self._prov:
                    continue
                if w not in index:
                    index[w] = low[w] = len(index)
                    stack.append(w)
                    onstack.add(w)
                    work.append((w, iter(self._edges(w))))
                    pushed = True
                    break
                if w in onstack:
                    low[node] = min(low[node], index[w])
            if pushed:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                scc: list = []
                while True:
                    w = stack.pop()
                    onstack.discard(w)
                    scc.append(w)
                    if w == node:
                        break
                self._solve_scc(scc)  # callee-first order (reverse discovery)

    def _solve_scc(self, members: list) -> None:
        if self._over_budget():
            for m in members:
                self._done[m] = None
            return
        self.computed += len(members)
        outer_read, self._read = self._read, set()
        for m in members:
            self._prov[m] = self._conservative(m)
        failed: set = set()
        member_classes = {c for c in (enclosing_class(self.project, m) for m in members if m.kind == "method")
                          if c is not None}
        try:
            cap = max(_MIN_ITER_CAP, _ITER_FACTOR * len(members))
            changed = False
            for _ in range(cap):
                changed = False
                self._invalidate_consts(member_classes)
                for m in members:
                    if m in failed:
                        continue
                    if self._over_budget():
                        for t in members:
                            self._done[t] = None
                        return
                    new = self._compute(m)
                    if new is None:
                        failed.add(m)
                        continue
                    if _signature(new) != _signature(self._prov[m]):
                        changed = True
                    self._prov[m] = new
                if not changed or (len(members) == 1 and members[0] not in self._read):
                    changed = False
                    break
            if changed:
                self.non_converged = True
            for m in members:
                self._done[m] = None if m in failed else self._prov[m]
        finally:
            for m in members:
                self._prov.pop(m, None)
            self._read = outer_read

    # -- one function --------------------------------------------------------

    def _conservative(self, sym: Symbol) -> Summary:
        keys = {k for _, k in layout_keys(param_layout(sym))}
        cls = enclosing_class(self.project, sym) if sym.kind == "method" else None
        if cls is not None:
            keys |= {f"self:{a}" for a in self._class_attrs(cls)}
        return Summary(param_to_return=frozenset(keys))

    def _class_group(self, cls: Symbol) -> list:
        return [cls] + class_bases(self.project, cls)

    def _class_attrs(self, cls: Symbol) -> frozenset:
        hit = self._attrs.get(cls)
        if hit is not None:
            return hit
        names: set = set()
        for c in self._class_group(cls):
            for m in class_methods(self.project, c):
                args = m.node.args.posonlyargs + m.node.args.args
                if not args:
                    continue
                me = args[0].arg
                for n in ast.walk(m.node):
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == me:
                        names.add(n.attr)
        hit = self._attrs[cls] = frozenset(names)
        return hit

    def _seeds(self, sym: Symbol) -> dict:
        out: dict = {}
        for name, key in layout_keys(param_layout(sym)):
            out[name] = frozenset({Label("param", key)})
        return out

    def _class_consts(self, cls: Symbol) -> dict:
        """Non-parameter taint stored into each attribute by any method of the class group."""
        hit = self._consts.get(cls)
        if hit is not None:
            return hit
        if cls in self._consts_busy:
            return {}
        self._consts_busy.add(cls)
        try:
            attrs = self._class_attrs(cls)
            param_only = {a: frozenset({Label("param", f"self:{a}")}) for a in attrs}
            out: dict = {}
            for c in self._class_group(cls):
                for m in class_methods(self.project, c):
                    try:
                        res = analyze_function(self.project, m, self._seeds(m), self.summary, param_only)
                    except Exception:
                        self.failed.append(m)
                        unknown = Label("unknown", f"{m.qualname}:analysis-failed")
                        for a in attrs:  # its stores are unknown: any attribute may hold anything
                            out[a] = out.get(a, NO_TAINT) | {unknown}
                        continue
                    for attr, labs in res.self_stores.items():
                        keep = frozenset(lab for lab in labs if unsanitize(lab).kind != "param")
                        if keep:
                            out[attr] = out.get(attr, NO_TAINT) | keep
            self._consts[cls] = out
            return out
        finally:
            self._consts_busy.discard(cls)

    def _invalidate_consts(self, classes: set) -> None:
        """Drop cached class stores of classes whose group contains one of `classes`."""
        if not classes:
            return
        for cls in list(self._consts):
            if classes & set(self._class_group(cls)):
                del self._consts[cls]

    def _compute(self, sym: Symbol) -> Optional[Summary]:
        project = self.project
        self_taint = None
        if sym.kind == "method":
            cls = enclosing_class(project, sym)
            if cls is not None:
                consts = self._class_consts(cls)
                self_taint = {a: frozenset({Label("param", f"self:{a}")}) | consts.get(a, NO_TAINT)
                              for a in self._class_attrs(cls)}
        try:
            res = analyze_function(project, sym, self._seeds(sym), self.summary, self_taint)
        except Exception:
            self.failed.append(sym)
            return None
        return self._extract(sym, res)

    def _extract(self, sym: Symbol, res) -> Summary:
        plain: set = set()
        sanitized: dict = {}
        sources: set = set()
        for lab in res.returns:
            if lab.kind == "param":
                plain.add(lab.origin)
            elif lab.kind.startswith("sanitized:") and lab.origin.startswith("param:"):
                sanitized.setdefault(lab.origin[len("param:"):], []).append(sanitized_kinds(lab))
            else:
                sources.add(lab)
        ret_san: dict = {}
        for key, variants in sanitized.items():
            if key in plain:
                continue
            kinds = frozenset.intersection(*variants)
            if kinds:
                ret_san[key] = kinds
        p2r = frozenset(plain | set(sanitized))

        sinks: dict = {}
        for h in res.hits:
            for lab in h.labels:
                if lab.kind != "param":
                    continue
                k = (lab.origin, id(h.node), h.spec)
                prev = sinks.get(k)
                if prev is None:
                    ctx = ({v: frozenset({lab}) for v, t in h.ctx.items() if lab in t}
                           if h.ctx is not None else None)
                    sinks[k] = ParamSink(lab.origin, SinkHit(h.spec, h.node, h.module, h.func,
                                                             frozenset({lab}), h.constant, ctx, h.names))
                else:
                    prev.hit.constant = prev.hit.constant and h.constant

        p2s: dict = {}
        for attr, labs in res.self_stores.items():
            for lab in labs:
                u = unsanitize(lab)
                if u.kind == "param" and not u.origin.startswith("self:"):
                    p2s.setdefault(u.origin, set()).add(attr)

        p2p: dict = {}
        for name, key in layout_keys(param_layout(sym)):
            for lab in res.mutated.get(name, NO_TAINT):
                u = unsanitize(lab)
                if u.kind == "param" and u.origin != key:
                    p2p.setdefault(u.origin, set()).add(key)

        return Summary(
            param_to_return=p2r,
            param_sinks=list(sinks.values()),
            param_to_self={k: frozenset(v) for k, v in p2s.items()},
            returns_sources=frozenset(sources),
            param_to_param={k: frozenset(v) for k, v in p2p.items()},
            param_return_sanitized=ret_san,
        )


def get_summaries(project: PyProject) -> SummaryCache:
    cache = project.__dict__.get("_summary_cache")
    if cache is None:
        cache = project.__dict__["_summary_cache"] = SummaryCache(project)
    return cache
