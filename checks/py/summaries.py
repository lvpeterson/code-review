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

Computation is lazy and memoized. A function being computed is "in progress"; a
recursive caller gets a conservative summary (every parameter flows to the
return, no sinks) and the strongly connected component is then re-solved to a
fixpoint (at most `_MAX_ITER` rounds). A budget bounds the work; past it `summary()`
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
    NO_TAINT, Label, SinkHit, analyze_function, class_methods, layout_keys, param_layout,
    sanitized_kinds, unsanitize,
)

_MAX_ITER = 5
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


class _Frame:
    __slots__ = ("sym", "index", "low", "recursed", "members")

    def __init__(self, sym: Symbol, index: int):
        self.sym = sym
        self.index = index
        self.low = index
        self.recursed = False
        self.members: list = []


class SummaryCache:
    def __init__(self, project: PyProject):
        self.project = project
        self.max_functions: int = _env_number("APPSEC_PY_TAINT_MAX_FUNCTIONS", _DEFAULT_MAX_FUNCTIONS, int)
        self.max_seconds: float = _env_number("APPSEC_PY_TAINT_SECONDS", _DEFAULT_SECONDS, float)
        self.cut_off = False
        self.computed = 0
        self.failed: list = []  # symbols whose analysis raised (treated as unsummarized)
        self._t0: Optional[float] = None
        self._elapsed = 0.0
        self._done: dict = {}
        self._latest: dict = {}      # in-progress / provisional summaries
        self._low: dict = {}         # provisional member -> index of the SCC root frame
        self._active: dict = {}      # in-progress symbol -> frame
        self._frames: list = []
        self._attrs: dict = {}
        self._consts: dict = {}
        self._consts_busy: set = set()

    # -- public ------------------------------------------------------------

    def summary(self, sym: Symbol) -> Optional[Summary]:
        if sym.kind not in ("function", "method"):
            return None
        done = self._done.get(sym, False)
        if done is not False:
            return done
        top = self._frames[-1] if self._frames else None
        fr = self._active.get(sym)
        if fr is not None:  # recursion
            if top is not None:
                top.low = min(top.low, fr.index)
            fr.recursed = True
            return self._latest.get(sym) or self._conservative(sym)
        if sym in self._low:  # provisional member of an SCC still being solved
            if top is not None:
                top.low = min(top.low, self._low[sym])
            return self._latest[sym]
        if self._over_budget():
            self.cut_off = True
            return None
        if self._t0 is None:
            self._t0 = time.monotonic()
        self.computed += 1
        fr = _Frame(sym, len(self._frames))
        self._frames.append(fr)
        self._active[sym] = fr
        try:
            s = self._compute(sym)
            if s is None:
                self._done[sym] = None
                return None
            self._latest[sym] = s
            if fr.low < fr.index:
                self._low[sym] = fr.low
                parent = self._frames[fr.index - 1]
                parent.members.extend([sym] + fr.members)
                parent.low = min(parent.low, fr.low)
                return s
            if fr.members or fr.recursed:
                self._iterate(fr)
            for t in [sym] + fr.members:
                self._done[t] = self._latest[t]
                self._latest.pop(t, None)
                self._low.pop(t, None)
            return self._done[sym]
        finally:
            self._frames.pop()
            del self._active[sym]

    def cut_off_note(self) -> Optional[str]:
        if not self.cut_off:
            return None
        return (f"Python taint analysis stopped after {self.computed} functions / {int(round(self._elapsed))}s (budget); "
                "functions not summarized were treated as unresolved (taint passes through, sinks reported as REVIEW). "
                "Raise APPSEC_PY_TAINT_SECONDS / APPSEC_PY_TAINT_MAX_FUNCTIONS to analyze further.")

    def self_taint(self, sym: Symbol) -> dict:
        """attr -> non-parameter taint stored into `self.<attr>` by any method of the
        class (and its bases): feed it as `self_taint` when analyzing a method as an entry."""
        cls = enclosing_class(self.project, sym)
        if sym.kind != "method" or cls is None:
            return {}
        return {a: t for a, t in self._class_consts(cls).items() if t}

    # -- budget ------------------------------------------------------------

    def _over_budget(self) -> bool:
        if self.cut_off:
            return True
        if self._t0 is not None:
            self._elapsed = time.monotonic() - self._t0
        return self.computed >= self.max_functions or (self._t0 is not None and self._elapsed >= self.max_seconds)

    # -- fixpoint over a strongly connected component ----------------------

    def _iterate(self, fr: _Frame) -> None:
        for _ in range(_MAX_ITER):
            changed = False
            for t in dict.fromkeys([fr.sym] + fr.members):
                if self._over_budget():
                    self.cut_off = True
                    return
                new = self._compute(t)
                if new is None:
                    continue
                if _signature(new) != _signature(self._latest[t]):
                    changed = True
                self._latest[t] = new
            if not changed:
                return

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
                        continue
                    for attr, labs in res.self_stores.items():
                        keep = frozenset(lab for lab in labs if unsanitize(lab).kind != "param")
                        if keep:
                            out[attr] = out.get(attr, NO_TAINT) | keep
            self._consts[cls] = out
            return out
        finally:
            self._consts_busy.discard(cls)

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
                    sinks[k] = ParamSink(lab.origin, SinkHit(h.spec, h.node, h.module, h.func,
                                                             frozenset({lab}), h.constant))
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
