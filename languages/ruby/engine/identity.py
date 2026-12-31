"""One rule for Rails, Sinatra and Grape: a check is trusted only when everything that runs before it uses the
request's identity HANDLES in a short list of safe ways. Everything else taints.

Handles (the only way earlier code can change who the caller is):
  `session`, `request`, `env`, `warden`, `cookies`, `reset_session`, `binding`; `self` (the controller, app or
  endpoint) when passed on, returned or stored; `Current` and other CurrentAttributes classes; `Thread.current` and
  `Fiber[]`; `Warden` / `Warden::Manager`; the known identity setters (`sign_in`, `login`, ...). Anything derived from
  a handle is a handle (a local, a parameter, a return value, an element of `env`), and so is `x.session`,
  `x.request`, `x.env`, `x.warden` or `x.cookies` on any receiver.
Identity slots: every ivar, cvar, gvar, constant and session / cookie / env key the check (or an identity method) reads,
plus `@current_*` and the IDENTITY_IVARS set.

A use of a handle, or a write to an identity slot, taints every check that runs after it, unless it is one of the safe
uses a-g of the round 6 brief (see the README, "Identity set before a check"). There is no list of unsafe forms: a
node kind the walker does not know taints when a handle or a slot appears anywhere inside it.

Cost: every method is analysed once per (class, helper set, parameter handles) and the results are kept in the
project, so a route costs a lookup. Calls are followed through a work queue (no recursion over the call graph); a
cycle is solved as a fixed point.
"""
from __future__ import annotations

import os
import re
import sys
import time
from collections import deque

from languages.ruby.engine.deny import (_assignments, _index, _LOOKUP_METHODS, _Run, expr_tree, stmt_exprs,
                                        walk_stmts)
from languages.ruby.engine.ir import Block, Expr, MethodIR, Stmt, default_stmts, kw_exprs
from languages.ruby.engine.outside import outside_methods, value_methods
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.session_user import certain, guarded_lookups, loose, session_lookup
from languages.ruby.engine.tables import (AUTHENTICATE_SCOPE_RE, IDENTITY_IVARS, IDENTITY_SETTERS, KNOWN_AUTHENTICATORS,
                                          REQUEST_READS, SESSION_USER_KEYS, SIGNED_IN_PRED_RE, USER_VALUE_RE, auth_like)

IDENTITY_FAMILY_RE = re.compile(
    r"(?:sign_?in|log_?in|login|impersonat|become|switch_user|as_user|set_user|set_current|authenticate_from|"
    r"from_token|from_session|from_cookie|remember_me|restore_user)")

EMPTY: frozenset = frozenset()
_ATTR = {"session": "S", "request": "R", "env": "E", "warden": "W", "cookies": "C"}
_ATTR_DESC = {"S": "session", "R": "request", "E": "env", "W": "warden", "C": "cookies", "F": "self", "K": "Current",
              "T": "Thread.current"}
_REQUEST_ATTRS = (REQUEST_READS | {"request_id", "uuid", "original_fullpath"}) - {"env", "session", "cookies"}
_JARS = {"signed", "encrypted", "permanent", "signed_or_encrypted"}
# Request env entries that only a gem reads which decides nothing about the caller (exception_notification's report data)
_INERT_ENV_KEYS = frozenset({"exception_notifier.exception_data"})
_LITERAL_VALUES = ("str", "sym", "int", "float", "interp", "regex", "range", "array", "hash")
_READ_ONLY = {"present?", "blank?", "nil?", "to_s", "==", "!=", "===", "<=>", "eql?", "equal?"}
_DISPATCH = {"send", "public_send", "__send__", "try", "try!"}
_STRING_EVALS = {"eval", "instance_eval", "class_eval", "module_eval", "instance_exec", "class_exec", "module_exec"}
_TRANSPARENT = {"conditional", "splat", "hash_splat"}
_ROOT_MARKS = ("*", "&")
SESSION_LIKE = frozenset("SC")
# Hard limit on solver analyses in one project (each unit needs at least one). A safety net against a solver that does
# not converge or a project far beyond the measured ones; at the limit, routes are UNKNOWN, never safe.
MAX_ANALYSES = 200_000
# The same net for analyses that are each slow or large: seconds spent in the solver, over the whole project.
MAX_SOLVER_SECONDS = 300.0
# The same net for memory: the process's current resident memory, in MB. Under a cgroup v2 memory limit the solver
# stops at CGROUP_SHARE of it if that is lower, so the later steps and the report keep room.
MAX_SOLVER_MB = 2500
CGROUP_SHARE = 0.6
CGROUP_MEMORY_MAX = "/sys/fs/cgroup/memory.max"
STATM = "/proc/self/statm"
MEM_CHECK_EVERY = 256       # analyses between two reads of the memory: reading it is not free
LIMIT_REASON = "identity analysis stopped at the solver limit"
# A reason this long gets no more caller prefixes: callers then share the callee's string. Without this the texts grow
# with the call depth, for every slot of every unit, and are almost all of the solver's memory.
REASON_CHARS = 200


def process_memory_mb() -> int | None:
    """The process's current (not peak) resident memory in MB, or None where it cannot be read."""
    try:
        if sys.platform.startswith("linux"):
            with open(STATM, encoding="ascii") as f:
                return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") // (1024 * 1024)
        if sys.platform == "win32":
            return _windows_memory_mb()
    except Exception:       # any failure means no memory limit, never a failed scan
        pass
    return None


def _windows_memory_mb() -> int | None:
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):       # PROCESS_MEMORY_COUNTERS
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (n, ctypes.c_size_t) for n in (
                "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

    kernel32 = ctypes.WinDLL("kernel32")        # our own instance: the argtypes below stay local to it
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    c = Counters(cb=ctypes.sizeof(Counters))
    if not kernel32.K32GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb):
        return None
    return c.WorkingSetSize // (1024 * 1024)


def _memory_limit_mb() -> float:
    try:
        with open(CGROUP_MEMORY_MAX, encoding="ascii") as f:
            cgroup = int(f.read()) / (1024 * 1024)
    except (OSError, ValueError):       # no cgroup v2, or "max"
        return MAX_SOLVER_MB
    return min(MAX_SOLVER_MB, CGROUP_SHARE * cgroup)


def _lit(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("sym", "str") and isinstance(e.value, str) else None


def _pname(p: str) -> str:
    return p.lstrip("*&").rstrip(":")


def _handle_const(project: RubyProject, name: str) -> str | None:
    n = name.lstrip(":")
    if n in ("Warden", "Warden::Manager"):
        return "W"
    if n == "Fiber":
        return "T"
    if n == "Current" or n.endswith("::Current"):
        return "K"
    full = project.resolve_const(n, []) or (n if n in project.classes else None)
    if full is not None and any(a.lstrip(":").endswith("CurrentAttributes") for a in project.ancestors(full)):
        return "K"
    return None


class Summary:
    """What running a unit of code may do to the identity. `univ`: the first unsafe use of a handle (taints every
    check). `writes`: identity-slot candidates written (slot name -> why); only a check that reads that slot is
    tainted. `reads`: slot names it reads. `ret`: handles it may return. `yld`: handles it may yield.

    Every field says what the code MAY do and only ever adds taint; none supports a "protected" verdict. So a stored
    summary is joined with each new pass, never replaced."""
    __slots__ = ("univ", "writes", "reads", "ret", "yld")

    def __init__(self) -> None:
        self.univ: str | None = None
        self.writes: dict[str, str] = {}
        self.reads: set[str] = set()
        self.ret: frozenset = EMPTY
        self.yld: frozenset = EMPTY

    def join(self, new: "Summary") -> bool:
        """Add what a later pass saw; True when that is news. The first reason text stays: around a call cycle the
        texts grow on every pass."""
        grew = False
        if self.univ is None and new.univ is not None:
            self.univ, grew = new.univ, True
        for name, why in new.writes.items():
            if name not in self.writes:
                self.writes[name], grew = why, True
        if not new.reads <= self.reads:
            self.reads |= new.reads
            grew = True
        if not new.ret <= self.ret:
            self.ret, grew = self.ret | new.ret, True
        if not new.yld <= self.yld:
            self.yld, grew = self.yld | new.yld, True
        return grew


class _Unit:
    def __init__(self, key, kind, obj, cls, helpers, pk, self_h, label, mw=False):
        self.key, self.kind, self.obj, self.cls, self.helpers = key, kind, obj, cls, helpers
        self.pk, self.self_h, self.label, self.mw = pk, self_h, label, mw


class _Engine:
    def __init__(self, project: RubyProject):
        self.project = project
        self.idx = _index(project)
        self.sums: dict[object, Summary] = {}
        self.units: dict[object, _Unit] = {}
        self.deps: dict[object, set] = {}
        self.work: deque = deque()
        self.queued: set = set()        # the keys in `work`
        self.seconds = 0.0              # spent in `solve`
        self.keep: list = []            # objects whose id() is part of a key stay alive
        self.analyses = 0
        self.limited = False            # the solver hit a limit: no later verdict may rely on it
        self.limit_kind: str | None = None      # the first limit hit: "analyses", "seconds" or "memory"
        self.memory_limit_mb = _memory_limit_mb()
        self.ivars = frozenset(IDENTITY_IVARS) | frozenset(self.idx.identity_ivars)
        self.aliases: dict[str, set[str]] = {}
        self.dyn: dict[str, list[MethodIR]] = {}
        self.attrs: dict[str, dict[str, str]] = {}      # class -> accessor name -> ivar
        self._scan_dynamic()
        self._gslots: frozenset | None = None

    # -- project-wide dynamic definitions --------------------------------------------------------------------------
    def _scan_dynamic(self) -> None:
        for f in self.project.files.values():
            for c in f.classes:
                bodies = list(c.body) + list(c.concern_included)
                for m in c.methods + c.concern_class_methods:
                    bodies += default_stmts(m) + m.body
                for st in walk_stmts(bodies):
                    for e in stmt_exprs(st):
                        self._dyn_expr(c.name, e)
            tops = list(f.top)
            for m in f.top_methods:
                tops += default_stmts(m) + m.body
            for st in walk_stmts(tops):
                for e in stmt_exprs(st):
                    self._dyn_expr("", e)

    def _dyn_expr(self, cname: str, e: Expr) -> None:
        if e.kind == "other" and e.value == "alias" and len(e.args) >= 2:
            a, b = _name(e.args[0]), _name(e.args[1])
            if a and b:
                self.aliases.setdefault(a, set()).add(b)
        elif e.kind == "call" and e.receiver is None:
            if e.name == "alias_method" and len(e.args) >= 2:
                a, b = _lit(e.args[0]), _lit(e.args[1])
                if a and b:
                    self.aliases.setdefault(a, set()).add(b)
            elif e.name == "define_method" and e.args and e.block is not None:
                n = _lit(e.args[0])
                if n:
                    b = e.block
                    self.dyn.setdefault(n, []).append(MethodIR(cname, n, False, list(b.params), b.body, "", b.line,
                                                               b.end_line, "public", False, dict(b.defaults)))
            elif e.name in ("attr_accessor", "attr_reader", "attr_writer"):
                for a in e.args:
                    n = _lit(a)
                    if n:
                        d = self.attrs.setdefault(cname, {})
                        if e.name != "attr_writer":
                            d[n] = "@" + n
                        if e.name != "attr_reader":
                            d[n + "="] = "@" + n

    def alias_names(self, name: str) -> list[str]:
        out, todo = [name], [name]
        while todo:
            for t in self.aliases.get(todo.pop(), ()):
                if t not in out:
                    out.append(t)
                    todo.append(t)
        return out

    def attr(self, cls: str | None, name: str) -> str | None:
        if cls is None:
            return None
        for a in self.project.ancestors(cls):
            hit = self.attrs.get(a, {}).get(name)
            if hit:
                return hit
        return None

    # -- units -------------------------------------------------------------------------------------------------------
    def _register(self, u: _Unit) -> _Unit:
        have = self.units.get(u.key)
        if have is not None:
            return have
        self.units[u.key] = u
        self.sums[u.key] = Summary()
        self._queue(u.key)
        return u

    def method_unit(self, m: MethodIR, cls, helpers, pk, self_h, label="", mw=False) -> _Unit:
        hk = frozenset(id(x) for x in (helpers or {}).values())
        key = ("m", id(m), cls, hk, pk, self_h, mw)
        if key not in self.units:
            self.keep.append(m)
        return self._register(_Unit(key, "m", m, cls, helpers or {}, pk, self_h, label or m.name, mw))

    def block_unit(self, b: Block, cls, helpers, pk, self_h, label="block") -> _Unit:
        hk = frozenset(id(x) for x in (helpers or {}).values())
        key = ("b", id(b), cls, hk, pk, self_h)
        if key not in self.units:
            self.keep.append(b)
        return self._register(_Unit(key, "b", b, cls, helpers or {}, pk, self_h, label))

    def stmts_unit(self, stmts: list[Stmt], cls, helpers, self_h, label, kind="s") -> _Unit:
        hk = frozenset(id(x) for x in (helpers or {}).values())
        key = (kind, tuple(_skey(s) for s in stmts), cls, hk, self_h)
        if key not in self.units:
            self.keep.append(list(stmts))
        return self._register(_Unit(key, kind, list(stmts), cls, helpers or {}, (), self_h, label))

    def need(self, u: _Unit, caller_key) -> Summary:
        u = self._register(u)
        self.deps.setdefault(u.key, set()).add(caller_key)
        return self.sums[u.key]

    def _queue(self, key) -> None:
        if key not in self.queued:
            self.queued.add(key)
            self.work.append(key)

    def solve(self) -> None:
        """Run the queue until no summary grows. A summary only grows, over finitely many names and handle kinds, so
        this ends; the three limits are a safety net."""
        start = time.monotonic()
        done = 0
        while self.work:
            if self.analyses >= MAX_ANALYSES:
                self._stop("analyses")
                break
            if self.seconds + (time.monotonic() - start) >= MAX_SOLVER_SECONDS:
                self._stop("seconds")
                break
            if self.limit_kind == "memory" or (done % MEM_CHECK_EVERY == 0 and self._out_of_memory()):
                self._stop("memory")
                break
            done += 1
            k = self.work.popleft()
            self.queued.discard(k)
            self.analyses += 1
            if self.sums[k].join(_Walker(self, self.units[k]).run()):
                for d in self.deps.get(k, ()):
                    self._queue(d)
        self.seconds += time.monotonic() - start

    def _out_of_memory(self) -> bool:
        mb = process_memory_mb()
        return mb is not None and mb >= self.memory_limit_mb

    def _stop(self, kind: str) -> None:
        """Every unit still queued, and every unit that depends on one, is unfinished: mark it unsafe."""
        self.limited = True
        self.limit_kind = self.limit_kind or kind
        cut, todo = set(self.work), list(self.work)
        while todo:
            for d in self.deps.get(todo.pop(), ()):
                if d not in cut:
                    cut.add(d)
                    todo.append(d)
        for k in cut:
            if k in self.sums:
                self.sums[k].univ = LIMIT_REASON
        self.work.clear()
        self.queued.clear()

    def summary(self, u: _Unit) -> Summary:
        u = self._register(u)
        self.solve()
        return self.sums[u.key]

    # -- slots -----------------------------------------------------------------------------------------------------
    def global_slots(self) -> frozenset:
        if self._gslots is None:
            names: set[str] = set(self.ivars)
            for n, ms in self.idx.defs.items():
                if USER_VALUE_RE.match(n) or SIGNED_IN_PRED_RE.match(n):
                    for m in ms:
                        names |= self.summary(self.method_unit(m, m.owner or None, None, (), True)).reads
            self._gslots = frozenset(names)
        return self._gslots


def _skey(s: Stmt) -> tuple:
    """A key for a statement that survives `default_stmts` and `exprs_summary` building fresh Stmt objects around the
    IR's own expressions."""
    tv = getattr(s.target, "value", None) if s.kind in ("assign", "opassign") else id(s.target)
    own = () if s.kind in ("assign", "opassign", "expr") else (id(s.then), id(s.orelse))
    return (s.kind, s.line, id(s.expr), id(s.cond), tv) + own


def _via(path: str, why: str) -> str:
    return why if len(why) >= REASON_CHARS else f"{path}: {why}"


def _name(e: Expr | None) -> str | None:
    if e is None:
        return None
    if e.kind in ("sym", "str") and isinstance(e.value, str):
        return e.value
    if e.kind == "call" and e.receiver is None and not e.args:
        return e.name
    return None


class _Walker:
    def __init__(self, eng: _Engine, u: _Unit):
        self.eng, self.u, self.project = eng, u, eng.project
        self.cls, self.helpers, self.self_h, self.key = u.cls, u.helpers, u.self_h, u.key
        self.s = Summary()
        self.loc: dict[str, frozenset] = {}
        self.ret: frozenset = EMPTY
        self.cut = False
        self._loc_exprs: dict | None = None
        self._guards: dict | None = None
        self._opaque_locals = False
        self._bound: set[str] = set()
        self._run: _Run | None = None
        self.body: list[Stmt] = []

    # -- plumbing ----------------------------------------------------------------------------------------------------
    def bad(self, why: str, line: int = 0) -> None:
        if self.s.univ is None:
            self.s.univ = f"{self.u.label}{' line %d' % line if line else ''}: {why}"

    def use(self, kinds: frozenset, why: str, line: int) -> None:
        if kinds:
            self.bad(f"{why} ({_desc(kinds)})", line)

    def write(self, name: str, line: int, why: str = "writes") -> None:
        self.s.writes.setdefault(name, f"{self.u.label} line {line}: {why} {name}")

    def run(self) -> Summary:
        u = self.u
        if u.kind == "m":
            m: MethodIR = u.obj
            if m.partial:
                self.bad("method is partially analysed", m.line)
                return self.s
            self.body = m.body
            self.bind_params(m.params, u.pk)
            for n, e in m.defaults.items():
                self.assign(Expr("lvar", e.line, value=n), self.ev(e), e, "=", e.line)
            self.stmts(m.body)
        elif u.kind == "dm":                       # defaults only (the check's own code is judged by deny.py)
            m = u.obj
            self.bind_params(m.params, u.pk)
            for n, e in m.defaults.items():
                self.assign(Expr("lvar", e.line, value=n), self.ev(e), e, "=", e.line)
            self.defaults_of_calls(m.body)
        elif u.kind == "ds":                       # a guard statement: only the defaults of what it calls
            self.body = u.obj
            self.defaults_of_calls(u.obj)
        elif u.kind == "b":
            b: Block = u.obj
            self.body = b.body
            self.bind_params(b.params, u.pk)
            for n, e in b.defaults.items():
                self.assign(Expr("lvar", e.line, value=n), self.ev(e), e, "=", e.line)
            self.stmts(b.body)
        else:
            self.body = u.obj
            self.stmts(u.obj)
        self.s.ret = self.ret
        return self.s

    def bind_params(self, params: list[str], pk) -> None:
        for i, p in enumerate(params):
            self.loc[_pname(p)] = pk[i] if i < len(pk) else EMPTY

    def defaults_of_calls(self, stmts: list[Stmt]) -> None:
        for st in walk_stmts(stmts):
            for e in stmt_exprs(st):
                if e.kind != "call":
                    continue
                if e.block is not None:
                    for n, d in e.block.defaults.items():
                        self.assign(Expr("lvar", d.line, value=n), self.ev(d), d, "=", d.line)
                bare = e.receiver is None or e.receiver.kind == "self"
                for m, cls, _sh in self.resolve(e, e.name, bare, e.receiver):
                    hk = tuple(sorted(id(x) for x in self.helpers.values()))
                    self.eng.keep.append(m)
                    u = _Unit(("dm", id(m), cls, hk), "dm", m, cls, self.helpers, (), True, m.name)
                    self.merge(self.eng.need(u, self.key), m.name, e.line)

    def merge(self, s: Summary, label: str, line: int) -> None:
        if s.univ and self.s.univ is None:
            self.s.univ = _via(f"{self.u.label} line {line} -> {label}", s.univ)
        for n, r in s.writes.items():
            if n not in self.s.writes:
                self.s.writes[n] = _via(f"{self.u.label} -> {label}", r)
        self.s.reads |= s.reads

    # -- statements --------------------------------------------------------------------------------------------------
    def stmts(self, lst: list[Stmt]) -> None:
        for s in lst:
            if self.cut:
                return
            self.stmt(s)

    def stmt(self, s: Stmt) -> None:
        k = s.kind
        if k in ("assign", "opassign"):
            self.assign(s.target, self.ev(s.expr), s.expr, s.op or "=", s.line)
        elif k in ("expr", "return", "break", "next"):
            self.ret |= self.ev(s.expr)
        elif k == "yield":
            self.ev(s.expr)
        elif k == "if":
            self.use(self.ev(s.cond), "handle used as a condition", s.line)
            self.stmts(s.then)
            self.stmts(s.orelse)
        elif k == "case":
            self.use(self.ev(s.expr), "handle used as a case subject", s.line)
            self.stmts(s.then)
            self.stmts(s.orelse)
        elif k == "loop":
            self.use(self.ev(s.cond), "handle used as a loop condition", s.line)
            if s.target is not None:
                self.assign(s.target, EMPTY, None, "=", s.line)
            self.stmts(s.then)
        elif k == "begin":
            self.stmts(s.then)
            for r in s.rescues:
                if r.var:
                    self.loc[r.var.lstrip("@$")] = EMPTY
                self.stmts(r.body)
            self.stmts(s.orelse)
            self.stmts(s.ensure)
        else:
            for root in (s.target, s.expr, s.cond):
                self.use(self.ev(root), f"handle inside an unrecognised statement kind ({k})", s.line)
                self.touch(root, s.line)
            self.stmts(s.then)
            self.stmts(s.orelse)
            self.stmts(s.ensure)
            for r in s.rescues:
                self.stmts(r.body)

    def touch(self, e: Expr | None, line: int) -> None:
        """A node kind that is not recognised: every ivar, cvar, gvar and constant inside counts as written."""
        for x in expr_tree(e):
            if x.kind in ("ivar", "cvar", "gvar", "const"):
                self.write(str(x.value), line, "appears in an unrecognised node, counts as writing")

    # -- assignment --------------------------------------------------------------------------------------------------
    def assign(self, t: Expr | None, vk: frozenset, rhs: Expr | None, op: str, line: int) -> None:
        if t is None:
            return
        k = t.kind
        if k == "lvar" or (k == "call" and t.receiver is None and not t.args and t.block is None):
            n = str(t.value) if k == "lvar" else t.name
            if vk:
                self.bad(f"a handle is stored in the local {n} ({_desc(vk)})", line)
            self.loc[n] = self.loc.get(n, EMPTY) | vk
        elif k in ("ivar", "cvar", "gvar", "const"):
            n = str(t.value)
            if vk:
                self.bad(f"a handle is stored in {n} ({_desc(vk)})", line)
            elif not (op in ("=", "||=") and self.trusted_rhs(rhs)):
                self.write(n, line)
            elif k == "ivar":
                if not self.strict(rhs, 0):
                    self.write(loose(n), line, "not certainly the session's user:")
                elif rhs.kind not in ("nil", "false"):
                    self.write(certain(n), line)
        elif k == "array":
            for x in t.args:
                self.assign(x, vk, None, "=", line)
        elif k == "other" and t.value in ("splat", "hash_splat", "mlhs") and t.args:
            for x in t.args:
                self.assign(x, vk, None, "=", line)
        elif k == "call":
            setter = "[]=" if t.name == "[]" else t.name + "="
            fake = Expr("call", t.line, receiver=t.receiver, name=setter, args=list(t.args), kwargs=dict(t.kwargs),
                        safe_nav=t.safe_nav, dyn_keys=t.dyn_keys)
            self.call(fake, extra=[vk])
        else:
            self.use(vk, "a handle is assigned to an unrecognised target", line)
            self.bad("assignment to an unrecognised target", line) if _mentions_slot_or_handle(self, t) else None
            self.touch(t, line)

    # -- trusted lookup (round 6, E1 e) ---------------------------------------------------------------------------------
    def trusted_rhs(self, e: Expr | None) -> bool:
        if e is None:
            return False
        if _forbidden_rhs(e):
            return False
        if self._run is None:
            self._run = _Run(self.project, self.cls, 0, "", self.helpers or None)
            self._loc_exprs, self._opaque_locals, _ = _assignments(self.body)
            # names bound without a stored value: parameters (of blocks too) and `rescue => e`
            self._bound = {_pname(p) for p in getattr(self.u.obj, "params", ())}
            for st in walk_stmts(self.body):
                self._bound |= {str(r.var) for r in st.rescues if r.var}
                self._bound |= {_pname(p) for x in stmt_exprs(st) if x.block is not None for p in x.block.params}
        return self._trusted(e, 0)

    def _trusted(self, e: Expr, depth: int) -> bool:
        if depth > 6:
            return False
        r = self._run
        if e.kind in ("nil", "false"):
            return True
        if e.kind == "lvar":
            return self._trusted_local(str(e.value), depth)
        if e.kind == "other" and e.value == "assignment" and len(e.args) == 2:
            return e.args[0].kind == "lvar" and self._trusted(e.args[1], depth + 1)
        if e.kind != "call" or e.block is not None or e.block_pass is not None:
            return False
        n = e.name
        if n in ("&&", "and") and e.receiver is not None and len(e.args) == 1:
            left = e.receiver
            return (r._pure(left) or self._trusted(left, depth + 1)) and self._trusted(e.args[0], depth + 1)
        if n in _LOOKUP_METHODS and e.receiver is not None and e.receiver.kind == "const":
            r._client_key = ""
            return r._lookup_arg_pure(e) and r._keys_trusted(e, self._loc_exprs or {})
        return False

    def strict(self, e: Expr | None, depth: int) -> bool:
        """nil, or the user the session names (see session_user.py); `e` has passed `trusted_rhs`."""
        if e is None or depth > 6:
            return False
        if e.kind in ("nil", "false"):
            return True
        if e.kind == "lvar":
            return all(self.strict(x, depth + 1) for x in (self._loc_exprs or {}).get(str(e.value), [None]))
        if e.kind == "other" and e.value == "assignment":
            return self.strict(e.args[1], depth + 1)
        if e.kind == "call" and e.name in ("&&", "and") and len(e.args) == 1:
            return self.strict(e.args[0], depth + 1)
        if self._guards is None:
            self._guards = guarded_lookups(self.body)
        return session_lookup(self.project, e, self._guards)

    def _trusted_local(self, name: str, depth: int) -> bool:
        """Everything the method ever stores in the local is a trusted lookup, and nothing else binds the name."""
        if self._opaque_locals or name in self._bound:
            return False
        stored = (self._loc_exprs or {}).get(name)
        return bool(stored) and all(not _forbidden_rhs(x) and self._trusted(x, depth + 1) for x in stored)

    # -- expressions -------------------------------------------------------------------------------------------------
    def ev(self, e: Expr | None) -> frozenset:
        if e is None:
            return EMPTY
        k = e.kind
        if k in ("int", "float", "str", "sym", "true", "false", "nil", "regex", "range"):
            for x in e.args + e.parts:
                self.use(self.ev(x), "a handle inside a literal", e.line)
            return EMPTY
        if k == "self":
            return frozenset("F") if self.self_h else EMPTY
        if k == "lvar":
            return self.loc.get(str(e.value), EMPTY)
        if k in ("ivar", "cvar", "gvar"):
            self.s.reads.add(str(e.value))
            return EMPTY
        if k == "const":
            self.s.reads.add(str(e.value))
            h = _handle_const(self.project, str(e.value))
            return frozenset(h) if h else EMPTY
        if k in ("array", "hash", "interp"):
            for x in e.args + e.parts + kw_exprs(e):
                kk = self.ev(x)
                if kk:
                    self.bad(f"a handle is put into a container ({_desc(kk)})", e.line)
            return EMPTY
        if k == "lambda":
            if e.block is not None:
                self.block(e.block, EMPTY)
            return EMPTY
        if k == "call":
            return self.call(e)
        if k == "other":
            return self.other(e)
        return self.unknown(e)

    def other(self, e: Expr) -> frozenset:
        v = str(e.value)
        if v == "super":
            return self.do_super(e, [], {}, EMPTY, True)
        if "assign" in v and len(e.args) >= 2:
            vk = self.ev(e.args[1])
            self.assign(e.args[0], vk, e.args[1], "||=" if "or" in v else "=", e.line)
            return EMPTY
        if v in _TRANSPARENT:
            out = EMPTY
            for x in e.args:
                kk = self.ev(x)
                out |= kk
            if v == "conditional" and e.args:
                self.use(self.ev(e.args[0]), "handle used as a condition", e.line)
                return self.ev(e.args[1]) | self.ev(e.args[2]) if len(e.args) == 3 else out
            return out
        return self.unknown(e)

    def unknown(self, e: Expr) -> frozenset:
        """A node kind the walker does not know: it taints when a handle appears anywhere inside, and its slots count
        as written."""
        for x in [e.receiver, e.block_pass] + e.args + e.parts + kw_exprs(e):
            self.use(self.ev(x), f"a handle inside an unrecognised node ({e.kind}/{e.value})", e.line)
        if e.block is not None:
            self.block(e.block, EMPTY)
        self.touch(e, e.line)
        return EMPTY

    def block(self, b: Block, kinds: frozenset) -> frozenset:
        saved = self.ret
        self.ret = EMPTY
        for p in b.params:
            self.loc[_pname(p)] = self.loc.get(_pname(p), EMPTY) | kinds
        for n, d in b.defaults.items():
            self.assign(Expr("lvar", d.line, value=n), self.ev(d), d, "=", d.line)
        self.stmts(b.body)
        out, self.ret = self.ret, saved
        return out

    # -- calls ---------------------------------------------------------------------------------------------------------
    def call(self, e: Expr, extra=()) -> frozenset:
        name, recv, line = e.name, e.receiver, e.line
        args_e = list(e.args)
        bare = recv is None or recv.kind == "self"
        # method(:x).call(...) and the dispatch calls with a literal name are direct calls
        if (name in ("call", "()", "to_proc", "curry", "yield", "===") and recv is not None and recv.kind == "call"
                and recv.name in ("method", "public_method") and recv.args and _lit(recv.args[0]) and
                (recv.receiver is None or recv.receiver.kind == "self")):
            name, recv, bare = str(_lit(recv.args[0])), None, True
        # `response.set_cookie` writes a cookie: like `cookies[key] = v`, an identity or unreadable key is unsafe
        if name == "set_cookie" and recv is not None and recv.kind == "call" and recv.name == "response" \
                and recv.receiver is None and args_e:
            key = _lit(args_e[0])
            if key is None or auth_like(key) or key.lower() in SESSION_USER_KEYS:
                self.bad("response.set_cookie with an identity or unreadable key", line)
            else:
                self.write("cookies:" + key, line)
        rk = EMPTY if bare else self.ev(recv)
        if name in _DISPATCH and (bare or rk):
            lit = _lit(args_e[0]) if args_e else None
            if lit is None:
                self.bad(f"dispatch on a non-literal name ({name})", line)
                for a in args_e:
                    self.ev(a)
                if e.block is not None:
                    self.block(e.block, EMPTY)
                return EMPTY
            name, args_e = lit, args_e[1:]
        pos, kw, splat = [], {}, False
        for a in args_e:
            pos.append(self.ev(a))
            splat = splat or (a.kind == "other" and a.value in ("splat", "hash_splat"))
        keyk: frozenset = EMPTY                             # a handle used as a hash key is handed over too
        for k in e.dyn_keys:
            keyk = keyk | self.ev(k)
        for n, v in e.kwargs.items():
            kw[n] = self.ev(v)
            splat = splat or n.startswith("<")
        pos += list(extra)
        bp = self.ev(e.block_pass) if e.block_pass is not None else EMPTY
        argk: frozenset = bp | keyk
        for x in pos + list(kw.values()):
            argk = argk | x
        if name == "yield" and recv is None:
            self.s.yld |= argk
            return EMPTY
        # -- handle producers ------------------------------------------------------------------------------------
        if name == "env" and not bare and recv.kind == "const" and str(recv.value).lstrip(":") == "Rails" and not args_e \
                and e.block is None and not _defines(self.project, "env"):
            return EMPTY        # `Rails.env`: the name of the environment, not the request's env
        if name in _ATTR and not args_e and not e.kwargs and e.block is None and (bare or recv is not None):
            if name == "warden":
                self.s.reads.add("warden")
            return frozenset(_ATTR[name])
        if name == "reset_session" and bare and not args_e:
            return EMPTY
        if bare and name == "binding":
            self.bad("binding", line)
            return EMPTY
        if recv is not None and recv.kind == "const" and not bare:
            cn = str(recv.value).lstrip(":")
            if cn == "Thread" and name == "current":
                return frozenset("T")
            if name == "new" and cn.endswith("Request") and argk & frozenset("ER"):
                return frozenset("R")
        # -- string evals, instance variables, constants ----------------------------------------------------------
        if name in _STRING_EVALS and e.block is None:
            self.bad(f"string eval ({name})", line)
            return EMPTY
        if name in ("instance_variable_set", "instance_variable_get", "const_set", "const_get") and not rk:
            lit = _lit(args_e[0]) if args_e else None
            if lit is None:
                self.bad(f"{name} with a non-literal name", line)
            elif name.endswith("_set"):
                if len(pos) > 1 and pos[1]:
                    self.bad(f"a handle is stored with {name}", line)
                self.write(lit if lit.startswith("@") or name == "const_set" else "@" + lit, line)
            else:
                self.s.reads.add(lit)
            return EMPTY
        if self.u.mw and name in ("call", "()") and recv is not None and recv.kind in ("ivar", "lvar") \
                and "app" in str(recv.value).lower() and argk:
            self.cut = True
            return EMPTY
        # -- a handle receiver: only the safe reads and writes ----------------------------------------------------
        if rk:
            return self.handle_call(e, name, rk, args_e, pos, line)
        # -- project code, or code that cannot be read -------------------------------------------------------------
        return self.project_call(e, name, bare, recv, pos, kw, bp, splat, argk, line)

    def handle_call(self, e: Expr, name: str, rk: frozenset, args_e: list[Expr], pos: list, line: int) -> frozenset:
        d = _desc(rk)
        key = _lit(args_e[0]) if args_e else None
        if name in ("[]", "fetch", "key?", "has_key?") and key is not None and not (name == "fetch" and e.block):
            if any(pos[1:]):
                self.bad(f"a handle passed to {d}.{name}", line)
            self.read_key(rk, key)
            if rk <= frozenset("SCR"):
                return EMPTY
            if rk == frozenset("E") and key in ("rack.session", "warden"):
                return frozenset("S" if key == "rack.session" else "W")
            return rk
        if name in _READ_ONLY and not any(pos) and e.block is None:
            return EMPTY
        if rk <= frozenset("R") and name in _REQUEST_ATTRS and not args_e and e.block is None:
            return EMPTY
        if rk <= frozenset("C") and name in _JARS and not args_e and e.block is None:
            return rk
        if name == "[]=" and rk <= SESSION_LIKE and key is not None and len(pos) == 2 and not any(pos):
            if auth_like(key) or key.lower() in SESSION_USER_KEYS:
                self.bad(f"{d}[{key!r}] is an identity key", line)
            else:
                self.write(("session:" if "S" in rk else "cookies:") + key, line)
            return EMPTY
        if name == "delete" and rk <= frozenset("S") and key is not None and len(args_e) == 1 and e.block is None:
            return EMPTY
        if name == "[]=" and rk <= frozenset("E") and key in _INERT_ENV_KEYS and len(pos) == 2 and not any(pos):
            self.write("env:" + key, line)
            return EMPTY
        if rk <= frozenset("C") and name == "delete" and len(args_e) == 1 and not any(pos) and e.block is None \
                and e.block_pass is None:
            return EMPTY        # a cookie that is gone signs nobody in
        if rk <= frozenset("C") and name == "each" and not args_e and e.block is not None and _keys_only(e.block):
            self.block(e.block, EMPTY)
            return rk
        self.bad(f"{d}.{name} is not one of the safe uses of a handle", line)
        if e.block is not None:
            self.block(e.block, rk)
        return EMPTY

    def read_key(self, rk: frozenset, key: str) -> None:
        for c, pfx in (("S", "session:"), ("C", "cookies:"), ("E", "env:")):
            if c in rk:
                self.s.reads.add(pfx + key)
        if key == "warden" or "W" in rk:
            self.s.reads.add("warden")

    def resolve(self, e: Expr, name: str, bare: bool, recv: Expr | None) -> list[tuple[MethodIR, str | None, bool]]:
        eng, proj, out = self.eng, self.project, []
        seen: set[int] = set()

        def add(m: MethodIR | None, cls, sh: bool) -> None:
            if m is not None and id(m) not in seen:
                seen.add(id(m))
                out.append((m, cls, sh))

        for n in eng.alias_names(name):
            if bare:
                add(self.helpers.get(n), self.cls, self.self_h)
                if self.cls is not None:
                    add(proj.find_method(self.cls, n), self.cls, self.self_h)
                    for m in outside_methods(proj, self.cls, n):
                        add(m, self.cls, self.self_h)
                else:
                    for m in eng.idx.defs.get(n, []):
                        add(m, m.owner or None, self.self_h)
            elif recv is not None and recv.kind == "const":
                full = proj.resolve_const(str(recv.value).lstrip(":"), []) or None
                if full is not None and full in proj.classes:
                    if n == "new":
                        add(proj.find_method(full, "initialize"), full, False)
                    add(proj.find_method(full, n, singleton=True), full, False)
                    add(proj.find_method(full, n), full, False)
                    for m in outside_methods(proj, full, n):
                        add(m, full, False)
            else:
                skip = self._not_on(recv)
                for m in eng.idx.defs.get(n, []):
                    if id(m) not in skip:
                        add(m, m.owner or None, False)
                for m in value_methods(proj, n):
                    add(m, None, False)
            for m in eng.dyn.get(n, []):
                add(m, m.owner or self.cls, bare and self.self_h)
        return out

    def _not_on(self, recv: Expr | None) -> frozenset:
        """The methods (ids) that a call on `recv` cannot reach, because its class is certain: a literal, or `params`
        when it is Rails' own."""
        from languages.ruby.engine.proven import app_class_methods         # proven.py imports this module
        if recv is None or self.eng.idx.wild:
            return EMPTY
        if recv.kind not in _LITERAL_VALUES and not self._rails_session_options(recv) and not (
                recv.kind == "call" and recv.name == "params" and recv.receiver is None and not recv.args
                and not recv.kwargs and recv.block is None and "params" not in self.eng.idx.tricky
                and not _assigns(self.project, "params")
                and self.eng.attr(self.cls, "params") is None and not self.resolve(recv, "params", True, None)):
            return EMPTY
        return app_class_methods(self.project)

    def _rails_session_options(self, e: Expr) -> bool:
        """`Rails.application.config.session_options`: a Hash, unless the project assigns or defines one of the names."""
        for name in ("session_options", "config", "application"):
            if e.kind != "call" or e.name != name or e.args or e.kwargs or e.block is not None or e.receiver is None:
                return False
            e = e.receiver
        if e.kind != "const" or str(e.value).lstrip(":") != "Rails":
            return False
        if any(_defines(self.project, n) for n in ("session_options", "config", "application")):
            return False
        return not _assigns(self.project, "session_options")

    def bind(self, m: MethodIR, pos: list, kw: dict, bp: frozenset, splat: bool) -> tuple:
        every = EMPTY
        for x in pos + list(kw.values()):
            every |= x
        if splat:
            return tuple(every | bp for _ in m.params)
        out, i = [], 0
        pos_names = [p for p in m.params if not p.startswith(("*", "&")) and not p.endswith(":")]
        extra_kw = EMPTY
        names_kw = {p.rstrip(":") for p in m.params if p.endswith(":") and not p.startswith(("*", "&"))}
        for n, v in kw.items():
            if n not in names_kw:
                extra_kw |= v
        for p in m.params:
            if p.startswith("**"):
                out.append(extra_kw)
            elif p.startswith("*"):
                rest = EMPTY
                for x in pos[len(pos_names):]:
                    rest |= x
                out.append(rest)
            elif p.startswith("&"):
                out.append(bp)
            elif p.endswith(":"):
                out.append(kw.get(p.rstrip(":"), EMPTY))
            else:
                out.append(pos[i] if i < len(pos) else EMPTY)
                i += 1
        return tuple(out)

    def project_call(self, e, name, bare, recv, pos, kw, bp, splat, argk, line) -> frozenset:
        eng = self.eng
        # attribute readers and writers
        if bare:
            iv = eng.attr(self.cls, name)
            if iv is not None:
                if name.endswith("="):
                    if argk:
                        self.bad(f"a handle is stored in {iv}", line)
                    else:
                        self.write(iv, line)
                else:
                    self.s.reads.add(iv)
                return EMPTY
        if bare and name in IDENTITY_SETTERS:
            self.bad(f"identity setter {name}", line)
        cands = self.resolve(e, name, bare, recv)
        out = EMPTY
        yld = EMPTY
        for m, cls, sh in cands:
            pk = self.bind(m, pos, kw, bp, splat)
            u = eng.method_unit(m, cls, self.helpers, pk, sh, label=f"{m.owner + '#' if m.owner else ''}{m.name}")
            s = eng.need(u, self.key)
            self.merge(s, u.label, line)
            out |= s.ret
            yld |= s.yld
        if e.block is not None:
            blk_ret = self.block(e.block, yld if cands else EMPTY)
            if blk_ret:
                self.bad(f"a block returns a handle ({_desc(blk_ret)})", line)
        if not cands:
            if argk and not (bare and name == "valid_authenticity_token?"):      # Rails compares two tokens
                self.bad(f"a handle is passed to {name}, which is not project code ({_desc(argk)})", line)
            elif (bare and IDENTITY_FAMILY_RE.search(name) and name not in KNOWN_AUTHENTICATORS
                  and not AUTHENTICATE_SCOPE_RE.match(name)):
                self.bad(f"{name} is an unresolved identity-family call", line)
            if name == "super":
                return self.do_super(e, pos, kw, bp, False)
        return out

    def do_super(self, e: Expr, pos, kw, bp, zsuper: bool) -> frozenset:
        u = self.u
        if u.kind != "m" or self.cls is None:
            return EMPTY
        m: MethodIR = u.obj
        chain = getattr(self.helpers, "chain", {}).get(m.name, [])
        for i, h in enumerate(chain):
            if h is m and i > 0:
                tgt = chain[i - 1]
                pk = tuple(self.loc.get(_pname(p), EMPTY) for p in tgt.params) if zsuper else self.bind(tgt, pos, kw, bp, False)
                s = self.eng.need(self.eng.method_unit(tgt, self.cls, self.helpers, pk, u.self_h, label=f"super {m.name}"),
                                  self.key)
                self.merge(s, f"super {m.name}", e.line)
                return s.ret
        anc = self.project.ancestors(self.cls)
        start = anc.index(m.owner) + 1 if m.owner in anc else len(anc)
        for a in anc[start:]:
            info = self.project.classes.get(a)
            if info is not None and m.name in info.methods:
                tgt = info.methods[m.name]
                pk = tuple(self.loc.get(_pname(p), EMPTY) for p in tgt.params) if zsuper else self.bind(tgt, pos, kw, bp, False)
                s = self.eng.need(self.eng.method_unit(tgt, self.cls, self.helpers, pk, u.self_h, label=f"{a}#{m.name}"),
                                  self.key)
                self.merge(s, f"super {a}#{m.name}", e.line)
                return s.ret
        return EMPTY


def _defines(project: RubyProject, name: str) -> bool:
    """The project defines a method of this name, wherever it stands (`class << Rails` too)."""
    names = project.cache.get("defined_names")
    if names is None:
        from languages.ruby.engine.proven import _defined         # proven.py imports this module
        names = project.cache["defined_names"] = {n for n, _ in _defined(project)}
    return name in names or bool(value_methods(project, name))


def _assigns(project: RubyProject, name: str) -> bool:
    """`name` (or `@_name`) may be assigned anywhere in the project: `x.name = v`, `||=`, several targets at once,
    `for`, `rescue =>`, an assignment inside an expression, `instance_variable_set` or `name=` through `send`."""
    hit = project.cache.get(("assigns", name))
    if hit is None:
        hit = project.cache[("assigns", name)] = any(
            _assigned_by(st, name)
            for fir in project.files.values()
            for body in [fir.top,
                         *(default_stmts(m) + m.body for m in fir.top_methods),
                         *(c.body + c.concern_included for c in fir.classes),
                         *(default_stmts(m) + m.body for c in fir.classes for m in c.methods + c.concern_class_methods)]
            for st in walk_stmts(body))
    return hit


def _assigned_by(st: Stmt, name: str) -> bool:
    def writes(t: Expr | None) -> bool:
        if t is None:
            return False
        if t.kind == "array" or t.kind == "other" and t.value in ("rest_assignment", "left_assignment_list",
                                                                 "destructured_left_assignment"):
            return any(map(writes, t.args))
        return t.kind == "call" and t.name in (name, name + "=") or t.kind == "ivar" and t.value == "@_" + name

    if writes(st.target) or any(r.var is not None and (r.var == "@_" + name or r.var.endswith("." + name))
                                for r in st.rescues):
        return True
    for x in stmt_exprs(st):
        if x.kind == "other" and x.value in ("assignment", "operator_assignment") and x.args and writes(x.args[0]):
            return True
        if x.kind == "call":
            called, args = x.name, x.args
            if called in ("send", "__send__", "public_send") and args and args[0].kind in ("sym", "str"):
                called, args = str(args[0].value), args[1:]
            if called == name + "=" or (called == "instance_variable_set" and args
                                        and str(args[0].value) == "@_" + name):
                return True
    return False


_RHS_BAD_CALLS = {"||", "or", "first", "last", "take", "new", "create", "create!", "build", "find_or_create_by",
                  "find_or_initialize_by", "params", "headers", "rescue"}


def _forbidden_rhs(e: Expr) -> bool:
    """The right side of a slot write may not hold a fallback, `params`, `headers`, a plain cookie, `.first`, `.new`,
    `.create`, a ternary or a rescue value anywhere."""
    for x in expr_tree(e):
        if x.kind == "call":
            if x.name in _RHS_BAD_CALLS:
                return True
            if x.name == "[]" and x.receiver is not None and x.receiver.kind == "call" and x.receiver.name == "cookies":
                return True
        elif x.kind == "other" and ("conditional" in str(x.value) or "rescue" in str(x.value)):
            return True
    return False


def _keys_only(b: Block) -> bool:
    """`cookies.each do |key, _value|`: the block takes the names and does not touch the values, which are the cookies
    themselves (`value.replace(...)` would change one)."""
    if len(b.params) != 2 or b.defaults or any(not p or p[0] in "*&" or p.endswith(":") for p in b.params):
        return False
    return not any(x.kind in ("lvar", "call") and b.params[1] in (x.value, x.name)
                   for st in walk_stmts(b.body) for x in stmt_exprs(st))


def _mentions_slot_or_handle(w: _Walker, t: Expr) -> bool:
    return any(x.kind in ("ivar", "cvar", "gvar", "const") or (x.kind == "call" and x.name in _ATTR) for x in expr_tree(t))


def _desc(kinds: frozenset) -> str:
    return "/".join(sorted(_ATTR_DESC.get(k, k) for k in kinds))


# -- public API ------------------------------------------------------------------------------------------------------
def engine(project: RubyProject) -> _Engine:
    eng = project.cache.get("identity_engine")
    if eng is None:
        eng = _Engine(project)
        project.cache["identity_engine"] = eng
    return eng


def slot_hit(project: RubyProject, name: str, slots: frozenset) -> bool:
    if name in slots or name in IDENTITY_IVARS or name.startswith("@current_") or name in engine(project).ivars:
        return True
    pfx = name.split(":", 1)[0] + ":*" if ":" in name else None
    return pfx in slots if pfx else False


class Running:
    """What the code that ran so far may have done: a universal taint (an unsafe use of a handle), and the identity
    slot candidates it wrote. A check is tainted by the first, or by a write to a slot the check reads."""

    def __init__(self, project: RubyProject):
        self.project = project
        self.univ: str | None = None
        self.writes: dict[str, str] = {}

    def add(self, s: Summary | None, label: str) -> None:
        if s is None:
            return
        if s.univ and self.univ is None:
            self.univ = f"{label}: {s.univ}"
        for n, r in s.writes.items():
            self.writes.setdefault(n, f"{label}: {r}")

    def copy(self) -> "Running":
        r = Running(self.project)
        r.univ, r.writes = self.univ, dict(self.writes)
        return r

    def add_reason(self, label: str, why: str | None) -> None:
        if why and self.univ is None:
            self.univ = f"{label}: {why}"

    def add_warden(self, label: str, why: str | None) -> None:
        if why:
            self.writes.setdefault("warden", f"{label}: {why}")

    def why(self, slots: frozenset) -> str | None:
        if self.univ:
            return self.univ
        for n, r in self.writes.items():
            if slot_hit(self.project, n, slots):
                return r
        return None

    def __bool__(self) -> bool:      # "anything at all may have been set" (used by callers that only need a flag)
        return bool(self.univ or self.writes)


def slots_of(project: RubyProject, *sums: Summary | None, names=()) -> frozenset:
    eng = engine(project)
    out = set(eng.global_slots())
    for s in sums:
        if s is not None:
            out |= s.reads
    if any(n in KNOWN_AUTHENTICATORS or AUTHENTICATE_SCOPE_RE.match(n) for n in names):
        out.add("warden")
    return frozenset(out)


def _combine(sums: list[Summary]) -> Summary:
    out = Summary()
    for x in sums:
        out.univ = out.univ or x.univ
        for n, r in x.writes.items():
            out.writes.setdefault(n, r)
        out.reads |= x.reads
        out.ret |= x.ret
        out.yld |= x.yld
    return out


def method_summary(project: RubyProject, cls: str | None, name: str, helpers: dict | None = None) -> Summary | None:
    """The summary of callback `name` (None when it has no readable source: only an identity-family name taints).
    An `alias` / `alias_method` name stands for every method it may point to."""
    eng = engine(project)
    found: list[MethodIR] = []
    for n in eng.alias_names(name):
        m = project.find_method(cls, n) if cls else None
        if m is None:
            m = (helpers or {}).get(n)
        for m in [m, *(outside_methods(project, cls, n) if cls else ())]:
            if m is not None and not any(m is x for x in found):
                found.append(m)
    for m in eng.dyn.get(name, []):
        found.append(m)
    if not found:
        if name in KNOWN_AUTHENTICATORS or AUTHENTICATE_SCOPE_RE.match(name):
            return None
        if IDENTITY_FAMILY_RE.search(name):
            s = Summary()
            s.univ = f"{name} is an unresolved identity-family callback"
            return s
        return None
    return _combine([eng.summary(eng.method_unit(m, cls, helpers, (), True, label=name)) for m in found])


def block_summary(project: RubyProject, cls: str | None, b: Block, helpers: dict | None = None,
                  handle_params: bool = False, label: str = "block") -> Summary:
    eng = engine(project)
    pk = tuple(frozenset("F") if handle_params else EMPTY for _ in b.params)
    return eng.summary(eng.block_unit(b, cls, helpers, pk, True, label))


def stmts_summary(project: RubyProject, cls: str | None, stmts: list[Stmt], helpers: dict | None = None,
                  label: str = "code") -> Summary:
    eng = engine(project)
    return eng.summary(eng.stmts_unit(stmts, cls, helpers, True, label))


def guard_defaults_summary(project: RubyProject, cls: str | None, stmts: list[Stmt], helpers: dict | None = None,
                           label: str = "inline guard") -> Summary:
    """The defaults of the methods and blocks a guard statement reaches (the guard itself is judged by deny.py)."""
    eng = engine(project)
    return eng.summary(eng.stmts_unit(stmts, cls, helpers, True, label, kind="ds"))


def exprs_summary(project: RubyProject, cls: str | None, exprs: list[Expr], helpers: dict | None = None,
                  label: str = "options") -> Summary:
    return stmts_summary(project, cls, [Stmt("expr", x.line, expr=x) for x in exprs], helpers, label)


def owner_summary(project: RubyProject, cls: str | None, owner, helpers: dict | None = None, label: str = "code",
                  handle_params: bool = False) -> Summary:
    """A method or block: its defaults (they run before the body) and its body."""
    eng = engine(project)
    if isinstance(owner, MethodIR):
        return eng.summary(eng.method_unit(owner, owner.owner or cls, helpers, (), True, label=label))
    return block_summary(project, cls, owner, helpers, handle_params, label)


def defaults_summary(project: RubyProject, cls: str | None, owner, helpers: dict | None = None,
                     label: str = "check") -> Summary:
    """Only the parameter defaults of a check and of what it calls (the check's own code is judged by deny.py)."""
    eng = engine(project)
    hk = tuple(sorted(id(x) for x in (helpers or {}).values()))
    if isinstance(owner, MethodIR):
        u = _Unit(("dm", id(owner), cls, hk), "dm", owner, cls, helpers or {}, (), True, label)
        eng.keep.append(owner)
    else:
        m = MethodIR("", label, False, list(owner.params), owner.body, "", owner.line, owner.end_line, "public", False,
                     dict(owner.defaults))
        eng.keep.append(m)
        u = _Unit(("dm", id(m), cls, hk), "dm", m, cls, helpers or {}, (), True, label)
    return eng.summary(u)


# -- compatibility: a reason string against the global slots (used by tests and the one-shot callers) ---------------
def _why(project: RubyProject, s: Summary, who: str, extra: frozenset | None = None) -> str | None:
    r = Running(project)
    r.add(s, who)
    return r.why(slots_of(project) if extra is None else extra)


def stmts_taint(project: RubyProject, cls: str | None, stmts: list[Stmt], who: str,
                helpers: dict[str, MethodIR] | None = None, follow: bool = True) -> str | None:
    return _why(project, stmts_summary(project, cls, stmts, helpers, who), who)


def owner_taint(project: RubyProject, cls: str | None, owner, who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    return _why(project, owner_summary(project, cls, owner, helpers, who), who)


def method_taint(project: RubyProject, cls: str, name: str, helpers: dict[str, MethodIR] | None = None) -> str | None:
    s = method_summary(project, cls, name, helpers)
    return None if s is None else _why(project, s, name)


def check_taint(project: RubyProject, cls: str | None, owner, who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    return _why(project, defaults_summary(project, cls, owner, helpers, who), who)


def guard_taint(project: RubyProject, cls: str | None, stmts: list[Stmt], who: str,
                helpers: dict[str, MethodIR] | None = None) -> str | None:
    return _why(project, stmts_summary(project, cls, stmts, helpers, who), who)
