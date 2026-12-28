"""Per-method taint walk (intra-procedural).

`analyze_method` walks one method's statements in order, keeping the taint of every local and
field, and reports the sinks a tainted value reaches. `on_call` is the plug for method summaries:
a call it resolves takes its outcome, every other call follows the library tables or passes its
receiver and arguments through. A value the walk cannot follow is never dropped: it keeps its
taint and is marked `via_unknown`."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Callable

from checks.javaengine import taint_tables
from checks.javaengine.ir import FileIR, Method, TypeDecl, iter_types
from checks.javaengine.jtypes import TypeEnv
from checks.javaengine.taint_tables import ALL, RECV, Sink

METHOD_STEPS = 200_000     # IR nodes per method walk
LOOP_PASSES_MAX = 64       # a loop still changing after this many passes cuts the method
SCC_ROUNDS = 24            # used by the solver
SOLVE_SECONDS = 120.0      # used by the solver
MAX_HOPS = 20
MAX_ORIGINS = 32

_UNRESOLVED = " (unresolved)"
_REFLECTION = " (reflection)"
_UNKNOWN_RECEIVER = " (unknown receiver)"
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_ASSIGNED = re.compile(r"(?:\bthis\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?:\[[^\]]*\]\s*)*"
                       r"(?:\+|-|\*|/|%|\||&|\^|<<|>>>?)?=(?!=)")
# Calls that store an argument in their receiver (`list.add(q)`, `dto.setName(q)`).
_MUTATOR = re.compile(r"(?:add|put|push|offer|append|insert|merge|replace|compute|write|load|set)"
                      r"(?:[A-Z]\w*)?\Z")
_READS = frozenset({"read", "readFully", "readNBytes", "transferTo", "getChars"})
_NOT_MUTATED = frozenset({"java.lang.String", "java.sql.PreparedStatement", "java.sql.CallableStatement"})
_CONTAINER_TYPES = frozenset({"java.io.InputStream", "java.io.OutputStream"})
_NO_TAINT_OPS = frozenset({"==", "!=", "<", ">", "<=", ">=", "&&", "||"})
_PRIMITIVES = frozenset({"boolean", "byte", "char", "short", "int", "long", "float", "double", "void"})
_NUMBERS = frozenset({"boolean", "byte", "short", "int", "long", "float", "double"} | {
    "java.lang." + n for n in ("Boolean", "Byte", "Short", "Integer", "Long", "Float", "Double")})
_LIBRARY_ENUMS = frozenset({"java.util.concurrent.TimeUnit", "java.math.RoundingMode",
                            "java.nio.file.StandardOpenOption", "java.time.DayOfWeek", "java.time.Month"})
# Types a callee can fill: an unresolved call may write into an argument of one of these.
_COLLECTIONS = frozenset(
    "Collection List Set Map Queue Deque SortedSet SortedMap NavigableSet NavigableMap ArrayList LinkedList"
    " HashSet LinkedHashSet TreeSet HashMap LinkedHashMap TreeMap Hashtable Properties Vector Stack ArrayDeque"
    " PriorityQueue EnumSet EnumMap IdentityHashMap WeakHashMap".split())
_CONCURRENT = frozenset(
    "ConcurrentMap ConcurrentHashMap ConcurrentSkipListMap ConcurrentSkipListSet CopyOnWriteArrayList"
    " CopyOnWriteArraySet ConcurrentLinkedQueue ConcurrentLinkedDeque BlockingQueue BlockingDeque"
    " LinkedBlockingQueue LinkedBlockingDeque ArrayBlockingQueue".split())
_MUTABLE = frozenset({"java.lang.StringBuilder", "java.lang.StringBuffer"}
                     | {"java.util." + n for n in _COLLECTIONS}
                     | {"java.util.concurrent." + n for n in _CONCURRENT})
# `new PrintWriter(sw)`: what is printed to the writer ends up in `sw`.
_WRAPPERS = frozenset({"PrintWriter", "PrintStream", "BufferedWriter", "OutputStreamWriter", "BufferedOutputStream",
                       "DataOutputStream", "ObjectOutputStream"})
_WRITES = re.compile(r"(?:print|printf|println|format|write|append)(?:[A-Z]\w*)?\Z")
_SEVERITY = {"low": 0, "medium": 1, "high": 2}
_SHELLS = frozenset({"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell", "pwsh",
                     "powershell.exe"})
_SHELL_FLAGS = frozenset({"-c", "/c", "-command"})
# Calls a path definition may end with for a `startsWith` guard to count: method -> receiver type.
_NORMALIZERS = {"normalize": "java.nio.file.Path", "toRealPath": "java.nio.file.Path",
                "getCanonicalFile": "java.io.File", "getCanonicalPath": "java.io.File"}


def _sink_rows(rows, key) -> dict[str, list[Sink]]:
    out: dict[str, list[Sink]] = {}
    for row in rows:
        out.setdefault(key(row), []).append(row)
    return out


# Sinks by name alone, for calls whose receiver type cannot be told.
_SINKS_BY_NAME = _sink_rows((r for r in taint_tables.SINKS if not r.ctor), lambda r: r.method)
_CTOR_SINKS = _sink_rows((r for r in taint_tables.SINKS if r.ctor), lambda r: r.type.rsplit(".", 1)[-1])
_SINK_CALL = re.compile(r"\.\s*(" + "|".join(sorted(_SINKS_BY_NAME)) + r")\s*\(")
_SINK_NEW = re.compile(r"\bnew\s+(?:[\w$]+\s*\.\s*)*(" + "|".join(sorted(_CTOR_SINKS)) + r")\s*(?:<[^()]*>\s*)?\(")


@dataclass(frozen=True)
class Origin:
    kind: str      # "request" (or another source kind), "param" or "field" (symbolic)
    label: str
    file: str
    line: int


@dataclass(frozen=True)
class Hop:
    file: str
    line: int
    text: str


def _origin_key(o: Origin) -> tuple:
    return (o.file, o.line, o.kind, o.label)


def _hops_key(hops: tuple[Hop, ...]) -> tuple:
    return (len(hops), tuple((h.file, h.line, h.text) for h in hops))


@dataclass(frozen=True)
class Taint:
    origins: frozenset[Origin]
    cleansed: frozenset[str] = frozenset()
    via_unknown: bool = False
    truncated: bool = False
    hops: tuple[Hop, ...] = ()
    normal: bool = False     # held by a variable whose definition normalizes the path

    @staticmethod
    def merge(a: "Taint | None", b: "Taint | None") -> "Taint | None":
        if a is None:
            return b
        if b is None or a is b:
            return a
        origins = a.origins | b.origins
        truncated = a.truncated or b.truncated
        if len(origins) > MAX_ORIGINS:
            origins = frozenset(sorted(origins, key=_origin_key)[:MAX_ORIGINS])
            truncated = True
        return Taint(origins, a.cleansed & b.cleansed, a.via_unknown or b.via_unknown, truncated,
                     min(a.hops, b.hops, key=_hops_key), a.normal and b.normal)

    def clean_for(self, cls: str) -> bool:
        return cls in self.cleansed

    def hop(self, file: str, line: int, text: str) -> "Taint":
        new = Hop(file, line, text)
        if new in self.hops:
            return self
        if len(self.hops) < MAX_HOPS:
            return replace(self, hops=(*self.hops, new))
        if text.endswith((_UNRESOLVED, _REFLECTION, _UNKNOWN_RECEIVER)):   # the review reason must survive the cap
            return replace(self, hops=(*self.hops[:-1], new))
        return self


@dataclass(frozen=True)
class SinkHit:
    sink: Sink
    taint: Taint
    file: str
    line: int
    method_key: str


@dataclass
class CallOutcome:
    ret: Taint | None
    recv: Taint | None
    sink_hits: list[SinkHit]
    resolved: bool
    # The taint each argument object carries after the call; a None entry means unchanged.
    args_after: tuple[Taint | None, ...] | None = None


@dataclass
class MethodFacts:
    ret: Taint | None
    sink_hits: list[SinkHit]
    field_writes: dict[str, Taint]
    cut: str = ""
    # What each parameter holds when the method ends (parameters with a clean value are left out).
    params_after: dict[str, Taint] = field(default_factory=dict)


class _Cut(Exception):
    pass


def _join(*values: Taint | None) -> Taint | None:
    out = None
    for v in values:
        out = Taint.merge(out, v)
    return out


# Sink method names too common on ordinary objects (maps, lists, HTTP verbs, factories) to match by
# name alone when the receiver type is unknown: `params.get(q)` is not an HTTP request.
_NAME_MATCH_SKIP = frozenset({"get", "put", "post", "delete", "patch", "head", "options", "of", "create",
                              "uri", "url", "target", "copy", "move", "list", "lines", "walk", "write"})


def _unknown_taint(t: Taint | None) -> Taint | None:
    return None if t is None else replace(t, via_unknown=True)


def _merge_state(*states: dict) -> dict:
    out: dict[str, Taint] = {}
    for state in states:
        for k, v in state.items():
            out[k] = Taint.merge(out.get(k), v)
    return out


def _shape(state: dict) -> dict:
    """What a loop must stop changing (hop trails do not count)."""
    return {k: (v.origins, v.cleansed, v.via_unknown, v.truncated, v.normal) for k, v in state.items()}


def _marked(value: Taint | None, normal: bool) -> Taint | None:
    return value if value is None or value.normal == normal else replace(value, normal=normal)


def _uncast(e: dict | None) -> dict | None:
    while isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    return e


def _leaves(stmts: list | None) -> bool:
    """Whether a block always ends in `throw`, `return` or `continue`, with no `break` out of it."""
    last = stmts[-1] if stmts else None
    while isinstance(last, dict) and last.get("k") == "block":
        body = last.get("body") or []
        last = body[-1] if body else None
    if not isinstance(last, dict) or last.get("k") not in ("throw", "return", "continue"):
        return False
    stack: list = [stmts]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") in ("break", "yield"):
                return False
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
    return True


def _dotted(e: dict | None) -> str:
    """The type written as a name or field chain (`java.io.File::new`)."""
    parts = []
    while isinstance(e, dict):
        parts.append(e.get("name") or e.get("id") or "")
        e = e.get("obj")
    return ".".join(reversed(parts))


def _wrapped(e: dict | None) -> dict | None:
    """What `new PrintWriter(new BufferedWriter(x))` writes into (`x`), else None."""
    inner = None
    while isinstance(e, dict) and e.get("k") == "new" and e.get("args"):
        if (e.get("type") or "").partition("<")[0].rsplit(".", 1)[-1] not in _WRAPPERS:
            break
        e = inner = e["args"][0]
    return inner


def _asks_for_request(f: FileIR) -> bool:
    """Whether the file makes a distinctive request source call other than `getInputStream`."""
    wanted = taint_tables.UNKNOWN_RECEIVER_SOURCES - {"getInputStream"}
    stack: list = [m.body for t in iter_types(f) for m in t.methods]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") in ("call", "mref") and node.get("name") in wanted:
                return True
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
    return False


def _method_names(index) -> frozenset:
    """(name, arity) of every in-repo method, cached on the index."""
    found = getattr(index, "_taint_method_names", None)
    if found is None:
        found = frozenset((m.name, len(m.params)) for f in index._qualified.values() for m in f.methods
                          if m.synthetic != "lambda")
        index._taint_method_names = found
    return found


class _Walk:
    def __init__(self, env: TypeEnv, f: FileIR, t: TypeDecl, m: Method, seeds, fields, on_call,
                 tainted_field=None) -> None:
        self.tainted_field = tainted_field or (lambda key: True)
        self.elements: dict[str, list] = {}      # variable -> the elements of its array or list
        self.env, self.f, self.t, self.m = env, f, t, m
        self.index = env.index
        self.fields, self.on_call = fields, on_call
        self.steps = 0
        self.state: dict[str, Taint] = {k: v for k, v in seeds.items() if v is not None}
        self.scopes: list[dict] = [{p.name: None for p in m.params}]
        for name in seeds:
            self.scopes[0].setdefault(name, None)
        self.ret: list[Taint | None] = [None]      # one slot per lambda/method being walked
        self.yields: list[Taint | None] = []
        self.exits: list[list[dict]] = []          # states at `break`/`continue`, per loop or switch
        self.tries: list[dict] = []                # every value assigned inside a `try`
        self.hits: dict[tuple, SinkHit] = {}
        self.field_writes: dict[str, Taint] = {}
        self.lambdas: dict[str, list[dict]] = {}   # variable -> lambdas/method refs it may hold
        self.walking: set[int] = set()
        self.lib_calls: set[int] = set()
        self.lib_vars: set[str] = set()
        self.throws: list[list] = []               # thrown values, one list per enclosing `try` body
        self.new_args: list | None = None          # arguments of every `new` inside a `throw`
        self.wraps: dict[str, str] = {}            # writer variable -> the variable it writes into
        self.cut = ""

    # -- basics --------------------------------------------------------

    def step(self) -> None:
        self.steps += 1
        if self.steps > METHOD_STEPS:
            raise _Cut("steps")

    def declared(self, name: str) -> bool:
        return any(name in scope for scope in self.scopes)

    def push(self) -> None:
        self.scopes.append({})
        self.env.push()

    def pop(self) -> None:
        for name, shadowed in self.scopes.pop().items():
            if shadowed is None:
                self.state.pop(name, None)
            else:
                self.state[name] = shadowed
        self.env.pop()

    def declare(self, name: str, type_text: str, value: Taint | None, init: dict | None = None) -> None:
        value = _marked(value, self.normalizes(init))
        self.keep_elements(name, init)
        self.env.declare(name, type_text or "", init=init)
        scope = self.scopes[-1]
        if name not in scope:
            scope[name] = self.state.get(name)
        self.set(name, value)

    def set(self, key: str, value: Taint | None) -> None:
        if value is None:
            self.state.pop(key, None)
            return
        self.state[key] = value
        for frame in self.tries:
            frame[key] = Taint.merge(frame.get(key), value)

    def field_key(self, name: str, owner: TypeDecl | None = None) -> str | None:
        found = self.index._find_field(owner or self.t, name)
        return f"{found[1].qualified}#{name}" if found is not None else None

    def read_field(self, key: str) -> Taint | None:
        return _join(self.state.get("#" + key), self.fields(key))

    def write_field(self, key: str, value: Taint | None) -> None:
        """Weak update: a field is shared, so a later write never cleans it."""
        if value is None:
            return
        self.field_writes[key] = Taint.merge(self.field_writes.get(key), value)
        self.set("#" + key, Taint.merge(self.state.get("#" + key), value))

    def read_name(self, name: str) -> Taint | None:
        if self.declared(name):
            return self.state.get(name)
        key = self.field_key(name)
        return self.read_field(key) if key else self.state.get(name)

    def repo_type(self, type_q: str | None) -> TypeDecl | None:
        return self.index._qualified.get(type_q) if type_q else None

    def lib_type(self, type_q: str | None) -> bool:
        """A type proven to be a library type."""
        if not type_q:
            return False
        if type_q.endswith("]") or type_q in _PRIMITIVES:
            return True
        return "." in type_q and type_q not in self.index._qualified

    def libish(self, e: dict | None) -> bool:
        """A value of unknown type that came out of library code."""
        while isinstance(e, dict):
            k = e.get("k")
            if k in ("lit", "bin"):
                return True
            if k == "call":
                return id(e) in self.lib_calls
            if k == "name":
                return e.get("id") in self.lib_vars
            if k not in ("index", "cast"):
                return False
            e = e.get("obj") or e.get("e")
        return False

    def hold(self, name: str, value: dict | None) -> None:
        """Remember what a variable holds: a lambda or method reference, or a wrapping writer."""
        if not isinstance(value, dict):
            return
        k = value.get("k")
        if k in ("lambda", "mref"):
            held = self.lambdas.setdefault(name, [])
            if all(x is not value for x in held):
                held.append(value)
        else:
            inner = _wrapped(value)
            if inner is not None and inner.get("k") == "name":
                self.wraps[name] = inner.get("id") or ""

    def note_lib(self, name: str, source: dict | None) -> None:
        if self.libish(source):
            self.lib_vars.add(name)
        else:
            self.lib_vars.discard(name)

    # -- statements ----------------------------------------------------

    def block(self, stmts: list | None) -> None:
        self.push()
        try:
            for s in stmts or []:
                self.stmt(s)
        finally:
            self.pop()

    def branch(self, start: dict, run: Callable[[], object]) -> dict:
        self.state = dict(start)
        run()
        return self.state

    def stmt(self, s: dict) -> None:
        self.step()
        k = s.get("k")
        line = s.get("line", 0)
        if k == "local":
            init, name = s.get("init"), s["name"]
            value = self.eval(init)
            if value is not None:
                value = value.hop(self.f.path, line, f"assigned to {name}")
            self.note_lib(name, init)
            self.declare(name, s.get("type"), value, init)
            self.hold(name, init)
        elif k == "expr":
            e = s.get("e")
            if isinstance(e, dict) and e.get("k") == "unknown":
                self.opaque_stmt(e, line)
            else:
                self.eval(e)
        elif k == "return":
            self.ret[-1] = Taint.merge(self.ret[-1], self.eval(s.get("e")))
        elif k == "yield":
            value = self.eval(s.get("e"))
            if self.yields:
                self.yields[-1] = Taint.merge(self.yields[-1], value)
        elif k == "throw":
            outer, self.new_args = self.new_args, []
            value = _join(self.eval(s.get("e")), *self.new_args)
            self.new_args = outer
            for frame in self.throws:
                frame.append(value)
        elif k == "assert":
            self.eval(s.get("c"))
            self.eval(s.get("msg"))
        elif k == "if":
            self.if_(s)
        elif k in ("while", "do", "for", "foreach"):
            self.loop(s)
        elif k == "switch":
            self.switch(s)
        elif k == "try":
            self.try_(s)
        elif k in ("block", "labeled"):
            self.block(s.get("body"))
        elif k == "sync":
            self.eval(s.get("lock"))
            self.block(s.get("body"))
        elif k in ("break", "continue"):
            # A labelled jump may leave any enclosing loop, so every one gets the state.
            for frame in self.exits:
                frame.append(dict(self.state))
        elif k == "local_class":
            self.inner_class(s.get("type"))
        elif k == "unknown":
            self.opaque_stmt(s, line)

    def if_(self, s: dict) -> None:
        cond = s.get("c")
        self.eval(cond)
        negated = isinstance(cond, dict) and cond.get("k") == "unary" and cond.get("op") == "!"
        guard = self.guard(cond.get("e") if negated else cond)
        start = dict(self.state)
        passed = start if guard is None else {**start, guard[0]: guard[1]}    # where `startsWith` held
        then = self.branch(start if negated else passed, lambda: self.block(s.get("then")))
        other = self.branch(passed if negated else start, lambda: self.block(s.get("else")))
        if guard is not None and negated and _leaves(s.get("then")):
            self.state = other
        else:
            self.state = _merge_state(then, other)

    # -- the path guard --------------------------------------------------

    def normalizes(self, e: dict | None) -> bool:
        """`e` ends with a call that resolves `..`: `normalize()`, `toRealPath()`, `getCanonical*()`."""
        e = _uncast(e)
        if not isinstance(e, dict) or e.get("k") != "call" or e.get("obj") is None:
            return False
        want = _NORMALIZERS.get(e.get("name") or "")
        if want is None or (e["name"] != "toRealPath" and e.get("args")):
            return False
        return self.env.type_of(e["obj"]) == want

    def guard(self, c: dict | None) -> tuple[str, Taint] | None:
        """For `p.startsWith(base)` on a normalized local `p`, or `f.getCanonicalPath().startsWith(base)`
        on a local File `f`: the variable and what it holds where the check passed."""
        if not isinstance(c, dict) or c.get("k") != "call" or c.get("name") != "startsWith":
            return None
        args, obj = c.get("args") or [], c.get("obj")
        if len(args) != 1 or not isinstance(obj, dict):
            return None
        canonical = (obj.get("k") == "call" and obj.get("name") == "getCanonicalPath" and not obj.get("args")
                     and isinstance(obj.get("obj"), dict))
        if canonical:
            obj = obj["obj"]
        if obj.get("k") != "name" or not self.declared(obj.get("id") or ""):
            return None
        name = obj["id"]
        value = self.state.get(name)
        if value is None:
            return None
        if canonical:
            if self.env.type_of(obj) != "java.io.File":
                return None
        elif not value.normal or self.env.type_of(obj) not in ("java.nio.file.Path", "java.lang.String"):
            return None
        if args[0].get("k") == "lit" and not args[0].get("v"):
            return None
        base = self.eval(args[0])
        if base is not None and not base.clean_for("path"):
            # A base that may be request input proves nothing. A parameter counts as one.
            if base.via_unknown or base.truncated or any(
                    o.kind != "field" or self.tainted_field(o.label) for o in base.origins):
                return None
        return name, replace(value, cleansed=value.cleansed | {"path"})

    # -- command severity ----------------------------------------------

    def keep_elements(self, name: str, init: dict | None) -> None:
        items = self.items_of(init)
        if items is None:
            self.elements.pop(name, None)
        else:
            self.elements[name] = items

    def items_of(self, e: dict | None) -> list | None:
        """The elements of an array or list expression, when they can be read."""
        e = _uncast(e)
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k in ("array", "newarray"):
            return e.get("items")
        if k == "name":
            return self.elements.get(e.get("id") or "")
        if (k == "call" and e.get("name") in ("of", "asList") and e.get("obj") is not None
                and self.env.type_of(e["obj"]) in ("java.util.List", "java.util.Arrays")):
            return e.get("args")
        if k == "new" and (self.env.type_of(e) or "").endswith(".CommandLine"):
            return list(e.get("args") or [])[:1]
        if k == "call" and e.get("name") in ("addArgument", "addArguments"):
            before = self.items_of(e.get("obj"))
            return None if before is None else before + list(e.get("args") or [])[:1]
        return None

    def constant(self, e: dict) -> str | None:
        """A string literal, or a final field initialised with one."""
        if e.get("k") == "name" and not self.declared(e.get("id") or ""):
            found = self.index._find_field(self.t, e.get("id") or "")
            if found is not None and "final" in found[0].modifiers:
                e = found[0].init or {}
        return e.get("v") if e.get("k") == "lit" and e.get("t") == "str" else None

    def shell_severity(self, items: list | None) -> str:
        """High for a shell told to run a string, else medium."""
        if not items:
            return "medium"
        words = [(self.constant(x) or "").lower() for x in items]
        return "high" if words[0] in _SHELLS and _SHELL_FLAGS.intersection(words[1:]) else "medium"

    def command_severity(self, sink: Sink, e: dict) -> str:
        exprs = e.get("args") or []
        if sink.method == "parse" or not exprs:
            return sink.severity
        first = self.env.type_of(exprs[0])
        if sink.method in ("addArgument", "addArguments"):
            return self.shell_severity(self.items_of(e))
        if sink.method == "exec":
            if (first or "").endswith("]") or exprs[0].get("k") in ("array", "newarray"):
                return self.shell_severity(self.items_of(exprs[0]))
            return sink.severity
        if sink.type.endswith(".ProcessBuilder"):
            if len(exprs) == 1:
                if sink.ctor and first == "java.lang.String":
                    return "high"
                items = self.items_of(exprs[0])
                return self.shell_severity(exprs if items is None else items)
            return self.shell_severity(exprs)
        return sink.severity

    def loop(self, s: dict) -> None:
        k = s["k"]
        self.push()
        self.exits.append([])
        try:
            for init in s.get("init") or []:
                self.stmt(init)
            element = None
            if k == "foreach":
                iterable = s.get("iter")
                element = self.eval(iterable)
                type_text = s.get("type") or ""
                if type_text == "var":
                    type_text = self.env.element_type(self.env.type_of(iterable)) or ""
                self.note_lib(s["name"], iterable)
                if element is not None:
                    element = element.hop(self.f.path, s.get("line", 0), f"assigned to {s['name']}")
            if k == "do":
                self.block(s.get("body"))
            for _ in range(LOOP_PASSES_MAX):
                before = dict(self.state)
                self.eval(s.get("c"))
                if k == "foreach":
                    self.push()
                    try:
                        self.declare(s["name"], type_text, element)
                        self.block(s.get("body"))
                    finally:
                        self.pop()
                else:
                    self.block(s.get("body"))
                for update in s.get("update") or []:
                    self.eval(update)
                self.state = _merge_state(before, self.state, *self.exits[-1])
                if _shape(self.state) == _shape(before):
                    break
            else:
                self.cut = "loop"      # still changing: the last state is kept
        finally:
            self.exits.pop()
            self.pop()

    def switch(self, s: dict) -> Taint | None:
        """Statement or expression form; returns the value of the expression form."""
        subject = self.eval(s.get("e"))
        start = dict(self.state)
        self.yields.append(None)
        self.exits.append([])
        value, ends, previous, default = None, [], None, False
        self.push()
        try:
            for case in s.get("cases") or []:
                self.state = dict(start) if previous is None else _merge_state(start, previous)
                for label in case.get("labels") or []:
                    if label.get("k") == "name" and label.get("id") == "default":
                        default = True
                    for type_text, name in label.get("binds") or []:
                        self.declare(name, type_text, subject)
                self.eval(case.get("guard"))
                body = case.get("body")
                if isinstance(body, dict):
                    value = Taint.merge(value, self.eval(body))
                else:
                    for stmt in body or []:
                        self.stmt(stmt)
                previous = self.state
                ends.append(self.state)
        finally:
            self.pop()
            exits = self.exits.pop()
            yielded = self.yields.pop()
        self.state = _merge_state(*ends, *exits, {} if default else start)
        return Taint.merge(value, yielded)

    def try_(self, s: dict) -> None:
        self.push()
        frame: dict = {}
        self.tries.append(frame)
        try:
            entry = dict(self.state)
            self.throws.append([])
            for res in s.get("resources") or []:
                self.stmt(res)
            self.block(s.get("body"))
            after = dict(self.state)
            caught = _join(*self.throws.pop())
            # An exception may leave the body at any point: merge every value assigned in it.
            thrown = _merge_state(entry, after, frame)
            ends = [after]
            for catch in s.get("catches") or []:
                self.state = dict(thrown)
                self.push()
                try:
                    if catch.get("name"):
                        name = catch["name"]
                        value = None if caught is None else caught.hop(self.f.path, s.get("line", 0),
                                                                        f"assigned to {name}")
                        self.declare(name, (catch.get("types") or [""])[0], value)
                    self.block(catch.get("body"))
                finally:
                    self.pop()
                ends.append(self.state)
            if s.get("fin") is not None:
                self.state = _merge_state(*ends, thrown, frame)
                self.block(s.get("fin"))
            else:
                self.state = _merge_state(*ends)
        finally:
            self.tries.pop()
            self.pop()

    def opaque_taint(self, text: str, line: int) -> Taint | None:
        """Every variable, parameter and field named in `text` flows into the result."""
        out = None
        for name in dict.fromkeys(_IDENT.findall(text or "")):
            key = self.field_key(name)
            out = _join(out, self.state.get(name), self.read_field(key) if key else None)
        out = _marked(_unknown_taint(out), False)
        if out is not None:
            self.opaque_sinks(text, out, line)
        return out

    def opaque_sinks(self, text: str, value: Taint, line: int) -> None:
        """A sink call spelled inside opaque text, next to a tainted name, is a review hit."""
        found = [(_SINKS_BY_NAME, n) for n in _SINK_CALL.findall(text)]
        found += [(_CTOR_SINKS, n) for n in _SINK_NEW.findall(text)]
        for table, name in found:
            for sink in table[name]:
                if not value.clean_for(sink.cls):
                    self.add_hit(sink, value, self.f.path, line, self.method_key())

    def opaque_stmt(self, s: dict, line: int) -> None:
        text = s.get("text") or ""
        value = self.opaque_taint(text, line)
        if value is None:
            return
        for name in dict.fromkeys(_ASSIGNED.findall(text)):
            key = self.field_key(name)
            if key and not self.declared(name):
                self.write_field(key, value)
            else:
                self.set(name, Taint.merge(self.state.get(name), value))

    # -- expressions ---------------------------------------------------

    def eval(self, e: dict | None) -> Taint | None:
        if not isinstance(e, dict):
            return None
        self.step()
        k = e.get("k")
        if k == "name":
            return self.read_name(e.get("id") or "")
        if k == "lit":
            return None
        if k == "bin":
            return self.binary(e)
        if k == "call":
            return self.call_chain(e)
        if k == "new":
            return self.new(e)
        if k == "field":
            return self.field(e)
        if k == "assign":
            return self.assign(e)
        if k == "cond":
            self.eval(e.get("c"))
            start, values = dict(self.state), []
            states = [self.branch(start, lambda x=x: values.append(self.eval(e.get(x)))) for x in ("a", "b")]
            self.state = _merge_state(*states)
            return _join(*values)
        if k == "unary":
            value = self.eval(e.get("e"))
            return None if e.get("op") == "!" else value
        if k == "cast":
            return self.eval(e.get("e"))
        if k == "index":
            value = self.eval(e.get("obj"))
            self.eval(e.get("idx"))
            return value
        if k in ("array", "newarray"):
            for dim in e.get("dims") or []:
                self.eval(dim)
            return _join(*[self.eval(x) for x in e.get("items") or []])
        if k == "instanceof":
            value = self.eval(e.get("e"))
            for type_text, name in e.get("binds") or []:
                self.note_lib(name, e.get("e"))
                self.declare(name, type_text, value)
            return None
        if k == "switch":
            return self.switch(e)
        if k == "lambda":
            return self.run_lambda(e, None)
        if k == "mref":
            return self.run_mref(e, None)
        if k == "unknown":
            return self.opaque_taint(e.get("text") or "", e.get("line", 0))
        return None

    def binary(self, e: dict) -> Taint | None:
        """The left spine is walked with a loop: concatenations can be thousands of terms."""
        spine = []
        while isinstance(e, dict) and e.get("k") == "bin":
            spine.append(e)
            e = e.get("l")
        value = self.eval(e)
        for node in reversed(spine):
            self.step()
            op = node.get("op")
            if op in ("&&", "||"):
                start = dict(self.state)
                self.eval(node.get("r"))
                self.state = _merge_state(start, self.state)
                value = None
                continue
            right = self.eval(node.get("r"))
            value = None if op in _NO_TAINT_OPS else Taint.merge(value, right)
        return value

    def field(self, e: dict) -> Taint | None:
        obj, name = e.get("obj"), e.get("name") or ""
        if isinstance(obj, dict) and obj.get("k") in ("this", "super"):
            key = self.field_key(name)
            return self.read_field(key) if key else None
        base = self.eval(obj)
        type_q = self.env.type_of(obj)
        if type_q and type_q.endswith("]") and name == "length":
            return None
        decl = self.repo_type(type_q)
        key = self.field_key(name, decl) if decl is not None else None
        return _join(base, self.read_field(key) if key else None)

    def assign(self, e: dict) -> Taint | None:
        target, line = e.get("target") or {}, e.get("line", 0)
        value = self.eval(e.get("value"))
        compound = e.get("op") != "="
        k = target.get("k")
        if compound and k != "name":
            value = Taint.merge(self.eval(target), value)
        if value is not None:
            label = target.get("id") or target.get("name")
            value = value.hop(self.f.path, line, f"assigned to {label}" if label else "stored")
        if k == "name":
            name = target.get("id") or ""
            key = None if self.declared(name) else self.field_key(name)
            if compound:
                value = Taint.merge(self.read_name(name), value)
            value = _marked(value, not compound and self.normalizes(e.get("value")))
            self.keep_elements(name, None if compound else e.get("value"))
            if key:
                self.write_field(key, value)
            else:
                self.note_lib(name, e.get("value"))
                self.set(name, value)
                self.hold(name, e.get("value"))
            return value
        if k == "field":
            obj, name = target.get("obj"), target.get("name") or ""
            if isinstance(obj, dict) and obj.get("k") == "this":
                key = self.field_key(name)
            else:
                self.eval(obj)
                decl = self.repo_type(self.env.type_of(obj))
                key = self.field_key(name, decl) if decl is not None else None
                self.taint_root(obj, value)    # whole value: the holder is tainted too
            if key:
                self.write_field(key, value)
            return value
        if k == "index":
            self.eval(target.get("idx"))
            self.eval(target.get("obj"))
            self.taint_root(target.get("obj"), value)
            return value
        self.eval(target)
        return value

    def taint_root(self, e: dict | None, value: Taint | None) -> None:
        """Store `value` in the variable or field a receiver chain starts from."""
        value = _marked(value, False)
        if value is None:
            return
        while isinstance(e, dict):
            k = e.get("k")
            if k == "name":
                name = e.get("id") or ""
                if self.declared(name):
                    self.set(name, Taint.merge(self.state.get(name), value))
                else:
                    key = self.field_key(name)
                    if key:
                        self.write_field(key, value)
                return
            if k == "field":
                obj, name = e.get("obj"), e.get("name") or ""
                if isinstance(obj, dict) and obj.get("k") == "this":
                    key = self.field_key(name)
                    if key:
                        self.write_field(key, value)
                    return
                decl = self.repo_type(self.env.type_of(obj))
                key = self.field_key(name, decl) if decl is not None else None
                if key:
                    self.write_field(key, value)    # and on to the root: the holder is tainted too
            if k == "call" and (e.get("obj") is None or e["obj"].get("k") == "this"):
                key = "()" + (e.get("name") or "")   # what an own method hands out
                self.set(key, Taint.merge(self.state.get(key), _unknown_taint(value)))
                return
            if k in ("call", "field", "index"):
                e = e.get("obj")
            elif k == "cast":
                e = e.get("e")
            else:
                return

    # -- lambdas, method references, inner classes ---------------------

    def find_method(self, name: str) -> Method | None:
        stack = [self.t]
        while stack:
            t = stack.pop()
            for m in t.methods:
                if m.name == name and m.synthetic == "lambda":
                    return m
            stack.extend(t.inner)
        return None

    def run_lambda(self, e: dict, incoming: Taint | None, lib: bool = False) -> Taint | None:
        """Walk the body in place; `incoming` is what the parameters may receive."""
        if id(e) in self.walking:
            return incoming
        self.walking.add(id(e))
        method = self.find_method(e.get("method") or "")
        types = {p.name: p.type for p in method.params} if method is not None else {}
        start = dict(self.state)
        self.push()
        self.ret.append(None)
        exits, self.exits = self.exits, []
        try:
            for name in e.get("params") or []:
                if lib:
                    self.lib_vars.add(name)
                self.declare(name, types.get(name, ""), incoming)
            body = e.get("body")
            if isinstance(body, dict):
                if body.get("k") == "unknown":
                    self.opaque_stmt(body, body.get("line", 0))
                self.ret[-1] = Taint.merge(self.ret[-1], self.eval(body))
            else:
                self.block(body)
        finally:
            self.pop()
            result = self.ret.pop()
            self.exits = exits
            self.walking.discard(id(e))
        # The lambda may run never or later: nothing it assigns cleans the state outside.
        self.state = _merge_state(start, self.state)
        return result

    def run_mref(self, e: dict, incoming: Taint | None) -> Taint | None:
        """`obj::name` applied to a tainted value is the call `obj.name(value)`."""
        obj, name, line = e.get("obj"), e.get("name") or "", e.get("line", 0)
        passed = {"k": "name", "id": "<mref>", "line": line}
        if name == "new":
            if incoming is None:
                return None
            node = {"k": "new", "type": e.get("type") or _dotted(obj), "args": [passed], "anon": None,
                    "outer": None, "line": line}
            return self.apply(node, None, [incoming])
        if incoming is None:
            # A bound reference runs on its receiver later (`new Thread(file::delete)`).
            receiver = self.eval(obj) if obj is not None else None
            if receiver is None:
                return None
            return self.apply({"k": "call", "obj": obj, "name": name, "line": line, "args": []}, receiver, [])
        if obj is None:
            obj = {"k": "name", "id": re.split(r"[<\[]", e.get("type") or "")[0], "line": line}
        call = {"k": "call", "obj": obj, "name": name, "line": line, "args": [passed]}
        receiver = self.eval(obj)
        if isinstance(obj, dict) and obj.get("k") == "name" and obj.get("id", "")[:1].isupper():
            receiver = incoming   # `String::trim`: the value is the receiver
        return self.apply(call, receiver, [incoming])

    def inner_class(self, name: str | None) -> None:
        """Anonymous and local classes capture locals: walk their methods where they are."""
        stack, decl = list(self.t.inner), None
        while stack and decl is None:
            t = stack.pop()
            if name in (t.name, t.qualified):
                decl = t
            stack.extend(t.inner)
        if decl is None or id(decl) in self.walking:
            return
        self.walking.add(id(decl))
        self.push()
        for field in decl.fields:
            self.declare(field.name, field.type, self.eval(field.init), field.init)
        for method in decl.methods:
            if method.synthetic == "lambda" or method.body is None:
                continue
            start = dict(self.state)
            self.push()
            self.ret.append(None)
            exits, self.exits = self.exits, []
            try:
                for p in method.params:
                    self.declare(p.name, p.type, None)
                self.block(method.body)
            finally:
                self.pop()
                self.ret.pop()
                self.exits = exits
            self.state = _merge_state(start, self.state)
        self.pop()
        self.walking.discard(id(decl))

    # -- calls ---------------------------------------------------------

    def call_chain(self, e: dict) -> Taint | None:
        """`a.b().c().d()` is walked from the inside out with a loop, not by recursion."""
        chain = [e]
        while isinstance(chain[-1].get("obj"), dict) and chain[-1]["obj"].get("k") == "call":
            chain.append(chain[-1]["obj"])
        obj = chain[-1].get("obj")
        value = None
        if isinstance(obj, dict) and obj.get("k") not in ("this", "super"):
            value = self.eval(obj)
        for call in reversed(chain):
            self.step()
            value = self.call(call, value)
        return value

    def call(self, e: dict, recv: Taint | None) -> Taint | None:
        obj, name, exprs = e.get("obj"), e.get("name") or "", e.get("args") or []
        args: list[Taint | None] = [None] * len(exprs)
        closures = []
        for i, a in enumerate(exprs):
            if isinstance(a, dict) and a.get("k") in ("lambda", "mref"):
                closures.append(i)
            else:
                args[i] = self.eval(a)
        if closures:
            incoming = _join(recv, *args)
            lib = self.lib_type(self.env.type_of(obj)) or self.libish(obj) if obj is not None else False
            for i in closures:
                a = exprs[i]
                run = self.run_mref if a["k"] == "mref" else None
                args[i] = run(a, incoming) if run else self.run_lambda(a, incoming, lib)
        result = self.apply(e, recv, args)
        if obj is None or obj.get("k") == "this":
            result = Taint.merge(result, self.state.get("()" + name))
        # A lambda held in a variable runs when that variable is invoked.
        if isinstance(obj, dict) and obj.get("k") == "name" and obj.get("id") in self.lambdas:
            incoming = _join(*args)
            for held in list(self.lambdas[obj["id"]]):
                run = self.run_mref if held["k"] == "mref" else self.run_lambda
                result = Taint.merge(result, run(held, incoming))
        return result

    def receiver_type(self, e: dict) -> str | None:
        """The class a call (not a `new`) is made on."""
        obj = e.get("obj")
        if obj is None:
            if not self.index.resolve_call(self.f, self.t, self.m, e):
                for imp in self.f.static_imports:
                    owner, _, member = imp.rpartition(".")
                    if member in (e.get("name"), "*") and self.index.resolve_type(owner, self.f) is None:
                        if member != "*" or self.knows(owner, e.get("name") or ""):
                            return owner
            return self.t.qualified
        if obj.get("k") == "this":
            return self.t.qualified
        return self.env.type_of(obj)

    def knows(self, owner: str, name: str) -> bool:
        return bool(taint_tables.lookup_sinks(owner, name) or taint_tables.lookup_propagators(owner, name)
                    or taint_tables.lookup_source(owner, name))

    def apply(self, e: dict, recv: Taint | None, args: list[Taint | None]) -> Taint | None:
        """One call or `new`, with the taint of its receiver and arguments known."""
        line = e.get("line", 0)
        ctor = e.get("k") == "new"
        obj = e.get("obj")
        if ctor:
            name = "<init>"
            type_q = self.env.type_of(e)
            if e.get("anon"):
                type_q = self.env.type_of({"k": "new", "type": e.get("type")})
        else:
            name = e.get("name") or ""
            type_q = self.receiver_type(e)
        supers = self.env.supers(type_q) if type_q else []
        label = f"{(type_q or '?').rsplit('.', 1)[-1]}.{name}(...)"
        if ctor:
            label = f"new {(type_q or '?').rsplit('.', 1)[-1]}(...)"

        outcome = self.on_call(e, recv, args)
        for hit in outcome.sink_hits:
            self.add_hit(hit.sink, hit.taint, hit.file, hit.line, hit.method_key)
        targets = [] if ctor else self.index.resolve_call(self.f, self.t, self.m, e)
        if not (outcome.resolved and targets and all(x.body is not None for _, x in targets)):
            self.check_sinks(e, type_q, name, supers, ctor, recv, args)
        if outcome.resolved:
            self.taint_root(obj, outcome.recv)
            self.args_after(e, outcome.args_after)
            ret = outcome.ret
            return ret.hop(self.f.path, line, f"passes through {label}") if ret is not None else None

        self.args_after(e, outcome.args_after)
        everything = _join(recv, *args)
        through = f"passes through {label}"

        if not ctor and targets and all(x.synthetic == "accessor" for _, x in targets):
            keys = [f"{owner.qualified}#{meth.name}" for owner, meth in targets]
            value = _join(recv, *[self.read_field(k) for k in keys])
            if value is not None and self.env.type_of(e) in _NUMBERS:
                value = replace(value, cleansed=ALL)
            return value

        if not ctor and taint_tables.is_unknown_call(type_q, name, supers):
            self.lib_calls.add(id(e))
            value = _unknown_taint(everything)
            return value.hop(self.f.path, line, through + _REFLECTION) if value is not None else None

        sources = [] if ctor else taint_tables.lookup_source(type_q, name, supers)
        if sources:
            self.lib_calls.add(id(e))
            src = sources[0]
            api = f"{src.type.rsplit('.', 1)[-1]}.{name}"
            origin = Origin(src.kind, f"{src.type}.{name}", self.f.path, line)
            value = Taint(frozenset({origin}), hops=(Hop(self.f.path, line, f"source: {api}(...)"),))
            self.mutate(e, type_q, name, args, recv)
            return Taint.merge(recv, value)

        if (not ctor and type_q is None and name in taint_tables.UNKNOWN_RECEIVER_SOURCES
                and (name != "getInputStream" or _asks_for_request(self.f))):
            origin = Origin("request", f"request.{name}", self.f.path, line)
            hop = Hop(self.f.path, line, f"source: {name}(...){_UNKNOWN_RECEIVER}")
            self.mutate(e, type_q, name, args, recv)
            return Taint.merge(recv, Taint(frozenset({origin}), via_unknown=True, hops=(hop,)))

        sanitizers = [] if ctor else taint_tables.lookup_sanitizer(type_q, name, supers)
        if sanitizers or (not ctor and self.is_enum_value_of(e, type_q)):
            self.lib_calls.add(id(e))
            cleans = frozenset().union(*[s.cleans for s in sanitizers]) if sanitizers else ALL
            if everything is None:
                return None
            return replace(everything, cleansed=everything.cleansed | cleans)

        rows = taint_tables.lookup_propagators(type_q, name, supers)
        if rows:
            self.lib_calls.add(id(e))
            out = {"ret": None, "recv": None}
            for row in rows:
                if row.src == "recv":
                    value = recv
                elif row.src == "args":
                    value = _join(*args)
                else:
                    index = int(row.src[3:])
                    value = args[index] if index < len(args) else None
                out[row.dst] = Taint.merge(out[row.dst], value)
            if not ctor:
                self.taint_root(obj, out["recv"])
            return out["ret"].hop(self.f.path, line, through) if out["ret"] is not None else None

        unresolved = self.unresolved(e, type_q, ctor, targets)
        if not unresolved:
            self.lib_calls.add(id(e))
        if not ctor:
            self.mutate(e, type_q, name, args, recv)
        if everything is None:
            return None
        if unresolved:
            value = _unknown_taint(everything).hop(self.f.path, line, through + _UNRESOLVED)
            # The callee may fill any argument it can write into.
            self.args_after(e, tuple(value if self.is_mutable(x) else None for x in e.get("args") or []))
            return value
        return everything.hop(self.f.path, line, through)

    def args_after(self, e: dict, after: tuple[Taint | None, ...] | None) -> None:
        for expr, value in zip(e.get("args") or [], after or ()):
            self.taint_root(expr, value)

    def is_mutable(self, expr: dict) -> bool:
        type_q = self.env.type_of(expr)
        if type_q is None or ("." not in type_q and not type_q.endswith("]") and type_q not in _PRIMITIVES):
            # A plain name of unknown type, or a collection named without proof of its package.
            return expr.get("k") == "name" or type_q in _COLLECTIONS
        if type_q.endswith("]"):
            return True
        return any(t in _MUTABLE for t in (type_q, *self.env.supers(type_q)))

    def unresolved(self, e: dict, type_q: str | None, ctor: bool, targets: list) -> bool:
        """An in-repo-looking call: its receiver is an in-repo type or unknown."""
        if ctor:
            decl = self.repo_type(type_q)
            if decl is not None:   # a class without a written constructor only holds its arguments
                return any(m.is_constructor for m in decl.methods)
            return not self.lib_type(type_q)
        if targets or self.repo_type(type_q) is not None:
            return True
        if self.lib_type(type_q):
            return False
        obj = e.get("obj")
        if type_q is None and self.libish(obj):
            return (e.get("name"), len(e.get("args") or [])) in _method_names(self.index)
        return True

    def mutate(self, e: dict, type_q: str | None, name: str, args: list, recv: Taint | None) -> None:
        """Side effects of a call with no table row: containers and out-parameters."""
        obj, exprs = e.get("obj"), e.get("args") or []
        if name == "arraycopy" and len(args) == 5:
            self.taint_root(exprs[2], args[0])
        elif name == "addAll" and type_q == "java.util.Collections" and args:
            self.taint_root(exprs[0], _join(*args[1:]))
        elif name in ("copy", "copyLarge") and len(args) >= 2:
            self.taint_root(exprs[1], args[0])
        if name in _READS and recv is not None:
            for x in exprs:
                self.taint_root(x, recv)
        if obj is not None and _WRITES.match(name):
            self.write_through(obj, _join(*args))
        if name in ("addArgument", "addArguments") and isinstance(obj, dict) and obj.get("k") == "name":
            before = self.elements.get(obj.get("id") or "")
            if before is not None and exprs:
                self.elements[obj["id"]] = before + exprs[:1]
        if obj is None or not _MUTATOR.match(name) or type_q in _NOT_MUTATED:
            return
        # `ps.setString(1, q)` binds a parameter; it does not make the statement a tainted string.
        if re.match(r"set[A-Z]", name) and exprs and exprs[0].get("k") == "lit" and exprs[0].get("t") == "int":
            return
        self.taint_root(obj, _join(*args))

    def write_through(self, writer: dict, value: Taint | None) -> None:
        """What a wrapping writer is given reaches the buffer behind it."""
        if writer.get("k") == "new":
            self.taint_root(_wrapped(writer), value)
            return
        name, seen = writer.get("id") if writer.get("k") == "name" else None, set()
        while name in self.wraps and name not in seen:
            seen.add(name)
            name = self.wraps[name]
            self.taint_root({"k": "name", "id": name}, value)

    def is_enum_value_of(self, e: dict, type_q: str | None) -> bool:
        if e.get("name") != "valueOf" or e.get("obj") is None:
            return False
        decl = self.repo_type(type_q)
        if decl is not None:
            return decl.kind == "enum" and not any(m.name == "valueOf" for m in decl.methods)
        return type_q in _LIBRARY_ENUMS

    # -- sinks ---------------------------------------------------------

    def check_sinks(self, e: dict, type_q: str | None, name: str, supers: list[str], ctor: bool,
                    recv: Taint | None, args: list[Taint | None]) -> None:
        exprs = e.get("args") or []
        rows = taint_tables.lookup_sinks(type_q, name, supers, ctor=ctor)
        unknown_receiver = type_q is None and not ctor
        if unknown_receiver and name not in _NAME_MATCH_SKIP:   # by name, when the call has every argument the row checks
            rows = [r for r in _SINKS_BY_NAME.get(name, ()) if r.args is None or all(i < len(args) for i in r.args)]
        for sink in rows:
            positions = range(len(args)) if sink.args is None else sink.args
            found = None
            for i in positions:
                if i == RECV:
                    value = recv
                elif i < len(args) and self.marker_allows(sink, exprs[i]):
                    value = args[i]
                    if exprs[i].get("k") in ("lambda", "mref"):
                        value = _unknown_taint(value)    # what a closure hands back is not the value itself
                else:
                    continue
                if value is not None and not value.clean_for(sink.cls):
                    found = Taint.merge(found, value)
            if found is not None:
                if sink.rule == "JAVA-INJ-003":
                    sink = replace(sink, severity=self.command_severity(sink, e))
                if unknown_receiver:
                    found = _unknown_taint(found)
                self.add_hit(sink, found, self.f.path, e.get("line", 0), self.method_key())

    def method_key(self) -> str:
        return f"{self.t.qualified}#{self.m.name}:{self.m.line}"

    def marker_allows(self, sink: Sink, expr: dict) -> bool:
        if sink.detail not in ("strings", "paths"):
            return True
        type_q = self.env.type_of(expr)
        if type_q is None:
            return True
        if sink.detail == "paths":
            return not _CONTAINER_TYPES.intersection([type_q, *self.env.supers(type_q)])
        base = type_q.replace("[]", "")
        if "." not in base:
            return base not in _PRIMITIVES       # a simple name the typer could not place
        return base in ("java.lang.String", "java.lang.CharSequence")

    def add_hit(self, sink: Sink, value: Taint, file: str, line: int, method_key: str) -> None:
        # one hit per line and rule, and apart from it one for flows that need review
        key = (file, line, sink.rule, method_key, value.via_unknown or value.truncated)
        old = self.hits.get(key)
        if old is not None:
            value = Taint.merge(old.taint, value)
            if _SEVERITY.get(old.sink.severity, 0) >= _SEVERITY.get(sink.severity, 0):
                sink = old.sink
        self.hits[key] = SinkHit(sink, value, file, line, method_key)

    # -- new -----------------------------------------------------------

    def new(self, e: dict) -> Taint | None:
        outer = self.eval(e.get("outer"))
        args = [self.eval(a) for a in e.get("args") or []]
        if self.new_args is not None:
            self.new_args.append(_join(*args))
        value = self.apply(e, None, args)
        if e.get("anon"):
            self.inner_class(e["anon"])
        return Taint.merge(outer, value)


def _collapse(hits: dict[tuple, SinkHit]) -> list[SinkHit]:
    """One hit per line and rule where a certain flow covers every input of the one needing review;
    otherwise both stay, so a caller that passes a clean value into one still sees the other."""
    out = dict(hits)
    for key in sorted(hits):
        certain = out.get((*key[:-1], False))
        if not key[-1] or certain is None:
            continue
        review = out[key]
        if not review.taint.truncated and review.taint.origins <= certain.taint.origins:
            del out[key]
            if _SEVERITY.get(review.sink.severity, 0) > _SEVERITY.get(certain.sink.severity, 0):
                out[(*key[:-1], False)] = replace(certain, sink=review.sink)
    return [out[k] for k in sorted(out)]


def analyze_method(env: TypeEnv, f: FileIR, t: TypeDecl, m: Method, seeds: dict[str, Taint],
                   fields: Callable[[str], Taint | None],
                   on_call: Callable[[dict, Taint | None, list[Taint | None]], CallOutcome],
                   tainted_field: Callable[[str], bool] | None = None) -> MethodFacts:
    """Walk `m` with `seeds` as the taint of its parameters. `on_call` sees every call and `new`;
    an outcome with `resolved=False` leaves the call to the tables. `tainted_field` says whether a
    field is known to hold taint; without it every field is taken to, so none vouches for a path base."""
    walk = _Walk(env, f, t, m, seeds, fields, on_call, tainted_field)
    cut = ""
    env.push()
    try:
        for s in m.body or []:
            walk.stmt(s)
    except _Cut as stop:
        cut = str(stop)
    except RecursionError:
        cut = "recursion"
    finally:
        env.pop()
    cut = cut or walk.cut
    if not cut and m.partial:
        cut = "parse error"
    hits = _collapse(walk.hits)
    writes = {k: walk.field_writes[k] for k in sorted(walk.field_writes)}
    after = {p.name: walk.state[p.name] for p in m.params if p.name in walk.state}
    return MethodFacts(walk.ret[0], hits, writes, cut, after)
