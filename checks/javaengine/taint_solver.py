"""Method summaries and the interprocedural taint solver.

Each method reached from a seed is walked once with symbolic parameter origins, callees first
(iterative Tarjan over the calls the walk sees; in a recursive group a worklist walks the callers of a
member again until no summary changes). A call to it then substitutes the actual arguments, and the seeds are walked with their
real taint. Fields are project-wide: a field read gives a symbolic `field` origin that is resolved at
the end against every write; when a field turns out to be tainted, the solver runs again so that
reads of it outside its own class are seen. Calls with no written method that still move a field are
followed too: Lombok setters and getters, and the constructors of records and Lombok classes
(`bean_call`, `record_fields`). Methods no seed calls (a `run()` handed to a thread, a
listener, a scheduled method) are solved too when they, or a method they call, name a tainted field.

Review marking: a method whose walk was cut (steps, recursion, loop, parse error) or whose recursive
group did not settle is listed in `SolveResult.cut_methods`, and everything that comes out of it (hits
found in it, and the values a call to it returns or writes) has `via_unknown` set. A call to it also
passes its receiver and arguments through, so a part of the method the walk never reached does not
clean anything. Sinks in such an unreached part are not found, and the note says so. A flow whose every input went
through one of the app's own filters (`own_filter`) needs review too."""
from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field, replace

from checks.javaengine import mybatis, taint
from checks.javaengine.advice import advised, rewritten
from checks.javaengine.ir import Method, TypeDecl
from checks.javaengine.jtypes import TypeEnv
from checks.javaengine.own_filter import OwnFilters
from checks.javaengine.taint_tables import Sink
from checks.javaengine.taint import (ALL, CallOutcome, Hop, MethodFacts, Origin, SinkHit, Taint,
                                     analyze_method)

SCC_ROUNDS = taint.SCC_ROUNDS
SOLVE_SECONDS = taint.SOLVE_SECONDS
_FIELD_PASSES = 8          # reruns while new fields keep turning out tainted
_OUT_OF_TIME = "time budget"
_SYMBOLIC = ("param", "field")
_IMMUTABLE_HOLDERS = frozenset({"String", "Path", "File", "URI"})
_ACCESSOR = re.compile(r"(set|get|is)([A-Z_$][\w$]*)\Z")
_LOMBOK_CLASS = frozenset({"Data", "Getter", "Setter", "Value", "Builder"})
_LOMBOK_FIELD = frozenset({"Getter", "Setter"})
_CERTAIN_KINDS = frozenset({"request", "archive"})
_PRIMITIVE_PARAMS = taint._NUMBERS | {"Boolean", "Byte", "Short", "Integer", "Long", "Float", "Double"}
# Objects a callee cannot change for its caller (arrays of them can be changed).
_IMMUTABLE = _PRIMITIVE_PARAMS | {"char", "Character", "String", "CharSequence", "java.lang.Character",
                                  "java.lang.String", "java.lang.CharSequence"}
# A field that holds a collaborator, not request data: a tainted object does not taint it. Anything
# not recognised as one of these is taken to hold data.
_INJECTED = frozenset({"Autowired", "Inject", "Resource", "PersistenceContext", "Value"})
_SERVICES = frozenset({"Service", "Component", "Repository", "Controller", "RestController"})
_COLLABORATOR = ("Template", "Service", "Repository", "Dao", "Client", "Factory", "Manager", "DataSource",
                 "Connection", "Logger", "Mapper")


@dataclass
class Seed:
    file: str
    type_q: str
    method: Method
    params: dict[int, Taint]
    route: object = None       # core.models.Route when the method is a handler


@dataclass
class Summary:
    ret: Taint | None
    sinks: list[SinkHit]
    fields: dict[str, Taint]
    cut: str
    params_after: dict[int, Taint] = field(default_factory=dict)


@dataclass
class SolveResult:
    hits: list[SinkHit]
    notes: list[str]
    cut_methods: dict[str, str]


def certain(hit: SinkHit, cut: dict) -> bool:
    """A flow that was followed all the way: from request input, through nothing unknown or cut."""
    value = hit.taint
    return (bool(value.origins) and all(o.kind in _CERTAIN_KINDS for o in value.origins)
            and not value.via_unknown and not value.truncated and hit.method_key not in cut
            and not value.all_filtered
            and not (hit.sink.cls == "ssrf" and value.fixed_host))


class _Expired(Exception):
    pass


@dataclass
class _Node:
    t: TypeDecl
    m: Method

    @property
    def method_key(self) -> str:
        return f"{self.t.qualified}#{self.m.name}:{self.m.line}"


def _key(t: TypeDecl, m: Method) -> tuple:
    return (t.file, m.line, t.qualified, m.name, tuple(p.type for p in m.params))


def _solvable(m: Method) -> bool:
    return m.body is not None and m.synthetic is None


def _review(value: Taint | None) -> Taint | None:
    return None if value is None else replace(value, via_unknown=True)


def _kind(type_: str | None) -> str | None:
    """"array", "number" or "string" for a type nothing else converts to or from; None for any other."""
    base = (type_ or "").partition("<")[0].strip()
    if base.endswith("]"):
        return "array"
    if base in _PRIMITIVE_PARAMS or base in ("char", "java.lang.Character", "Character"):
        return "number"
    return "string" if base in ("String", "java.lang.String") else None


def _accepts(m: Method, types: list) -> bool:
    """False when an argument can never be passed to this overload: a String is not a `byte[]`."""
    for p, given in zip(m.params, types):
        if p.varargs:
            break
        have, want = _kind(given), _kind(p.type)
        if have and want and have != want:
            return False
    return True


def _join(*values: Taint | None) -> Taint | None:
    out = None
    for v in values:
        out = Taint.merge(out, v)
    return out


def _add(into: dict, key, value: Taint | None) -> None:
    if value is not None:
        into[key] = Taint.merge(into.get(key), value)


def _shape(value: Taint | None) -> tuple | None:
    if value is None:
        return None
    return (value.origins, value.cleansed, value.via_unknown, value.truncated, value.rewritten,
            value.fixed_host, value.reshaped, value.configured, value.bare_base, value.host_from,
            value.host_ends, value.filtered)


def _signature(s: Summary) -> tuple:
    """What a recursive group must stop changing (hop trails do not count)."""
    return (_shape(s.ret), None if s.ret is None else s.ret.doubted, tuple((h.file, h.line, h.sink.rule, h.sink.severity, h.program, _shape(h.taint), h.taint.doubted)
                                  for h in s.sinks),
            tuple((k, _shape(v)) for k, v in sorted(s.fields.items())),
            tuple((k, _shape(v)) for k, v in sorted(s.params_after.items())))


def _mentions(t: TypeDecl, m: Method) -> set[str]:
    """Every identifier the body of `m` spells, constructed class names included, and those of the
    anonymous and local classes it declares (their methods are walked as part of it)."""
    found: set[str] = set()
    inner: dict[str, TypeDecl] = {}
    decls = list(t.inner)
    while decls:
        d = decls.pop()
        inner[d.name] = inner[d.qualified] = d
        decls.extend(d.inner)
    stack: list = [m.body]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            local = node.get("anon") or (node.get("type") if node.get("k") == "local_class" else None)
            decl = inner.pop(local, None) if local else None
            if decl is not None:
                stack.extend(x.body for x in decl.methods)
                stack.extend(x.init for x in decl.fields)
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    stack.append(v)
                elif isinstance(v, str):
                    if k in ("id", "name"):
                        found.add(v)
                    elif k == "text":
                        found.update(taint._IDENT.findall(v))
                    elif k == "type" and node.get("k") == "new":
                        found.add(v.partition("<")[0].rsplit(".", 1)[-1])
    return found


def _constant(e: dict | None) -> bool:
    """Built from literals only: `"/srv"`, `Path.of("/srv", "files")`, `new File("/srv")`."""
    stack = [e]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            return False
        k = node.get("k")
        if k == "lit":
            continue
        if k == "bin":
            stack += [node.get("l"), node.get("r")]
        elif k == "new" and (node.get("type") or "").rsplit(".", 1)[-1] in ("File", "URI") and not node.get("anon"):
            stack += node.get("args") or []
        elif k == "call" and ((node.get("obj") or {}).get("id"), node.get("name")) in (
                ("Path", "of"), ("Paths", "get"), ("URI", "create")):
            stack += node.get("args") or []
        else:
            return False
    return True


def _owner(field_key: str) -> str:
    return field_key.rsplit("#", 1)[0]


def _compose(actual: Taint, path: Taint, between: tuple[Hop, ...], symbol) -> Taint:
    """`actual` carried along the path the symbolic value `symbol` took. A class cleaned before or on the path
    stays clean, unless the path rewrote the value after it; the flags add up."""
    before = actual.cleansed - {"path"} if path.rewritten else actual.cleansed
    if path.reshaped:
        before = before - {taint._HOST}
    fixed = path.fixed_host or (actual.fixed_host and not path.reshaped)
    out = Taint(actual.origins, before | path.cleansed, actual.via_unknown or path.via_unknown,
                actual.truncated or path.truncated, actual.hops, rewritten=actual.rewritten or path.rewritten,
                fixed_host=fixed, reshaped=actual.reshaped or path.reshaped,
                configured=actual.configured or path.configured, bare_base=actual.bare_base or path.bare_base,
                host_from=path.host_from if path.fixed_host or not fixed else actual.host_from,
                host_ends=path.host_ends or actual.host_ends or actual.host_done, filtered=actual.filtered,
                doubted=actual.doubted | (actual.origins if symbol in path.doubted else frozenset()),
                built_url=actual.built_url or path.built_url)
    if path.filtered:
        out = out.through_filter({h for o, h in path.filtered if o == symbol})
    for h in (*between, *path.hops):
        out = out.hop(h.file, h.line, h.text)
    return out


_LATER = object()


# A constant that holds no host: what follows it still decides where the request goes.
_NO_HOST = re.compile(r"(?:[A-Za-z][\w+.-]*:)?[/\\\s]*$")


def _hostless(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "lit" and e.get("t") == "str" and bool(
        _NO_HOST.match(str(e.get("v") or "")))


def _settle_host(value: Taint, passed) -> Taint:
    """The promise `host_from` makes, in the caller's terms. `passed(label)` lists the taints that
    parameter or field may hold, with `_LATER` when only the end of the run can tell."""
    if not value.host_from or value.fixed_host:
        return value
    left: frozenset[str] = frozenset()
    clean = False
    for i, actual in [(i, x) for i in value.host_from for x in passed(i)]:
        if actual is _LATER:
            left |= {i}
            continue
        if actual is None or actual.fixed_host or actual.clean_for("ssrf"):
            clean = clean or actual is None
            continue
        if actual.host_from is None:
            return replace(value, host_from=None)
        left |= actual.host_from
    return replace(value, host_from=left if left or clean else None, fixed_host=not left)


class _Solver:
    def __init__(self, model) -> None:
        self.index = model.index
        self.types = {(t.file, t.qualified): t for t in self.index._all}
        self.deadline = time.monotonic() + SOLVE_SECONDS
        self.nodes: dict[tuple, _Node] = {}
        self.summaries: dict[tuple, Summary] = {}
        self.current: frozenset = frozenset()       # the recursive group being solved
        self.writes: dict[str, Taint] = {}          # field -> every value written, parameters removed
        self.live: set[str] = set()                 # fields known to hold taint
        self.strict = False         # `live` is complete: no other field is read as an input
        self.quiet_read = False     # a field not known to hold taint was read as an input
        self.cleaned = False
        self.hits: dict[tuple, dict[tuple, SinkHit]] = {}    # sink line and rule -> distinct flows
        self.cut_methods: dict[str, str] = {}
        self.cut_names: dict[str, str] = {}
        self._own: dict[str, frozenset] = {}
        self.statements = mybatis.load(model)

    # -- types and fields ----------------------------------------------

    def own_classes(self, t: TypeDecl) -> frozenset:
        found = self._own.get(t.qualified)
        if found is None:
            found = frozenset([t.qualified, *(s.qualified for s in self.index.supertypes(t))])
            self._own[t.qualified] = found
        return found

    def data_field(self, key: str) -> bool:
        owner, _, name = key.rpartition("#")
        decl = self.index._qualified.get(owner)
        found = self.index._find_field(decl, name) if decl is not None else None
        if found is None:
            return False
        fld, holder = found
        if "final" in fld.modifiers and isinstance(fld.init, dict):
            # A constant of a type nothing can change never holds request data.
            if "static" in fld.modifiers and fld.init.get("k") == "lit":
                return False
            if fld.type.rsplit(".", 1)[-1] in _IMMUTABLE_HOLDERS and _constant(fld.init):
                return False
        if _INJECTED.intersection(x.name.rsplit(".", 1)[-1] for x in fld.annotations):
            return False
        base = fld.type.partition("<")[0].strip()
        repo = self.index.resolve_type(base, self.index.file_of(holder))
        if repo is None:      # only an unreadable type is judged by its name
            return not base.rsplit(".", 1)[-1].endswith(_COLLABORATOR)
        return not _SERVICES.intersection(x.name.rsplit(".", 1)[-1] for x in repo.annotations)

    def reader(self, t: TypeDecl):
        own = self.own_classes(t)

        def read(key: str) -> Taint | None:
            if key in self.live or (not self.strict and _owner(key) in own and self.data_field(key)):
                self.quiet_read = self.quiet_read or key not in self.live
                return Taint(frozenset({Origin("field", key, "", 0)}), host_from=frozenset({key}))
            return None
        return read

    # -- call targets --------------------------------------------------

    def constructors(self, t: TypeDecl, n: int) -> list:
        return [(t, m) for m in t.methods
                if m.is_constructor and _solvable(m)
                and (len(m.params) == n or (m.params and m.params[-1].varargs and n >= len(m.params) - 1))]

    def targets(self, f, t: TypeDecl, m: Method, env: TypeEnv, call: dict) -> tuple[list, bool]:
        """The in-repo methods a call or `new` may run, and whether it is a constructor."""
        found, ctor = self.named_targets(f, t, m, env, call)
        if len(found) > 1:
            types = [env.type_of(a) for a in call.get("args") or []]
            found = [hit for hit in found if _accepts(hit[1], types)] or found
        return found, ctor

    def named_targets(self, f, t: TypeDecl, m: Method, env: TypeEnv, call: dict) -> tuple[list, bool]:
        n = len(call.get("args") or [])
        if call.get("k") == "new":
            decl = self.index.resolve_type(call.get("type") or "", f)
            return ([] if decl is None else self.constructors(decl, n)), True
        if call.get("name") in ("this", "super") and call.get("obj") is None:
            decls = [t] if call["name"] == "this" else [self.index.resolve_type(x, f) for x in t.extends]
            return [hit for d in decls if d is not None for hit in self.constructors(d, n)], True
        found = self.index.resolve_call(f, t, m, call)
        obj = call.get("obj")
        if isinstance(obj, dict) and obj.get("k") == "super":
            return found, False
        return self.with_overrides(found, n), False

    def with_overrides(self, found: list, n: int) -> list:
        """A subclass may run in place of the declared class: its overrides are targets too."""
        out = {(id(t), id(m)): (t, m) for t, m in found}
        for owner, meth in found:
            if {"private", "static", "final"} & meth.modifiers:
                continue
            for sub in self.index.implementations(owner):
                for other in sub.methods:
                    if (other.name == meth.name and len(other.params) == len(meth.params)
                            and not other.is_constructor and other.synthetic is None):
                        out.setdefault((id(sub), id(other)), (sub, other))
        return list(out.values())

    def node(self, t: TypeDecl, m: Method) -> tuple:
        key = _key(t, m)
        self.nodes.setdefault(key, _Node(t, m))
        return key

    # -- walks ---------------------------------------------------------

    def check_time(self) -> None:
        if time.monotonic() >= self.deadline:
            raise _Expired

    def walk(self, t: TypeDecl, m: Method, seeds: dict[str, Taint], on_call=None):
        """One walk of `m`: its facts and every field write, callee writes included."""
        self.check_time()
        return self.walk_now(t, m, seeds, on_call)

    def walk_now(self, t: TypeDecl, m: Method, seeds: dict[str, Taint], on_call=None):
        """`walk` whatever the time."""
        f = self.index.file_of(t)
        env = TypeEnv(self.index, f, t, m, wide=False)
        writes: dict[str, Taint] = {}
        if on_call is None:
            def on_call(call, recv, args):
                return self.apply(f, t, m, env, writes, call, recv, args)
        facts = analyze_method(env, f, t, m, seeds, self.reader(t), on_call, self.live.__contains__)
        self.cleaned = self.cleaned or facts.cleaned
        for k, v in facts.field_writes.items():
            _add(writes, k, v)
        return facts, writes

    def symbolic_seeds(self, t: TypeDecl, m: Method) -> dict[str, Taint]:
        return {p.name: Taint(frozenset({Origin("param", str(i), t.file, m.line)}), host_from=frozenset({str(i)}))
                for i, p in enumerate(m.params) if p.type not in _PRIMITIVE_PARAMS}

    def edges(self, key: tuple) -> list[tuple]:
        """The methods the walk of `key` calls. Every call returns a tainted stand-in here, so that
        method references are applied and seen."""
        node = self.nodes[key]
        f = self.index.file_of(node.t)
        env = TypeEnv(self.index, f, node.t, node.m, wide=False)
        stand_in = Taint(frozenset({Origin("param", "0", node.t.file, node.m.line)}), host_from=frozenset({"0"}))
        found: dict[tuple, None] = {}

        def record(call, recv, args):
            hits, _ = self.targets(f, node.t, node.m, env, call)
            for t, m in hits:
                if _solvable(m):
                    found[self.node(t, m)] = None
            return CallOutcome(stand_in, None, [], True)

        self.check_time()
        analyze_method(env, f, node.t, node.m, self.symbolic_seeds(node.t, node.m), self.reader(node.t), record)
        return sorted(found)

    def record_writes(self, writes: dict[str, Taint]) -> None:
        for k in sorted(writes):
            v = writes[k]
            origins = frozenset(o for o in v.origins if o.kind != "param")
            if origins or v.truncated:
                _add(self.writes, k, replace(v, origins=origins))

    def mark_cut(self, node: _Node, reason: str) -> None:
        self.cut_methods.setdefault(node.method_key, reason)
        self.cut_names.setdefault(node.method_key, f"{node.t.name}.{node.m.name}")

    def summarize(self, key: tuple, reason: str = "") -> Summary:
        node = self.nodes[key]
        facts, writes = self.walk(node.t, node.m, self.symbolic_seeds(node.t, node.m))
        cut = reason or facts.cut
        ret, sinks = facts.ret, facts.sink_hits
        after = {i: facts.params_after[p.name] for i, p in enumerate(node.m.params) if p.name in facts.params_after}
        after = {i: v for i, v in after.items()
                 if v.via_unknown or v.cleansed or [(o.kind, o.label) for o in v.origins] != [("param", str(i))]}
        if cut:
            self.mark_cut(node, cut)
            ret = _review(ret)
            sinks = [replace(h, taint=_review(h.taint)) for h in sinks]
            writes = {k: _review(v) for k, v in writes.items()}
            after = {i: _review(v) for i, v in after.items()}
        self.record_writes(writes)
        return Summary(ret, sinks, writes, cut, after)

    # -- strongly connected components (explicit stack) ----------------

    def solve_from(self, root: tuple) -> None:
        """Tarjan from `root` over the methods not summarized yet; each group is solved as it
        closes, so callees are done before their callers."""
        if root in self.summaries:
            return
        edges = {root: self.edges(root)}
        order, low = {root: 0}, {root: 0}
        stack, on_stack = [root], {root}
        work = [(root, iter(edges[root]))]
        while work:
            node, rest = work[-1]
            for w in rest:
                if w in self.summaries:
                    continue
                if w not in order:
                    order[w] = low[w] = len(order)
                    edges[w] = self.edges(w)
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, iter(edges[w])))
                    break
                if w in on_stack:
                    low[node] = min(low[node], order[w])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == order[node]:
                    group = []
                    while True:
                        w = stack.pop()
                        on_stack.discard(w)
                        group.append(w)
                        if w == node:
                            break
                    # Pop order is callees first, as far as a cycle has such an order.
                    self.solve_group(group, len(group) > 1 or node in edges[node], edges)

    def solve_group(self, members: list, recursive: bool, edges: dict) -> None:
        if not recursive:
            self.summaries[members[0]] = self.summarize(members[0])
            return
        self.current = frozenset(members)
        callers: dict[tuple, list] = {key: [] for key in members}
        for key in members:
            for w in edges[key]:
                if w in callers:
                    callers[w].append(key)
        try:
            for key in members:
                self.summaries[key] = Summary(None, [], {}, "")
            queue, queued = deque(members), set(members)
            for _ in range(SCC_ROUNDS * len(members)):
                if not queue:
                    break
                key = queue.popleft()
                queued.discard(key)
                new = self.summarize(key)
                changed = _signature(new) != _signature(self.summaries[key])
                self.summaries[key] = new
                if changed:
                    for c in callers[key]:
                        if c not in queued:
                            queued.add(c)
                            queue.append(c)
            settled = not queue
            if not settled:
                for key in members:
                    self.mark_cut(self.nodes[key], "no fixpoint")
                    old = self.summaries[key]
                    self.summaries[key] = Summary(
                        _review(old.ret), [replace(h, taint=_review(h.taint)) for h in old.sinks],
                        {k: _review(v) for k, v in old.fields.items()}, old.cut or "no fixpoint",
                        {i: _review(v) for i, v in old.params_after.items()})
                    self.record_writes(self.summaries[key].fields)
        except _Expired:
            for key in members:
                self.summaries.pop(key, None)     # half solved: never used
            raise
        finally:
            self.current = frozenset()

    # -- applying a summary at a call site -----------------------------

    def own_filtered(self, owner: TypeDecl, meth: Method, ret: Taint | None) -> Taint | None:
        """What a helper returns, with each parameter it strips or can refuse marked."""
        if ret is None:
            return None
        filters = OwnFilters.of(self.index)
        marks = {(o, f"{owner.name}.{meth.name}") for o in ret.origins
                 if o.kind == "param" and filters.filters(owner, meth, int(o.label))}
        return replace(ret, filtered=ret.filtered | marks) if marks else ret

    def statement(self, f, t: TypeDecl, env: TypeEnv, call: dict, hits: list) -> mybatis.Statement | None:
        """The mapper or repository statement behind a call, if any."""
        obj = call.get("obj")
        if obj is None or obj.get("k") in ("this", "super"):
            receiver = t.qualified
        elif obj.get("k") == "call" and obj.get("name") == "getMapper" and len(obj.get("args") or []) == 1:
            decl = self.index.resolve_type(obj["args"][0].get("type") or "", f)
            receiver = None if decl is None else decl.qualified
        else:
            receiver = env.type_of(obj)
        types = [x for x in (receiver, *[owner.qualified for owner, _ in hits]) if x]
        name, n = call.get("name") or "", len(call.get("args") or [])
        if not types:      # no skip list: only names the repo's own mappers splice into SQL match
            return self.statements.by_name(name, n)
        return self.statements.find(types, name, n)

    def statement_hits(self, found: mybatis.Statement, f, t: TypeDecl, m: Method, call: dict,
                       args: list) -> list[SinkHit]:
        out = []
        name, line = call.get("name") or "", call.get("line", 0)
        for splice in found.splices:
            positions = range(len(args)) if splice.args is None else splice.args
            values = []
            for i in positions:
                if found.varargs and i == found.params - 1:
                    values += args[i:]
                elif i < len(args):
                    values.append(args[i])
            value = _join(*values)
            if value is None or value.clean_for("sql"):
                continue
            if splice.review:
                value = _review(value)
            owner = splice.owner or splice.title.rsplit(" ", 1)[-1].partition(".")[0]
            sink = Sink("sql", owner, name, splice.args, "JAVA-INJ-001", "high",
                        title=splice.title, where=splice.where, review=splice.review)
            out.append(SinkHit(sink, value, f.path, line, _Node(t, m).method_key))
        return out

    def apply(self, f, t: TypeDecl, m: Method, env: TypeEnv, writes: dict, call: dict,
              recv: Taint | None, args: list) -> CallOutcome:
        hits, ctor = self.targets(f, t, m, env, call)
        found = named = None
        if call.get("k") != "new":
            found = self.statement(f, t, env, call, hits)
            if not any(_solvable(meth) for _, meth in hits):     # a written method is walked instead
                named = self.statements.by_id(f, t, m, env, call, hits)
        if found is not None and found.read and not any(_solvable(meth) for _, meth in hits):
            out = CallOutcome(None, None, [], True)
        else:
            out = self.apply_methods(f, t, m, env, writes, call, recv, args, hits, ctor)
        if any(rewritten(self.index, call, meth) for _, meth in hits):
            args = [_review(a) for a in args]
        for statements in (found, named):
            if statements is not None:
                out.sink_hits = [*out.sink_hits, *self.statement_hits(statements, f, t, m, call, args)]
        return out

    def apply_methods(self, f, t: TypeDecl, m: Method, env: TypeEnv, writes: dict, call: dict,
                      recv: Taint | None, args: list, hits: list, ctor: bool) -> CallOutcome:
        if call.get("k") == "new":
            self.record_fields(f, call, args, writes)
        elif not hits:
            outcome = self.bean_call(f, t, env, writes, call, recv, args)
            if outcome is not None:
                return outcome
        ready, accessors, unfollowed = [], [], False
        for owner, meth in hits:
            key = _key(owner, meth)
            if _solvable(meth) and key in self.summaries:
                ready.append((owner, meth, self.summaries[key]))
            elif meth.synthetic == "accessor":
                accessors.append((owner, meth))
            else:
                unfollowed = True
        if not ready:
            return CallOutcome(None, None, [], False)

        line = call.get("line", 0)
        caller_own = self.own_classes(t)
        ret = recv_after = stored = None
        cut_ctor = False
        sinks: list[SinkHit] = []
        after: list = [None] * len(args)
        for owner, meth, summary in ready:
            own = self.own_classes(owner)
            label = f"passes through {owner.name}.{meth.name}(...)"
            between = (Hop(f.path, line, label),)

            def sub(value: Taint | None, between: tuple = (), *, meth=meth, own=own,
                    cut=summary.cut or rewritten(self.index, call, meth)):
                out = self.substitute(value, meth, own, caller_own, recv, args, between, call.get("args") or [])
                return _review(out) if cut else out

            value = sub(self.own_filtered(owner, meth, summary.ret))
            written = None
            for k in sorted(summary.fields):
                v = sub(summary.fields[k], between)
                _add(writes, k, v)
                if _owner(k) in own:
                    written = Taint.merge(written, v)
            stored = Taint.merge(stored, written)
            cut_ctor = cut_ctor or bool(summary.cut)
            if written is not None and taint._MUTATOR.match(meth.name):
                recv_after = Taint.merge(recv_after, written)
            if not ctor and self.returns_self(owner, meth):
                value = _join(value, recv, written)
            if value is not None and meth.return_type in _PRIMITIVE_PARAMS:
                value = replace(value, cleansed=ALL)
            ret = Taint.merge(ret, value)
            for h in summary.sinks:
                v = sub(h.taint, between)
                if v is not None and (v.origins or v.truncated) and not v.clean_for(h.sink.cls):
                    sinks.append(self.program_of(replace(h, taint=v), args))
            for i in sorted(summary.params_after):
                if i < len(args) and self.mutable(owner, meth, i):
                    if not (meth.params[i].varargs and len(args) != len(meth.params)):
                        after[i] = Taint.merge(after[i], sub(summary.params_after[i], between))
            if summary.cut:
                through = _join(recv, *args)
                if through is not None:
                    through = _review(through).hop(f.path, line, label)
                    ret = Taint.merge(ret, through)
                    for i in range(min(len(args), len(meth.params))):
                        if self.mutable(owner, meth, i):
                            after[i] = Taint.merge(after[i], through)
        if ctor:
            # When every tainted argument is seen going into a field, the object holds exactly that.
            # Otherwise its value follows the walk's default (review) and only the effects are added.
            through = _join(*args)
            if (call.get("k") == "new" and not (cut_ctor or unfollowed or call.get("anon")) and stored is not None
                    and through is not None and through.origins <= stored.origins):
                return CallOutcome(stored, None, sinks, True, tuple(after))
            return CallOutcome(None, None, sinks, False, tuple(after))
        for owner, meth in accessors:      # a record component among the targets: the walk's accessor value
            value = _join(recv, self.reader(t)(f"{owner.qualified}#{meth.name}"))
            if value is not None and meth.return_type in _PRIMITIVE_PARAMS:
                value = replace(value, cleansed=ALL)
            ret = Taint.merge(ret, value)
        if unfollowed:
            ret = Taint.merge(ret, _review(_join(recv, *args)))
        # A no-argument method of a tainted object (a getter of a request object) hands out its taint.
        if recv is not None and not args and any(x.return_type not in (*_PRIMITIVE_PARAMS, "void")
                                                 for _, x, _ in ready):
            ret = Taint.merge(ret, recv)
        return CallOutcome(ret, recv_after, sinks, True, tuple(after))

    # -- methods the compiler or Lombok writes -------------------------

    def bean_call(self, f, t: TypeDecl, env: TypeEnv, writes: dict, call: dict, recv: Taint | None,
                  args: list) -> CallOutcome | None:
        """A Lombok setter or getter as the field write or read it is; None for any other call."""
        found = _ACCESSOR.match(call.get("name") or "")
        if found is None or len(args) != (1 if found[1] == "set" else 0):
            return None
        obj = call.get("obj")
        if obj is None or obj.get("k") in ("this", "super"):
            decl = t
        else:
            decl = self.index._qualified.get(env.type_of(obj) or "")
        if decl is None:
            return None
        rest = found[2]
        names = [rest[0].lower() + rest[1:], rest, *([call["name"]] if found[1] == "is" else [])]
        hit = next((x for x in (self.index._find_field(decl, n) for n in names) if x is not None), None)
        if hit is None:
            return None
        fld, holder = hit
        if not (_LOMBOK_CLASS.intersection(a.name.rsplit(".", 1)[-1] for a in holder.annotations)
                or _LOMBOK_FIELD.intersection(a.name.rsplit(".", 1)[-1] for a in fld.annotations)):
            return None
        key = f"{holder.qualified}#{fld.name}"
        number = fld.type in _PRIMITIVE_PARAMS
        line = call.get("line", 0)
        if found[1] == "set":
            value = None if number else args[0]
            if value is not None:
                _add(writes, key, value.hop(f.path, line, f"stored in {holder.name}.{fld.name}"))
            return CallOutcome(_join(recv, value), value, [], True)    # the holder is tainted too
        value = _join(recv, self.reader(t)(key))
        if value is not None and number:
            value = replace(value, cleansed=ALL)
        return CallOutcome(value, None, [], True)

    def lombok_parts(self, decl: TypeDecl, n: int) -> list:
        """The fields a constructor Lombok writes takes as its `n` arguments, in order."""
        if self.constructors(decl, n):
            return []
        names = {a.name.rsplit(".", 1)[-1] for a in decl.annotations}
        implied = not any(m.is_constructor for m in decl.methods) and not any(
            x.endswith("ArgsConstructor") for x in names)
        own = [x for x in decl.fields if "static" not in x.modifiers]
        found = []
        if "AllArgsConstructor" in names or (implied and "Value" in names):
            fixed = "Value" in names      # an initialised final field takes no argument
            found.append([x for x in own if x.init is None or not (fixed or "final" in x.modifiers)])
        if "RequiredArgsConstructor" in names or (implied and "Data" in names):
            found.append([x for x in own if x.init is None and (
                "final" in x.modifiers or any(a.name.rsplit(".", 1)[-1] == "NonNull" for a in x.annotations))])
        return next((parts for parts in found if len(parts) == n), [])

    def record_fields(self, f, call: dict, args: list, writes: dict) -> None:
        """`new R(a, b)` writes the component fields of a record, unless a canonical constructor is
        written (a compact one has no parameters and keeps the implicit writes), and the fields of a
        class whose constructor Lombok writes."""
        decl = self.index.resolve_type(call.get("type") or "", f)
        if decl is None or decl.kind not in ("record", "class") or call.get("anon"):
            return
        if decl.kind == "class":
            parts = self.lombok_parts(decl, len(args))
        else:
            parts = decl.record_components
        if decl.kind == "record" and parts and any(
                m.is_constructor and [p.type for p in m.params] == [p.type for p in parts] for m in decl.methods):
            return
        for i, p in enumerate(parts):
            value = _join(*args[i:]) if getattr(p, "varargs", False) else (args[i] if i < len(args) else None)
            if value is not None and p.type not in _PRIMITIVE_PARAMS:
                _add(writes, f"{decl.qualified}#{p.name}",
                     value.hop(f.path, call.get("line", 0), f"stored in {decl.name}.{p.name}"))

    def substitute(self, value: Taint | None, meth: Method, own: frozenset, caller_own: frozenset,
                   recv: Taint | None, args: list, between: tuple, exprs: list) -> Taint | None:
        """A callee value in the caller's terms. A parameter origin becomes that argument's taint
        (a clean argument drops it); a field of the callee's class also takes a tainted receiver."""
        if value is None:
            return None

        def passed(i: int) -> Taint | None:
            if i == len(meth.params) - 1 and meth.params[i].varargs:
                return _join(*args[i:])
            return args[i] if i < len(args) else None

        def host(label: str) -> list:
            if label.isdigit():
                return [passed(int(label))]
            return [_LATER, recv] if recv is not None and _owner(label) in own else [_LATER]

        if any(x.isdigit() and int(x) < len(exprs) and _hostless(exprs[int(x)]) for x in value.host_from or ()):
            value = replace(value, host_from=None)
        value = _settle_host(value, host)
        out = None
        kept = []
        for o in sorted(value.origins, key=taint._origin_key):
            if o.kind == "param":
                actual = passed(int(o.label))
                if actual is not None:
                    out = Taint.merge(out, _compose(actual, value, between, o))
            elif o.kind == "field":
                if recv is not None and _owner(o.label) in own:
                    # An object that is request data filled its own base: that is not configuration.
                    path = replace(value, fixed_host=False, host_from=None) if value.configured else value
                    out = Taint.merge(out, _compose(recv, path, between, o))
                if o.label in self.live or _owner(o.label) in caller_own:
                    kept.append(o)
            else:
                kept.append(o)
        if kept:
            concrete = replace(value, origins=frozenset(kept), filtered=frozenset(x for x in value.filtered if x[0] in kept))
            for h in between:
                concrete = concrete.hop(h.file, h.line, h.text)
            out = Taint.merge(out, concrete)
        if value.truncated:      # origins were dropped: anything passed in may be among them
            out = Taint.merge(out, _join(recv, *args))
            out = replace(value if out is None else out, truncated=True,
                          origins=frozenset() if out is None else out.origins,
                          filtered=frozenset() if out is None else out.filtered)
        return out

    def program_of(self, hit: SinkHit, args: list) -> SinkHit:
        """A command hit whose program is a callee parameter, in the caller's terms."""
        if not hit.program:
            return hit
        actual = _join(*[args[int(i)] for i in sorted(hit.program) if int(i) < len(args)])
        program, sink = frozenset(), hit.sink
        if actual is not None and not actual.clean_for("cmd"):
            if any(o.kind != "param" and (o.kind != "field" or o.label in self.live) for o in actual.origins):
                sink = replace(sink, severity="high")
            else:
                program = frozenset(o.label for o in actual.origins if o.kind == "param")
        return replace(hit, sink=sink, program=program)

    def returns_self(self, owner: TypeDecl, meth: Method) -> bool:
        name = (meth.return_type or "").partition("<")[0].strip()
        found = self.index.resolve_type(name, self.index.file_of(owner)) if name else None
        return found is not None and found.qualified in self.own_classes(owner)

    def mutable(self, owner: TypeDecl, meth: Method, i: int) -> bool:
        """A parameter whose object the callee can change for the caller: any not proven immutable."""
        p = meth.params[i]
        text = p.type.partition("<")[0].strip()
        if p.varargs or text.endswith("]"):
            return True
        repo = self.index.resolve_type(text, self.index.file_of(owner))
        return repo.kind != "enum" if repo is not None else text not in _IMMUTABLE

    # -- the run -------------------------------------------------------

    def add_hit(self, hit: SinkHit) -> None:
        """Flows to one line are kept apart, so a certain one is not spoiled by one needing review."""
        flows = self.hits.setdefault((hit.file, hit.line, hit.sink.rule), {})
        shape = (hit.method_key, _shape(hit.taint))
        old = flows.get(shape)
        if old is not None:
            sink = old.sink
            if taint._SEVERITY.get(hit.sink.severity, 0) > taint._SEVERITY.get(sink.severity, 0):
                sink = hit.sink
            hit = replace(old, sink=sink, taint=Taint.merge(old.taint, hit.taint))
        flows[shape] = hit

    def pick(self, flows: list[SinkHit]) -> SinkHit:
        """The hit of one line: the first certain flow if there is one, else the first flow. It names
        the inputs of every flow of its kind and takes the highest severity of all."""
        good = [h for h in flows if certain(h, self.cut_methods)]
        # a redirect that did not go through a URL builder stays certain beside one that did
        good = [h for h in good if not (h.sink.cls == "redirect" and h.taint.built_url)] or good
        chosen = (good or flows)[0]
        peers = good or [h for h in flows if h.taint.all_filtered == chosen.taint.all_filtered]
        sink = max(flows, key=lambda h: taint._SEVERITY.get(h.sink.severity, 0)).sink
        origins, filtered = set(chosen.taint.origins), set(chosen.taint.filtered)
        for h in peers:
            filtered |= h.taint.filtered
            for o in sorted(h.taint.origins, key=taint._origin_key):
                if len(origins) < taint.MAX_ORIGINS:
                    origins.add(o)
        return replace(chosen, sink=sink, taint=replace(
            chosen.taint, origins=frozenset(origins), filtered=frozenset(x for x in filtered if x[0] in origins)))

    def run_seed(self, seed: Seed, late: bool = False) -> None:
        """Walk an entry method with its real taint. `late` is for one the time budget left
        unfinished: its own body is still walked, with the callee summaries already solved, and
        everything from it needs review."""
        t = self.types.get((seed.file, seed.type_q))
        if t is None:
            return
        m = seed.method
        if m.body is None:
            return
        if not late:
            self.solve_from(self.node(t, m))
        seeds = {p.name: seed.params[i] for i, p in enumerate(m.params) if i in seed.params}
        if advised(self.index, m):
            seeds = {name: _review(value) for name, value in seeds.items()}
        facts, writes = (self.walk_now if late else self.walk)(t, m, seeds)
        found, cut = facts.sink_hits, _OUT_OF_TIME if late else facts.cut
        if cut:
            if not late:          # the note on the time budget counts these instead
                self.mark_cut(_Node(t, m), cut)
            found = [replace(h, taint=_review(h.taint)) for h in found]
            writes = {k: _review(v) for k, v in writes.items()}
        self.record_writes(writes)
        for h in found:
            self.add_hit(h)

    def field_readers(self) -> list[tuple]:
        """The methods that name a tainted field, or call (by name) one that does, in file and line order."""
        if not self.live:
            return []
        users: dict[str, list[tuple]] = {}      # identifier -> methods spelling it
        for t in self.types.values():
            for m in t.methods:
                if _solvable(m):
                    key = self.node(t, m)
                    for name in _mentions(t, m):
                        users.setdefault(name, []).append(key)
        names = sorted({k.rpartition("#")[2] for k in self.live})
        names += [prefix + n[0].upper() + n[1:] for n in names for prefix in ("get", "is")]   # Lombok getters
        seen, found = set(names), set()
        while names:
            self.check_time()
            for key in users.get(names.pop(), ()):
                if key in found:
                    continue
                found.add(key)
                node = self.nodes[key]
                name = node.t.name if node.m.is_constructor else node.m.name
                if name not in seen:
                    seen.add(name)
                    names.append(name)
        return sorted(found)

    def field_sinks(self) -> None:
        """A summary's sink that reads a tainted field is a hit however the method is run."""
        for key in sorted(self.summaries):
            for h in self.summaries[key].sinks:
                origins = frozenset(o for o in h.taint.origins if o.kind == "field")
                if origins and (h.taint.truncated or any(o.label in self.live for o in origins)):
                    self.add_hit(replace(h, taint=replace(h.taint, origins=origins)))

    def resolve_fields(self) -> dict[str, Taint]:
        """What each written field holds once writes from other fields are followed."""
        out: dict[str, Taint] = {}
        readers: dict[str, list[str]] = {}
        for k in sorted(self.writes):
            for o in sorted(self.writes[k].origins, key=taint._origin_key):
                if o.kind == "field":
                    readers.setdefault(o.label, []).append(k)
        queue = sorted(self.writes, reverse=True)
        queued = set(queue)
        while queue:
            key = queue.pop()
            queued.discard(key)
            value = Taint.merge(out.get(key), self.resolve(self.writes[key], out))
            if _shape(value) != _shape(out.get(key)):
                out[key] = value
                for r in readers.get(key, ()):
                    if r not in queued:
                        queued.add(r)
                        queue.append(r)
        return out

    def resolve(self, value: Taint, fields: dict[str, Taint]) -> Taint | None:
        """`value` with every field origin replaced by what the field holds."""
        # a parameter still open here belongs to a caller nobody knows
        value = _settle_host(value, lambda label: [value if label.isdigit() else fields.get(label)])
        concrete = frozenset(o for o in value.origins if o.kind not in _SYMBOLIC)
        out = replace(value, origins=concrete,
                      filtered=frozenset(x for x in value.filtered if x[0] in concrete)) if concrete else None
        for o in sorted(value.origins, key=taint._origin_key):
            if o.kind == "field" and o.label in fields:
                out = Taint.merge(out, _compose(fields[o.label], value, (), o))
        if out is None and value.truncated:      # a dropped origin may be the tainted one
            out = replace(value, origins=frozenset(), filtered=frozenset())
        return out


def solve(model, seeds: list[Seed], fields: dict[str, Taint] | None = None) -> SolveResult:
    """Every sink the seeds' taint reaches, one hit per file, line and rule. A hit with
    `via_unknown`, `truncated` or a method in `cut_methods` needs review. `fields` ("Type#name") hold
    taint from the start: the ones the framework fills from the request."""
    solver = _Solver(model)
    for key, value in sorted((fields or {}).items()):
        solver.writes[key] = value
        solver.live.add(key)
    ordered = sorted(seeds, key=lambda s: (s.file, s.method.line, s.type_q, s.method.name))
    notes: list[str] = list(solver.statements.notes)
    done = 0

    def run_pass() -> None:
        nonlocal done
        solver.summaries.clear()
        done = 0
        for seed in ordered:
            solver.run_seed(seed)
            done += 1
        for key in solver.field_readers():
            solver.solve_from(key)
        solver.field_sinks()

    try:
        for _ in range(_FIELD_PASSES):
            run_pass()
            tainted = set(solver.resolve_fields())
            if tainted <= solver.live:
                break
            solver.live |= tainted
        else:
            notes.append("taint analysis stopped following fields after "
                         f"{_FIELD_PASSES} passes: some field flows may be missing")
    except _Expired:
        unfinished = ordered[done:]
        for seed in unfinished:
            solver.cut_methods.setdefault(f"{seed.type_q}#{seed.method.name}:{seed.method.line}", _OUT_OF_TIME)
        # What such a method reaches in its own body is still reported, within a tenth more time.
        grace = time.monotonic() + max(5.0, SOLVE_SECONDS / 10)
        for seed in unfinished:
            if time.monotonic() >= grace:
                break
            solver.run_seed(seed, late=True)
        if unfinished:
            notes.append(f"taint analysis stopped at the time budget: {len(unfinished)} entry methods not finished")
        else:
            notes.append("taint analysis stopped at the time budget: methods that read tainted fields "
                         "were not all analysed")
        solver.field_sinks()
    else:
        # A field nothing tainted writes still weakens what it is merged with (`root.resolve(name)`
        # loses the name's cleansing). Now that the tainted fields are known, solve again without it.
        if solver.quiet_read and solver.cleaned and solver.hits:
            first = (solver.hits, solver.writes, solver.cut_methods, solver.cut_names)
            solver.hits, solver.cut_methods, solver.cut_names = {}, {}, {}
            solver.writes, solver.strict = dict(sorted((fields or {}).items())), True
            try:
                run_pass()
            except _Expired:      # keep the first answer: it only reports more
                solver.hits, solver.writes, solver.cut_methods, solver.cut_names = first

    fields = solver.resolve_fields()
    hits = []
    for key in sorted(solver.hits):
        flows = []
        for hit in solver.hits[key].values():
            value = solver.resolve(hit.taint, fields)
            if value is not None and not value.clean_for(hit.sink.cls):
                flows.append(replace(hit, taint=value))
        if flows:
            hits.append(solver.pick(flows))
    for key, name in sorted(solver.cut_names.items()):
        reason = solver.cut_methods[key]
        if reason == "no fixpoint":
            notes.append(f"taint analysis did not settle for {name} (no fixpoint): "
                         "any finding through it is REVIEW, and flows may be missing")
        else:
            notes.append(f"taint analysis could not finish {name} ({reason}): findings through it are REVIEW; "
                         "sinks in the part that was not read are not reported")
    return SolveResult(hits, notes, {k: solver.cut_methods[k] for k in sorted(solver.cut_methods)})
