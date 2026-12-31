"""Following values across functions and files.

A function is walked again for what its caller gives it: the values of its parameters, of the globals it names, and,
for an included file, of the variables the two share. What comes out, the `Summary`, is what reaches the return value,
a by-reference parameter, a global, a property of the object or a dangerous call, with the sources of the inputs left
open. It is kept by (function, what is known of the inputs), so callers that give the same kind of value share it.

Every function is also walked on its own, parameters unknown. Properties are the one thing that does not travel with a
call: all writes to them are collected over the whole project, and the functions that read one are walked again.
Keys of superglobals that the project gives other values than raw input are collected the same way, under the name
"\\0_GET" (and so on) in the place of the class.

Calls are followed `DEPTH` deep and not back into a group of functions that call each other. A call that is not
followed, and one that may run one of several functions, is never certain and never safe.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field, replace

from checks.php.flow import _HEADER, _TYPE, CANDIDATES, Hit, _named, _run, _soft, _Spent, _Walker, array_of, made, number
from checks.php.order import ordered
from checks.php.parse import _preorder, node_text
from checks.php.project import _BUILTIN_PREFIXES, _BUILTINS, _CALLS, _CLASSES, _INCLUDES, Budget, Func, Project
from checks.php.tables import (BY_REF, BY_REF_REST, ENV_ARRAYS, NUMBER_TYPES, OBJECT_MARKS, SERVER_ARRAYS, SQL_FACADE,
                               SQL_METHODS, SQL_RAW_METHODS, SUPERGLOBALS, XSS_USES, Use)
from checks.php.values import (LOST, PLAIN, PLAIN_VALUE, TAINTED, UNKNOWN, UNKNOWN_STATE, Value, collapse, escaped_uses, fold,
                               is_number, join, lit, safe_for)

DEPTH = 5               # calls followed from a function; CODE_REVIEW_PHP_DEPTH changes it
_MOST_DEPTH = 1_000
_GENERAL, _COARSE = 24, 48      # kinds of input of one function, after which less is told apart
_PER_SINK = 40          # values kept apart for one dangerous call in one summary
_CHAIN = 8              # function names kept of the way to it
_NESTING = 3            # arrays in arrays whose elements stay known across a call
_DEEP = 20              # with this many calls left or more, how many are left is not told apart (a raised setting)
_PASSES = 3             # over the functions that read properties
_LINE = re.compile(r"\(line (\d+)\)")
_NOT_SHARED = SUPERGLOBALS | SERVER_ARRAYS | ENV_ARRAYS | {"this", "GLOBALS", "_SESSION"}
_SQL_USES = frozenset({Use.SQL, Use.SQL_QUOTED})
_SEPARATE = frozenset({"function_definition", "method_declaration", "anonymous_class", *_CLASSES})
_TOLD = OBJECT_MARKS | {"mixed", "array", "num", "lost", "quotes", "dbconn", "process", "folded", "built", "generated",
                        "measure", "json", "escaped", "files", "bag", "fetched", "record",
                        "dated"}


def depth_limit() -> int:
    try:
        found = int(os.environ.get("CODE_REVIEW_PHP_DEPTH", DEPTH))
    except ValueError:
        return DEPTH
    return min(found, _MOST_DEPTH) if found >= 0 else DEPTH


@dataclass
class Summary:
    returns: Value = field(default_factory=lambda: lit(""))
    # ("ref", parameter), ("global", name), ("var", name shared by an include), ("prop", class, name) -> value;
    # ("add", class, name) for what is added to a property rather than assigned to it
    writes: dict = field(default_factory=dict)
    hits: list = field(default_factory=list)        # of `flow.Hit`, also those in the functions called from here
    height: int = 0                 # how deep the calls below went
    cut: bool = False               # the depth limit was met somewhere below
    reads: frozenset = frozenset()          # (class, property) read here or below
    unfinished: bool = False        # the budget of the walk ran out
    short: bool = False             # that, or the limit of the scan was met, here or somewhere below
    closures: frozenset = frozenset()       # start bytes of the closures walked with it
    # what every way out says about the type of the page: no HTML, HTML, nothing, or `flow._UNSURE`, `flow._HEADER`
    plain_type: bool | str | None = None


def summary(func: Func, project: Project, depth: int | None = None) -> Summary:
    """What one function does with its parameters unknown, following its calls."""
    engine = Engine(project, depth_limit() if depth is None else depth)
    return _run(engine.compute(func, {}, {}, None, engine.depth, True))


def at(source: str | None, rel: str) -> str | None:
    """The source with its file, when it does not name one yet."""
    if source is None or source.startswith("\0"):
        return source
    return _LINE.sub(lambda m: f"({rel} line {m[1]})", source, count=1)


def _map(value: Value, source, params, level: int = 0) -> Value:
    """The value with other sources and parameters. Elements of arrays deep inside arrays are forgotten."""
    if (value.source is None and not value.params and not value.marks and not value.parts and value.keys is None
            and value.items is None and value.fields is None and value.each is None):
        return value        # there is nothing to change, which is most of what files that include each other share
    parts = tuple(_map(p, source, params, level) for p in value.parts)
    deeper = level < _NESTING

    def one(found):
        return _map(found, source, params, level + 1)

    def pairs(found):
        return tuple((k, one(v)) for k, v in found) if found is not None and deeper else None

    fields = pairs(value.fields)
    return replace(value, source=None if value.source is None else source(value.source), params=params(value.params),
                   marks=frozenset(m for m in value.marks if not (isinstance(m, tuple) and m[0] == "param")),
                   parts=parts, keys=one(value.keys) if value.keys is not None and deeper else None,
                   items=tuple(map(one, value.items)) if value.items is not None and deeper else None,
                   fields=fields, each=pairs(value.each), closed=value.closed and (deeper or value.fields is None))


def _general(value: Value, level: int) -> Value:
    """Less of an input, so that a function called with very many different values is not walked for each."""
    if level > 1 and value.parts:
        value = replace(collapse(value), keys=None, fields=None, each=None)
    if value.state == PLAIN and not value.parts and value.const not in (None, "") and "\\" not in value.const:
        return Value(PLAIN, marks=value.marks & {"quotes", "array", "callable"})
    if level > 1:
        return Value(value.state, value.source, safe=value.safe, maybe=value.maybe, params=value.params,
                     marks=value.marks & _TOLD)
    return value


def _tainted(value: Value) -> bool:
    return value.state == TAINTED and not is_number(value)


def _depends(value: Value) -> bool:
    """Whether what a caller gives has any part in the value."""
    todo = [value]
    while todo:
        current = todo.pop()
        if current.params or current.source is not None and current.source.startswith("\0"):
            return True
        todo.extend(current.parts)
    return False


def _own(value: Value) -> bool:
    """A value that the program wrote itself, other than the empty one that stands for "none yet"."""
    return value.state == PLAIN and value.const != ""


def _outermost(func: Func) -> Func:
    while func.closure and func.outer is not None:
        func = func.outer
    return func


class Engine:
    def __init__(self, project: Project, depth: int, budget: Budget | None = None, steps: int | None = None,
                 library_steps: int | None = None):
        self.project, self.depth, self.budget = project, depth, budget
        self.steps = steps                  # nodes that may be walked in all, or None
        self.library_steps = library_steps  # after which no function of a library is begun: the rest is for the app
        self.walked = 0
        self.table: dict | None = None      # (class, property) -> everything written to it
        self.assigned: dict = {}            # the same without what was added to what it held
        self.memo: dict = {}                # function -> {inputs: [(depth left, Summary)]}
        self.places: set = set()            # "file:line" of the calls that were not followed
        self.unfinished: set = set()        # "file:line" of the functions whose walk ran out
        self.unsure_classes: set = set()    # a method was not walked to the end
        self.checked: set = set()           # (class, property) that some check looks at
        self.mixed: set = set()             # (class, property) that a caller also gave a value of the program's own
        self.appended: set = set()          # (class, property) that something is added to
        self.late: set = set()              # files with a call that was not followed, the time being spent
        self.incomplete = False             # some function was not walked at all
        self._components: dict = {}         # function -> the number of its group of mutual callers
        self._edges: dict = {}
        self._shared: dict = {}
        self._named_in: dict = {}
        self._doubtful: dict = {}
        self._values: dict = {}             # (class, property) -> what reading it gives, under `table`

    # ------------------------------------------------------------ the whole project

    def run(self) -> tuple[dict, list]:
        """({function: its Summary walked on its own}, files that were not reached)."""
        results: dict = {}
        left: list = []
        for rel in ordered(self.project, self.project.bundled):
            walked: set = set()
            for func in self.project.files[rel].funcs:
                if func.unread or func.abstract or func.closure and func.node.start_byte in walked:
                    continue
                if self._spent(rel):
                    left.append(rel)
                    break
                results[func] = found = _run(self.compute(func, {}, {}, None, self.depth, True))
                walked |= found.closures
        self.incomplete = bool(left)
        table: dict = {}
        assigned: dict = {}
        for turn in range(_PASSES):
            before, before_assigned = table, assigned
            while True:
                table, assigned = self._collect(results, ("prop", "add")), self._collect(results, ("prop",))
                changed = {key for now, old in ((table, before), (assigned, before_assigned))
                           for key in now.keys() | old.keys() if now.get(key) != old.get(key)}
                if turn and not changed:
                    again = []
                    break
                self.table, self.assigned, self._values = table, assigned, {}
                again = [f for f, found in results.items()
                         if (any(key[:2] in changed for key in found.reads) if turn
                             else any(self._property(*key) is not None for key in found.reads))]
                # those that will not be walked again change the table, before the others read it
                if not any([self._outdated(results[f]) for f in again if self._spent(f.file)]):
                    break
            if not again:
                break
            for groups in self.memo.values():       # what read a property was worked out without it
                for key, entries in list(groups.items()):
                    groups[key] = [e for e in entries if all(self._property(*read) is None for read in e[1].reads)]
            for func in again:
                if self._spent(func.file):
                    left.append(func.file)
                    continue
                results[func] = _run(self.compute(func, {}, {}, None, self.depth, True))
        return results, sorted(set(left) | self.late)

    def _spent(self, begun: str | None = None) -> bool:
        """Whether nothing more is walked; with a file, whether no function of it is begun."""
        limit = self.library_steps if begun in self.project.bundled else self.steps
        if limit is not None and self.walked > limit:
            return True
        return self.budget is not None and self.budget.spent()

    def _in_time(self, walker: _Walker) -> None:
        """No function gets more time than is left of that for the whole walk."""
        if self.budget is not None:
            walker.end = min(walker.end, self.budget.end)

    def _outdated(self, found) -> bool:
        """For a function that should be walked again and is not: what it keeps in properties may be something else
        by now. Whether that changed anything."""
        changed = False
        for key, value in found.writes.items():
            if key[0] in ("prop", "add") and (new := join(value, LOST)) != value:
                found.writes[key], changed = new, True
        return changed

    def _collect(self, results: dict, kinds: tuple) -> dict:
        table: dict = {}
        for func, found in results.items():
            for key, value in found.writes.items():
                if key[0] not in kinds:
                    continue
                kept = f", kept in ->{key[2]}"
                value = _map(value, lambda s: s if ", kept in " in s else (at(s, func.file) + kept)[:200],
                             lambda p: p)
                table[key[1:]] = join(table[key[1:]], value) if key[1:] in table else value
        return table

    # ------------------------------------------------------------ one walk

    def compute(self, func: Func, seeds: dict, captured: dict, all_args: Value | None, remaining: int,
                root: bool = False):
        """A generator for `flow._run`: walks `func` and gives its Summary."""
        walker = _Walker(self.project, self.project.files[func.file])
        walker.engine, walker.remaining, walker.seeded, walker.all_args = self, remaining, seeds, all_args
        walker.out_names = self._out_names(func)
        self._in_time(walker)
        closures, unfinished, plain_type = set(), False, None
        try:
            yield walker.function(func, dict(captured))
            plain_type = walker.out_type
            walker.main, walker.seeded, walker.all_args = False, {}, None
            while walker.queue:
                closure = walker.queue.popleft()
                closures.add(closure.node.start_byte)
                if not closure.unread:
                    yield walker.function(closure, walker.captured[closure.node.start_byte])
        except Exception as ex:
            unfinished = True
            line = func.node.start_point[0] + 1
            if isinstance(ex, _Spent):
                self.unfinished.add(f"{func.file}:{line}")
            else:
                self.project.failed.add("following the values of a function", f"the rest of {func.qualname}"
                                        f"{'' if func.name.startswith('{') else '()'} ({func.file}:{line})", ex)
            if func.cls is not None:
                self.unsure_classes.add(self._family(func.cls))
                self._values = {}
        self.walked += walker.steps
        hits = [h for h in walker.hits.values() if not safe_for(h.value, h.use)] + list(walker.deep.values())
        returns = walker.returns if walker.returns is not None else lit("")
        if unfinished:      # what was not reached may give anything
            returns = join(returns, UNKNOWN)
        writes = dict(walker.writes)
        for name, value in walker.outputs.items():
            if unfinished:
                value = join(value, UNKNOWN)
            kind = "var" if func.node.type == "program" else "global" if name in walker.declared_global else "ref"
            writes[(kind, name)] = value
        if not root:
            def here(source):
                return at(source, func.file)

            def given(source):
                if source.startswith("\0") or func.node.type == "program" or func.closure:
                    return at(source, func.file)
                return f"{at(source, func.file)}, returned by {func.qualname}()"[:200]

            quoted = any("quotes" in v.marks for v in (*seeds.values(), *captured.values()))
            hits = [replace(h, value=_map(h.value, here, lambda p: p)) for h in hits
                    if quoted or _depends(h.value)]
            returns = _map(returns, given, lambda p: p)
            writes = {key: _map(value, here, lambda p: p) for key, value in writes.items()
                      if key[0] not in ("prop", "add") or _depends(value)}
        return Summary(returns, writes, hits, walker.height, walker.cut, frozenset(walker.reads), unfinished,
                       unfinished or walker.short, frozenset(closures), plain_type)

    def _out_names(self, func: Func) -> frozenset:
        """The variables of a function that its caller sees."""
        if func.node.type == "program":
            return self.shared_names(func.file)
        found = self.project._variables_of(func).declared_global
        return frozenset({p.name for p in func.params if p.by_ref} | found) - _NOT_SHARED

    def shared_names(self, rel: str) -> frozenset:
        """The variables that a file, and the files it includes, name outside every function."""
        found = self._shared.get(rel)
        if found is not None:
            return found
        names: set = set()
        seen, todo = {rel}, [rel]
        while todo:
            own, targets = self._names_in(todo.pop())
            names |= own
            for target in targets:
                if target not in seen:
                    seen.add(target)
                    todo.append(target)
        found = self._shared[rel] = frozenset(names - _NOT_SHARED)
        return found

    def _names_in(self, rel: str) -> tuple:
        """(the variables a file names outside every function, the files it includes there)."""
        found = self._named_in.get(rel)
        if found is None:
            names: set = set()
            targets: dict = {}
            file = self.project.files[rel]
            skip_to = 0
            for node, _ in _preorder(file.tree.root):
                if node.start_byte < skip_to:
                    continue
                if node.type in _SEPARATE:
                    skip_to = node.end_byte
                elif node.type == "variable_name":
                    names.add(node_text(file.tree, node)[1:])
                elif node.type in _INCLUDES:
                    target = self.project.include_target(node, file)
                    if target is not None:
                        targets[target] = None
            found = self._named_in[rel] = frozenset(names), tuple(targets)
        return found

    # ------------------------------------------------------------ one call

    def include(self, caller: _Walker, node, rel: str, shared: dict):
        """(what the file returns, [(name, value, None)]) for an include, or None when it was not followed."""
        return self.follow(caller, node, self.project.files[rel].top, [], [], captured=shared)

    def follow(self, caller: _Walker, node, func: Func, values: list, nodes: list, *, soft: bool = False,
               holder: Value | None = None, captured: dict | None = None):
        """A generator: what a call of `func` gives, (returns, [(variable, value, node to assign it to)]); None when
        it was not followed, or when `soft` says that it is only one of the functions that may run. The hits and the
        property writes of the function are added to the caller."""
        body = func.node if func.node.type == "program" else func.node.child_by_field_name("body")
        if func.unread or func.abstract or body is None or self.project.files[func.file].tree.is_unread(body) \
                and func.node.type != "program":
            return None
        seeds, all_args, places = self._bind(caller, func, values, nodes)
        shared = captured or {}
        if func.node.type != "program" and not func.closure:
            for name in self.project._variables_of(func).declared_global - _NOT_SHARED:
                if caller.top or name in caller.declared_global:
                    seeds[name] = caller.read(name)
        given = [*seeds.values(), *shared.values()] + ([] if holder is None else [holder])
        tainted = [v for v in given if _tainted(v)]
        place = f"{caller.file.rel}:{node.start_point[0] + 1}"
        remaining = caller.remaining - 1
        if self._spent():
            self.late.add(caller.file.rel)
            caller.short = True
            return None
        if remaining < 0 or self._recursive(caller.func, func):
            self.places.add(place)
            caller.cut |= caller.remaining <= 0
            if caller.remaining < 0 or not tainted:
                return None
            soft, remaining = True, -1      # walked once, without following anything: REVIEW at what it reaches
            cut = True
        else:
            cut = False

        labels: list = []

        def placeholder(source):
            if source not in labels:
                labels.append(source)
            return f"\0{labels.index(source)}"

        def abstract(value):
            return _map(value, placeholder, lambda p: frozenset())

        inputs = {name: abstract(value) for name, value in seeds.items()}
        shared_inputs = {name: abstract(value) for name, value in shared.items()}
        rest = None if all_args is None else abstract(all_args)
        groups = self.memo.setdefault(func, {})
        key = (tuple(inputs.items()), tuple(sorted(shared_inputs.items())), rest)
        if key not in groups and len(groups) >= _GENERAL:
            level = 2 if len(groups) >= _COARSE else 1
            inputs = {n: _general(v, level) for n, v in inputs.items()}
            shared_inputs = {n: _general(v, level) for n, v in shared_inputs.items()}
            rest = None if rest is None else _general(rest, level)
            key = (tuple(inputs.items()), tuple(sorted(shared_inputs.items())), rest)
        entry = next((s for r, s in groups.get(key, ())
                      if r == remaining or r >= _DEEP and remaining >= _DEEP
                      or not s.cut and r >= 0 and remaining >= s.height), None)
        if entry is None:
            start = time.monotonic()
            names = frozenset
            entry = yield self.compute(func, {n: replace(v, params=names({n})) for n, v in inputs.items()},
                                       {n: replace(v, params=names({n})) for n, v in shared_inputs.items()},
                                       rest, remaining)
            caller.end += time.monotonic() - start      # the callee's time is its own, within that of the scan
            self._in_time(caller)
            groups.setdefault(key, []).append((remaining, entry))
        if not cut:
            caller.height = max(caller.height, entry.height + 1)
            caller.cut |= entry.cut
        caller.reads |= entry.reads
        caller.short |= entry.short

        sources = {name: value.params for name, value in (*seeds.items(), *shared.items())}
        quiet = caller.env.data.get(_TYPE) is True      # what is printed from here on is no page

        def real(value):
            return _map(value, lambda s: labels[int(s[1:])] if s.startswith("\0") else s,
                        lambda p: frozenset().union(*(sources.get(name, ()) for name in p)))

        name = func.file if func.node.type == "program" else f"{func.qualname}()"
        for hit in entry.hits:
            value = real(hit.value)
            if soft:
                value = _soft(value)
            if not safe_for(value, hit.use) and not (hit.use in XSS_USES and (quiet or caller.script)):
                self._add(caller, replace(hit, value=value, chain=(name, *hit.chain)[:_CHAIN]))
        for written, value in entry.writes.items():
            if written[0] in ("prop", "add"):
                value = _soft(real(value)) if soft else real(value)
                old = caller.writes.get(written)
                caller.writes[written] = value if old is None else join(old, value)
                if _depends(entry.writes[written]) and _own(value):
                    self.mixed.add(written[1:])
        if soft:
            return None
        if entry.plain_type == _HEADER:
            caller.another_type()
        elif entry.plain_type is not None:
            caller.env.set(_TYPE, entry.plain_type)

        def known(value):
            """A tainted value that was not understood on the way is still there."""
            if value.state == UNKNOWN_STATE and tainted:
                return join(value, _soft(made(tainted)))
            return value

        outputs = []
        for written, value in entry.writes.items():
            if written[0] == "ref" and written[1] in places:
                outputs.append((written[1], known(real(value)), places[written[1]]))
            elif written[0] in ("global", "var"):
                outputs.append((written[1], real(value), None))
        return known(real(entry.returns)), outputs

    def not_followed(self, walker: _Walker, node) -> None:
        self.places.add(f"{walker.file.rel}:{node.start_point[0] + 1}")

    def check(self, walker: _Walker, name: str) -> None:
        """A check looks at `$this->name`: what was written to it may not be what is used."""
        cls = walker.func.cls
        if cls is not None and cls.kind != "trait":
            self.checked.add((self._family(cls), name))

    def _add(self, caller: _Walker, hit: Hit) -> None:
        sink = (hit.func.file, hit.node.start_byte, hit.node.end_byte, hit.use)
        key = (*sink, hit.value)
        old = caller.deep.get(key)
        if old is not None:
            if (len(hit.chain), hit.chain) < (len(old.chain), old.chain):
                caller.deep[key] = hit
            return
        caller.deep_count[sink] = caller.deep_count.get(sink, 0) + 1
        if caller.deep_count[sink] > _PER_SINK:
            last = next(k for k in reversed(caller.deep) if k[:4] == sink)
            hit = replace(hit, value=join(caller.deep.pop(last).value, hit.value))
            key = last
        caller.deep[key] = hit

    def _bind(self, caller: _Walker, func: Func, values: list, nodes: list) -> tuple[dict, Value | None, dict]:
        """({parameter: the value it gets}, all that was passed, {by-reference parameter: the node passed to it})."""
        positional, named, spread = [], {}, None
        for i, value in enumerate(values):
            node = nodes[i] if i < len(nodes) else None
            if node is not None and node.type == "variadic_unpacking":
                spread = value
                break
            label = None
            if node is not None and node.parent is not None and node.parent.type == "argument":
                label = node.parent.child_by_field_name("name")
            if label is not None:
                named[caller.text(label)] = (value, node)
            else:
                positional.append((value, node))
        seeds, places = {}, {}
        for i, param in enumerate(func.params):
            node = None
            if param.variadic:
                rest = [v for v, _ in positional[i:]] + ([] if spread is None else [spread])
                value = None
                for found in rest:
                    value = found if value is None else join(value, found)
                value = Value(PLAIN, marks=frozenset({"array"}), items=()) if value is None else array_of(fold(value))
            elif param.name in named:
                value, node = named[param.name]
            elif i < len(positional):
                value, node = positional[i]
            elif spread is not None:
                value = spread
            else:
                value = None
                if param.default is not None:
                    value = caller._literal_value(self.project.files[func.file].tree, param.default)
                value = UNKNOWN if value is None else value
            kind = (param.type or "").lower()
            if param.type in NUMBER_TYPES and not param.variadic:
                value = number(value)
            elif kind == "string":
                value = caller.texted(value)
            elif kind == "closure":
                value = Value(safe=frozenset({Use.CODE}))
            seeds[param.name] = value
            if param.by_ref and node is not None and node.type in ("variable_name", "subscript_expression",
                                                                  "member_access_expression"):
                places[param.name] = node
        passed = None
        for value, _ in positional[:16]:
            passed = value if passed is None else join(passed, value)
        if spread is not None:
            passed = spread if passed is None else join(passed, spread)
        return seeds, None if passed is None else array_of(fold(passed)), places

    # ------------------------------------------------------------ functions that call each other

    def _recursive(self, caller: Func, func: Func) -> bool:
        """Whether the two call each other. A closure that its own function calls does not."""
        return not func.closure and self._component(_outermost(caller)) == self._component(func)

    def _calls(self, func: Func) -> list:
        """The functions that this one calls or includes, as far as that is written."""
        found = self._edges.get(func)
        if found is not None:
            return found
        file = self.project.files[func.file]
        out: dict = {}
        skip_to = 0
        for node, depth in _preorder(func.node):
            if node.start_byte < skip_to:
                continue
            if depth and node.type in _SEPARATE:
                skip_to = node.end_byte
            elif node.type in _CALLS:
                scope = self.project.scope_at(file, node)
                target = self.project.resolve_call(node, scope)
                if target.kind == "project" and target.func is not None:
                    out[target.func] = None
                elif target.kind == "unresolved" and not target.cut and len(target.candidates) <= CANDIDATES:
                    out.update(dict.fromkeys(target.candidates))
            elif node.type in _INCLUDES:
                rel = self.project.include_target(node, file)
                if rel is not None:
                    out[self.project.files[rel].top] = None
        found = self._edges[func] = list(out)
        return found

    def _component(self, start: Func) -> int:
        """The number of the group of functions that reach each other (Tarjan, without recursion)."""
        if start in self._components:
            return self._components[start]
        index, low, stack, on_stack = {start: 0}, {start: 0}, [start], {start}
        todo = [(start, iter(self._calls(start)))]
        while todo:
            func, rest = todo[-1]
            following = next(rest, None)
            if following is not None:
                if following in self._components:
                    continue
                if following not in index:
                    index[following] = low[following] = len(index)
                    stack.append(following)
                    on_stack.add(following)
                    todo.append((following, iter(self._calls(following))))
                elif following in on_stack:
                    low[func] = min(low[func], index[following])
                continue
            todo.pop()
            if todo:
                low[todo[-1][0]] = min(low[todo[-1][0]], low[func])
            if low[func] == index[func]:
                nth = len(self._components)
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    self._components[member] = nth
                    if member is func:
                        break
        return self._components[start]

    # ------------------------------------------------------------ properties

    def _family(self, cls) -> str:
        """The name of the topmost class of the project that this one comes from: its objects share properties."""
        seen = set()
        while cls.parent and cls not in seen:
            seen.add(cls)
            parent = self.project.cls(cls.parent)
            if parent is None:
                break
            cls = parent
        return cls.name.lower()

    def write(self, walker: _Walker, cls, name: str, value: Value, added: bool = False) -> None:
        if cls.kind == "trait":
            return
        key = ("add" if added else "prop", self._family(cls), name)
        if added:
            self.appended.add(key[1:])
        old = walker.writes.get(key)
        walker.writes[key] = value if old is None else join(old, value)
        mine = walker.func.cls
        if _own(value) and (mine is None or self._family(mine) != key[1]):
            self.mixed.add(key[1:])

    def replaced(self, walker: _Walker, name: str, key: str, value: Value) -> None:
        """The project gives this element of a superglobal (`*`: any) a value of its own."""
        if key != "*":
            if value.state == TAINTED and not escaped_uses(value) and not value.maybe:
                return
        # for every key: only when what is put back is escaped or a number, not merely something not understood
        elif value.state != TAINTED or not (escaped_uses(value) or value.maybe and value.maybe <= _SQL_USES):
            return
        found = ("prop", "\0" + name, key)
        old = walker.writes.get(found)
        walker.writes[found] = value if old is None else join(old, value)

    def is_replaced(self, walker: _Walker, name: str, key: str) -> bool:
        walker.reads.add(("\0" + name, key, ""))
        return self.table is not None and ("\0" + name, key) in self.table

    def base(self, walker: _Walker, name: str) -> Value | None:
        """What `$this->name` holds by its default and by plain assignment."""
        cls = walker.func.cls
        if cls.kind == "trait" or walker.func.static or self.project._rebound(walker.func):
            return None
        family = self._family(cls)
        walker.reads.add((family, name, cls.name.lower()))
        return self._value_of(family, name, cls.name.lower(), self.assigned)

    def prop(self, walker: _Walker, name: str) -> Value | None:
        """What `$this->name` holds as far as the whole project says; None: nothing is known of it."""
        func = walker.func
        if func.cls is None or func.cls.kind == "trait" or func.static or self.project._rebound(func):
            return None
        family = self._family(func.cls)
        walker.reads.add((family, name, func.cls.name.lower()))
        return self._property(family, name, func.cls.name.lower())

    def _property(self, family: str, name: str, cls_name: str) -> Value | None:
        if family.startswith("\0"):
            return PLAIN_VALUE if self.table is not None and (family, name) in self.table else None
        if self.table is None:
            return None
        key = (family, name, cls_name)
        if key not in self._values:
            self._values[key] = self._value_of(family, name, cls_name, self.table)
        return self._values[key]

    def _value_of(self, family: str, name: str, cls_name: str, table: dict) -> Value | None:
        cls = self.project.cls(cls_name)
        if cls is None:
            return None
        written = table.get((family, name))
        if written is not None and ((family, name) in self.checked
                                    or (family, name) in self.mixed and (family, name) not in self.appended):
            written = _soft(written)
        declared = self.project._prop(cls, name)
        closed = (declared is not None and declared.visibility == "private" and not declared.static
                  and not (self.incomplete or self.project._partial or self.project._writes_private
                           or self.project._rebinds or family in self.unsure_classes)
                  and name not in self._unsure_props(cls))
        if not closed:      # it may be written where nothing was seen
            return None if written is None else join(written, UNKNOWN)
        default = lit("")
        if declared.default is not None:
            walker = _Walker(self.project, self.project.files[cls.file])
            default = walker._literal_value(walker.tree, declared.default) or UNKNOWN
        return default if written is None else join(default, written)

    def _unsure_props(self, cls) -> frozenset | _Every:
        """The properties of a class that are written in a way that is not followed."""
        found = self._doubtful.get(cls)
        if found is None:
            found = self._doubtful[cls] = self._scan_props(cls)
        return found

    def _scan_props(self, cls):
        if cls.traits or cls.unread or cls.incomplete or any(f.unread for f in cls.methods.values()):
            return _EVERY
        file = self.project.files[cls.file]
        tree = file.tree
        out: set = set()
        dynamic = False

        def member(node):
            while node is not None and node.type in ("subscript_expression", "by_ref", "parenthesized_expression"):
                node = next(iter(_named(node)), None)
            return node if node is not None and node.type in ("member_access_expression",
                                                             "nullsafe_member_access_expression") else None

        def spoil(node):
            nonlocal dynamic
            found = member(node)
            if found is None:
                return
            name = found.child_by_field_name("name")
            if name is None or name.type != "name":
                dynamic = True
            else:
                out.add(node_text(tree, name))

        def all_in(node):
            for part, _ in _preorder(node):
                if part.type in ("member_access_expression", "nullsafe_member_access_expression"):
                    spoil(part)

        for node, _ in _preorder(cls.node):
            kind = node.type
            if kind in ("assignment_expression", "augmented_assignment_expression"):
                left = node.child_by_field_name("left")
                found = member(left)
                if left is not None and left.type in ("list_literal", "array_creation_expression"):
                    all_in(left)
                elif found is not None:
                    holder, name = found.child_by_field_name("object"), found.child_by_field_name("name")
                    if name is None or name.type != "name":
                        dynamic = True
                    elif holder is None or node_text(tree, holder) != "$this":
                        out.add(node_text(tree, name))
            elif kind == "reference_assignment_expression":
                spoil(node.child_by_field_name("left"))
                spoil(node.child_by_field_name("right"))
            elif kind == "by_ref":
                all_in(node)
            elif kind == "foreach_statement":
                body = node.child_by_field_name("body")
                parts = [c for c in _named(node) if body is None or c.start_byte != body.start_byte]
                for part in parts[1:]:
                    all_in(part)
                if parts and node_text(tree, parts[0]) == "$this" \
                        and any(n.type == "by_ref" for p in parts[1:] for n, _ in _preorder(p)):
                    dynamic = True
            elif kind in _INCLUDES:
                return _EVERY
            elif kind in ("method_declaration", "function_definition") \
                    and any(c.type == "reference_modifier" for c in node.named_children):
                all_in(node)
            if kind in _CALLS:
                if kind == "function_call_expression":
                    function = node.child_by_field_name("function")
                    if function is not None and node_text(tree, function).lstrip("\\").lower() == "eval":
                        return _EVERY
                for value in self.project._taken_by_ref(tree, node, self.project.scope_at(file, node)):
                    spoil(value)
                for value in _outputs(tree, node):
                    spoil(value)
                for value in self._given_away(file, node):
                    if member(value) is not None:
                        spoil(value)
        return _EVERY if dynamic else frozenset(out)


    def _given_away(self, file, node) -> list:
        """The arguments of a call of a function or method that is neither PHP's own nor the project's: it may take
        them by reference."""
        if node.type == "object_creation_expression":
            return []
        target = self.project.resolve_call(node, self.project.scope_at(file, node))
        if target.func is not None or target.candidates or target.kind not in ("builtin", "unresolved"):
            return []
        name = target.name.lower()
        if node.type == "function_call_expression":
            if not name or name in _BUILTINS or name.startswith(_BUILTIN_PREFIXES):
                return []
        elif name in SQL_METHODS | SQL_RAW_METHODS | SQL_FACADE:
            return []
        found = node.child_by_field_name("arguments")
        return [_named(a)[-1] for a in _named(found) if a.type == "argument" and _named(a)]


def _outputs(tree, node) -> list:
    """What a call of one of PHP's own functions or methods, by its name, may write to."""
    written = node.child_by_field_name("name") or node.child_by_field_name("function")
    found = node.child_by_field_name("arguments")
    if written is None or found is None:
        return []
    name = node_text(tree, written).rpartition("\\")[2].lower()
    args = [_named(a)[-1] for a in _named(found) if a.type == "argument" and _named(a)]
    if name in ("settype", "array_walk", "array_walk_recursive"):
        return args[:1]
    positions = BY_REF.get(name, ())
    if positions and name in BY_REF_REST:
        return args[positions[0]:]
    return [args[i] for i in positions if i < len(args)]


class _Every:
    """Holds every name."""

    def __contains__(self, name) -> bool:
        return True


_EVERY = _Every()
