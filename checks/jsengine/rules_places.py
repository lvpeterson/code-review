"""JS-PATH-001 path traversal and zip slip, JS-SSRF-001, JS-REDIR-001 open redirect (server side) and
JS-INJ-006 header injection.

The data flows of `taint.py` are followed there. Here the call at the sink is read: where in an address
the request data can be, which header is written, whether a file name can leave its directory. What is
read here may drop a flow that cannot matter or make it doubtful; nothing here makes a flow more certain.

Two things are found without a flow: the calls the older pattern detectors reported, on objects the
data-flow analysis does not know (REVIEW, one for each line), and archive entry names that are written to
disk (REVIEW).
"""
from __future__ import annotations

import copy
import posixpath
import re
from typing import NamedTuple, Optional

from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, iter_calls, iter_exprs
from checks.jsengine.rules_injection import _constant, _label, _member, _route_of
from checks.jsengine.taint_sources import entries
from checks.jsengine.taint_tables_places import (HEADER, PATH, PLACE_MODELS, PLACE_SANITIZERS, PLACE_SINKS,
                                                 REDIRECT, SSRF)

# how much reading of the code the rules may do for one project, so that a large or minified file cannot stall
WORK_BUDGET = 1_000_000
_SPENT = "the work limit of the path and address rules was reached; "

_TITLES = {
    "JS-PATH-001": "Path traversal: request data names a file",
    "JS-SSRF-001": "Server-side request forgery: request data sets the address of an outbound call",
    "JS-REDIR-001": "Open redirect: request data sets where the visitor is sent",
    "JS-INJ-006": "Header injection: request data in a response header",
}
_UNTRACED = {
    "JS-PATH-001": "File path built from a value that was not traced",
    "JS-SSRF-001": "Outbound address built from a value that was not traced",
    "JS-REDIR-001": "Redirect target built from a value that was not traced",
}
_SEVERITY = {"JS-PATH-001": "high", "JS-SSRF-001": "high", "JS-REDIR-001": "medium", "JS-INJ-006": "medium"}
_LOOKUPS = {"stat", "lstat", "access", "exists", "realpath", "readlink", "readdir", "opendir", "pathExists"}


class Verdict(NamedTuple):
    rule: str
    severity: str
    doubts: tuple = ()


# -- reading the code around a sink ----------------------------------------------

class _Spent(Exception):
    pass


def _cache(model) -> dict:
    return model.cache.setdefault("js_places", {})


def _tick(model, n: int = 1) -> None:
    cache = _cache(model)
    cache["work"] = cache.get("work", 0) + n
    if cache["work"] > WORK_BUDGET:
        raise _Spent()


_WRITE_METHODS = {"push", "unshift", "splice", "fill"}
_URL_PARTS = ("href", "host", "hostname")
# calls that only read what they are given
_READERS = re.compile(r"(fetch|URL|String|axios(\..*)?|console\..*|.*\.redirect)$")


class _Write(NamedTuple):
    prop: str
    value: Optional[dict]
    op: str
    line: int
    nested: bool = False  # in a function written inside the one that declares the name
    maybe: bool = False  # the name it goes through only may be the same object
    local: frozenset = frozenset()  # the names of those inner functions
    home: tuple = ()  # the first and last line of the innermost of those inner functions
    ran: Optional[int] = None  # the line of the declaring function by which they have all plainly run


def _sources(e, sure: bool = True, depth: int = 0) -> list:
    """(name, surely) for the names whose object the value of `e` is or may be."""
    if not isinstance(e, dict) or depth > 4:
        return []
    k = e.get("k")
    if k == "name":
        return [(e.get("id"), sure)]
    if k == "await":
        return _sources(e.get("e"), sure, depth + 1)
    if k in ("assign", "assignx") and (e.get("op") or "=") == "=":  # `w = v = u`
        return _sources(e.get("target"), sure, depth + 1) + _sources(e.get("value"), sure, depth + 1)
    if k == "cond":
        sides = (e.get("then"), e.get("else"))
    elif k == "bin" and e.get("op") in ("||", "??", "&&"):
        sides = (e.get("l"), e.get("r"))
    else:
        return []
    return [x for side in sides for x in _sources(side, False, depth + 1)]


def _roots(aliases: dict, name: str) -> dict:
    """name -> surely, for `name` and every name it was set from."""
    out, todo = {name: True}, [name]
    while todo:
        n = todo.pop()
        for source, sure in aliases.get(n, ()):
            sure = sure and out[n]
            if source not in out or sure and not out[source]:
                out[source] = sure
                todo.append(source)
    return out


class _Decls:
    """What the statements of one function declare and write, read once."""

    def __init__(self, fn=None):
        self.fn = fn
        self.nodes = list(_walk(fn.body)) if fn else []
        self.params = {p.name for p in fn.params} if fn else set()
        self.found: dict = {}  # name -> the expressions it is declared with
        self.reassigned: dict = {}  # name -> the assignments to it
        self.filled: set = set()  # names of objects and lists that are written into
        self.writes: dict = {}  # name -> the writes to its properties
        self.aliases: dict = {}  # name -> (name it is set to, surely)
        self.escaped: set = set()  # names whose object is handed on or stored
        self.given: list = []  # calls that are given a name
        self.loose: list = []  # writes of a host on what may be any object: (its name or None, value)
        self.inner: set = set()  # `id` of the assignments made in inner functions
        self.built: dict = {}  # line -> the texts that are put together there
        self.conditions: list = []
        for d in self.nodes:
            self._read(d)
        self.declared = self.params | set(self.found) | {
            d.get("id") for p in (fn.params if fn else []) if p.pattern for d in _walk(p.pattern) if d.get("k") == "name"}

    def __bool__(self):
        return self.fn is not None

    def _read(self, d: dict) -> None:
        k = d.get("k")
        if k == "var":
            self._declare(d)
            if d.get("name"):
                self.aliases.setdefault(d["name"], []).extend(_sources(d.get("init")))
        elif k in ("assign", "assignx"):
            e = d.get("target") or {}
            value = d.get("value")
            if e.get("k") == "name":
                self.reassigned.setdefault(e.get("id"), []).append(d)
                self.aliases.setdefault(e.get("id"), []).extend(_sources(value))
            elif e.get("k") == "member":
                self._write(e.get("obj") or {}, e.get("prop") or render(e).rpartition(".")[2], value,
                            d.get("op") or "=", d.get("line", 0))
                self._fill(e)
                self._hand_on(value)
        elif k == "call":
            callee = d.get("callee") or {}
            args = d.get("args") or []
            if render(callee) == "Object.assign":
                self._fill(args[0] if args else {})
                for source in args[1:]:
                    if source.get("k") != "obj" or any(p.get("spread") or p.get("key") is None
                                                       for p in source.get("props") or []):
                        self._write(args[0] if args else {}, "*", None, "=", d.get("line", 0))  # any property
                    for p in source.get("props") or [] if source.get("k") == "obj" else []:
                        self._write(args[0], p.get("key"), p.get("value"), "=", d.get("line", 0))
            elif callee.get("k") == "member" and callee.get("prop") in _WRITE_METHODS \
                    and any(a.get("k") not in ("str", "num", "bool", "null") for a in args):
                self._fill(callee.get("obj") or {})
            if not _READERS.match(render(callee)):
                for a in args:
                    self._hand_on(a)
                if any(a.get("k") == "name" for a in args):
                    self.given.append(d)
        elif k == "new" and not _READERS.match(render(d.get("callee"))):
            for a in d.get("args") or []:
                self._hand_on(a)
        elif k in ("obj", "arr"):
            for x in [p.get("value") for p in d.get("props") or []] + (d.get("items") or []):
                self._hand_on(x)
        elif k in ("tpl", "bin"):
            self.built.setdefault(d.get("line"), []).append(d)
        if k in ("if", "cond", "switch"):
            test = d.get("cond") or d.get("test") or d.get("e")
            if test:
                self.conditions.append((k, test))

    def _write(self, obj: dict, prop, value, op: str, line: int) -> None:
        name = obj.get("id") if obj.get("k") == "name" else None
        if name and prop:
            self.writes.setdefault(name, []).append(_Write(prop, value, op, line))
        if prop in _URL_PARTS:
            self.loose.append((name, value))

    def _hand_on(self, e) -> None:
        if isinstance(e, dict) and e.get("k") == "spread":
            e = e.get("e")
        if isinstance(e, dict) and e.get("k") == "name":
            self.escaped.add(e.get("id"))

    def _fill(self, e: dict) -> None:
        while e.get("k") == "member":
            e = e.get("obj") or {}
        if e.get("id"):
            self.filled.add(e["id"])

    def _declare(self, s: dict) -> None:
        if s.get("name"):
            self.found.setdefault(s["name"], []).append(s.get("init"))
            return
        pattern, init = s.get("pattern"), s.get("init")
        if not isinstance(pattern, dict):
            return
        direct = {}
        if pattern.get("k") == "obj":
            for p in pattern.get("props") or []:
                value = p.get("value") or {}
                if value.get("k") == "name" and p.get("key") and init:
                    direct[value.get("id")] = {"k": "member", "obj": init, "prop": p["key"], "line": s.get("line")}
        elif pattern.get("k") == "arr" and init:
            for i, value in enumerate(pattern.get("items") or []):
                if isinstance(value, dict) and value.get("k") == "name":
                    direct[value.get("id")] = {"k": "member", "obj": init, "prop": None,
                                               "computed": {"k": "num", "v": i}, "line": s.get("line")}
        # any other name of a pattern hides an outer one, with a value that is not followed
        for d in _walk(pattern):
            if d.get("k") == "name":
                self.found.setdefault(d.get("id"), []).append(direct.get(d.get("id")))


_NONE = _Decls()


def _whole(model, rel: str, fn) -> _Decls:
    """`_decls(fn)` with the writes of the functions written in `fn` that reach its names."""
    cache = _cache(model).setdefault("whole", {})
    if fn.id not in cache:
        functions = {f.id: f for f in model.ir[rel].functions}
        children: dict = {}
        order, seen = [fn], {fn.id}
        for f in order:  # grows while it is read
            if f.id in cache:
                continue
            for d in _decls(model, f).nodes:
                ref = d.get("ref")
                if d.get("k") == "func" and ref in functions and ref not in seen:
                    seen.add(ref)
                    order.append(functions[ref])
                    children.setdefault(f.id, []).append(ref)
        for f in reversed(order):
            if f.id not in cache:
                cache[f.id] = _merged(model, _decls(model, f), [cache[c] for c in children.get(f.id, ())])
    return cache[fn.id]


# methods that call what they are given before they return, and those whose callbacks have run once they are waited for
_AT_ONCE = {"forEach", "map", "flatMap", "filter", "some", "every", "reduce", "reduceRight", "find", "findIndex",
            "sort"}
_SETTLED = {"then", "catch", "finally"}


def _awaited(nodes: list) -> set:
    """`id` of the calls that are waited for."""
    out: set = set()
    for d in nodes:
        e = d.get("e") if d.get("k") == "await" else None
        while isinstance(e, dict) and e.get("k") == "call":
            out.add(id(e))
            if render(e.get("callee")) == "Promise.all":
                out.update(id(c) for c in _walk(e.get("args") or []) if c.get("k") == "call")
            e = (e.get("callee") or {}).get("obj")
    return out


def _run_by(own: _Decls, functions: dict) -> dict:
    """id of a function written in `own` -> the first line by which it has plainly run: it is called there, or
    given to a call that runs it. An async one only counts where it is waited for."""
    named = {name: inits[0].get("ref") for name, inits in own.found.items()
             if len(inits) == 1 and (inits[0] or {}).get("k") == "func" and name not in own.reassigned}
    waited, out = _awaited(own.nodes), {}
    for d in own.nodes:
        k = d.get("k")
        if k not in ("call", "new"):
            continue
        callee = d.get("callee") or {}
        given = []  # (what is run, can waiting for this call wait for it)
        if k == "call":
            prop = callee.get("prop") if callee.get("k") == "member" else None
            given.append((callee, True))
            if prop in _AT_ONCE or prop in _SETTLED and id(d) in waited:
                given += [(a, prop in _SETTLED or prop in ("map", "flatMap")) for a in d.get("args") or []]
        elif render(callee) == "Promise":
            given = [(a, False) for a in d.get("args") or []]
        for e, settles in given:
            ref = e.get("ref") if e.get("k") == "func" else named.get(e.get("id")) if e.get("k") == "name" else None
            fn = functions.get(ref)
            if fn is None or fn.generator or fn.is_async and not (settles and id(d) in waited):
                continue
            line = d.get("line", 0)
            out[ref] = min(line, out.get(ref, line))
    return out


def _merged(model, own: _Decls, inner: list) -> _Decls:
    out = copy.copy(own)
    out.writes = {n: list(w) for n, w in own.writes.items()}
    out.reassigned = {n: list(a) for n, a in own.reassigned.items()}
    out.aliases = {n: list(a) for n, a in own.aliases.items()}
    out.filled, out.escaped, out.inner = set(own.filled), set(own.escaped), set()
    ran = _run_by(own, {child.fn.id: child.fn for child in inner})
    for child in inner:
        _tick(model, 1 + len(child.writes) + len(child.filled) + len(child.escaped))

        def outside(name):
            """The names outside `child` that a use of `name` in it reaches -> surely."""
            if name not in child.declared:
                return {name: True}
            return {n: sure for n, sure in _roots(child.aliases, name).items() if n not in child.declared}

        for name, writes in child.writes.items():
            for target, sure in outside(name).items():
                out.writes.setdefault(target, []).extend(
                    w._replace(nested=True, maybe=w.maybe or not sure, local=w.local | child.declared,
                               home=w.home or (child.fn.line, child.fn.end_line or child.fn.line),
                               ran=None if w.nested and w.ran is None else ran.get(child.fn.id))
                    for w in writes)
        for name, changes in child.reassigned.items():
            if name not in child.declared:
                # setting it to a constant in an inner function is not followed
                kept = [a for a in changes
                        if (a.get("value") or {}).get("k") not in ("str", "num", "bool", "null")]
                if kept:
                    out.reassigned.setdefault(name, []).extend(kept)
                    out.inner.update(id(a) for a in kept)
        for name, sources in child.aliases.items():
            if name not in child.declared:
                out.aliases.setdefault(name, []).extend(sources)
        out.filled.update(t for name in child.filled for t in outside(name))
        out.escaped.update(t for name in child.escaped for t in outside(name))
    # a name that is set more than once may by then hold another object than the one it is a second name of
    for name, sources in list(out.aliases.items()):
        given = sum(v is not None for v in out.found.get(name, [])) + len(out.reassigned.get(name, []))
        if given + (name in out.params) > 1:
            out.aliases[name] = [(source, False) for source, _ in sources]
    # what is written through a second name is written to the object
    for name in list(out.writes):
        for root, sure in _roots(out.aliases, name).items():
            if root != name:
                out.writes.setdefault(root, []).extend(
                    w._replace(maybe=w.maybe or not sure) for w in list(out.writes[name]))
    for name, writes in out.writes.items():
        # one write may arrive by two names
        _tick(model, len(writes) // 8)
        out.writes[name] = list({(id(w.value), w.prop, w.line, w.maybe, w.ran): w for w in writes}.values())
    for names in (out.filled, out.escaped):
        names.update([root for name in names for root in _roots(out.aliases, name)])
    return out


def _decls(model, fn) -> _Decls:
    cache = _cache(model).setdefault("decls", {})
    if fn.id not in cache:
        cache[fn.id] = _Decls(fn)
    return cache[fn.id]


class Scope:
    """The names that are visible on one line of a file."""

    def __init__(self, model, rel: str, line: int):
        self.model, self.rel, self.line = model, rel, line
        cache = _cache(model).setdefault("around", {})
        if (rel, line) not in cache:
            f = model.ir[rel]
            _tick(model)
            around = [fn for fn in f.functions if fn.id == f.top or fn.line <= line <= (fn.end_line or fn.line)]
            # innermost first
            cache[rel, line] = sorted(around,
                                      key=lambda fn: (fn.id == f.top, (fn.end_line or fn.line) - fn.line))
        self.functions = cache[rel, line]

    def binding(self, name: str):
        """(expression the name starts with, what the function that declares it declares and writes)."""
        _tick(self.model)
        for fn in self.functions:
            decls = _decls(self.model, fn)
            if name in decls.params:
                return None, _NONE
            found = decls.found.get(name)
            if found:
                decls = _whole(self.model, self.rel, fn)
                init = found[0] if len(found) == 1 else None
                if isinstance(init, dict) and init.get("k") in ("obj", "arr") and name in decls.filled:
                    init = None  # what it holds by now is not what it is written with
                return init, decls
        return None, _NONE

    def follow(self, e, depth: int = 0):
        """`e`, or what the name `e` is set to once."""
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        if isinstance(e, dict) and e.get("k") == "name" and depth < 4:
            init, decls = self.binding(e.get("id"))
            if isinstance(init, dict) and not _reassigned(decls, e.get("id")):
                return self.follow(init, depth + 1)
        return e if isinstance(e, dict) else {}


def _reassigned(decls: _Decls, name: str) -> list:
    return decls.reassigned.get(name, [])


def render(e) -> str:
    """`a.b.c`, `c.req.query('x')`; "?" for what has no such text."""
    if not isinstance(e, dict):
        return "?"
    k = e.get("k")
    if k == "name":
        return e.get("id", "?")
    if k == "member":
        prop = e.get("prop")
        if prop is None:
            computed = e.get("computed") or {}
            if computed.get("k") != "str":
                return render(e.get("obj")) + ".*"
            prop = computed.get("v")
        return f"{render(e.get('obj'))}.{prop}"
    if k in ("call", "new"):
        args = e.get("args") or []
        literal = f"'{args[0]['v']}'" if args and args[0].get("k") == "str" else ""
        return f"{render(e.get('callee'))}({literal})"
    if k == "await":
        return render(e.get("e"))
    return "?"


def _holders(flow) -> set:
    """The names the trace says hold the request data."""
    out = set()
    for _, _, text in flow.steps:
        found = re.fullmatch(r"assigned to `([^`]+)`", text)
        if found:
            out.add(found[1])
    return out


def reads(scope: Scope, e, flow, depth: int = 0) -> bool:
    """Does the expression visibly read the request data of the flow?"""
    if flow.source is None or not isinstance(e, dict):
        return False
    source = flow.source[2]
    if source.startswith("@") and ") " in source:
        source = source.split(") ", 1)[1]
    holders = _holders(flow)
    for d in iter_exprs([e]):
        _tick(scope.model)
        if d["k"] not in ("name", "member", "call"):
            continue
        text = render(d)
        if text == source or text.startswith(source + ".") or "." in text and source.startswith((text + ".", text + "(")):
            return True
        if d["k"] == "name":
            if d.get("id") in holders:
                return True
            if depth < 3:
                init, _ = scope.binding(d.get("id"))
                if isinstance(init, dict) and reads(scope, init, flow, depth + 1):
                    return True
    return False


_REQUEST_ROOTS = {"req", "request", "ctx", "c", "event"}


def free(scope: Scope, e, depth: int = 0) -> bool:
    """Surely no request data: constants, the environment and what is imported as configuration."""
    if not isinstance(e, dict) or depth > 5:
        return False
    _tick(scope.model)
    k = e.get("k")
    if k in ("str", "num", "bool", "null", "regex"):
        return True
    if k == "tpl":
        return not e.get("tag") and all(isinstance(p, str) or free(scope, p, depth + 1) for p in e.get("parts") or [])
    if k in ("bin", "cond"):
        sides = [e.get("l"), e.get("r")] if k == "bin" else [e.get("then"), e.get("else")]
        return all(free(scope, x, depth + 1) for x in sides)
    text = render(e)
    if text.startswith(("process.env.", "import.meta.env.")) or text in ("process.env", "process.cwd()", "process.execPath"):
        return True
    if k == "name":
        if e.get("id") in ("__dirname", "__filename", "undefined"):
            return True
        init, nodes = scope.binding(e.get("id"))
        if isinstance(init, dict):
            return not _reassigned(nodes, e.get("id")) and free(scope, init, depth + 1)
        return not nodes and _imported_value(scope, e.get("id"))
    if k == "member":
        root = e
        while root.get("k") == "member":
            root = root.get("obj") or {}
        if root.get("k") != "name" or root.get("id") in _REQUEST_ROOTS:
            return False
        init, nodes = scope.binding(root.get("id"))
        if not nodes:
            return _imported_value(scope, root.get("id"))
        return free(scope, init, depth + 1)
    if k == "obj":
        return all(not p.get("spread") and not p.get("computed") and free(scope, p.get("value"), depth + 1)
                   for p in e.get("props") or [])
    if k == "arr":
        return all(free(scope, x, depth + 1) for x in e.get("items") or [])
    if k == "call" and (e.get("callee") or {}).get("k") == "member":
        owner = render(e["callee"].get("obj"))
        if owner == "path" and e["callee"].get("prop") in ("join", "resolve", "normalize", "dirname"):
            return all(free(scope, x, depth + 1) for x in e.get("args") or [])
    return False


def _imports(model, rel: str) -> dict:
    """local name -> the import records that make it."""
    cache = _cache(model).setdefault("imports", {})
    if rel not in cache:
        out: dict = {}
        for i in model.ir[rel].imports:
            for n in i.names:
                out.setdefault(n.get("local"), []).append(i)
        cache[rel] = out
    return cache[rel]


def _imported_value(scope: Scope, name: str) -> bool:
    return name not in _REQUEST_ROOTS and name in _imports(scope.model, scope.rel)


def _encoded(scope: Scope, e) -> bool:
    e = scope.follow(e)
    return e.get("k") == "call" and render(e.get("callee")) == "encodeURIComponent"


def _calls_at(model, flow) -> list[dict]:
    """The calls on the sink's line that name the sink; else the ones that could be it."""
    f = model.ir.get(flow.file)
    if f is None:
        return []
    cache = _cache(model).setdefault("calls", {})
    if flow.file not in cache:
        by_line = cache[flow.file] = {}
        for fn in f.functions:
            for c in iter_calls(fn):
                by_line.setdefault(c.get("line"), []).append(c)
    on_line = cache[flow.file].get(flow.line, [])
    _tick(model, len(on_line))
    name = _member(flow.sink.symbol)

    def names_it(c: dict) -> bool:
        callee = c.get("callee") or {}
        sym = str(callee.get("sym") or c.get("sym") or "")
        return name in (callee.get("prop"), callee.get("id")) or sym.endswith("#" + name)

    return [c for c in on_line if names_it(c)] \
        or [c for c in on_line if c.get("args") and (c.get("callee") or {}).get("k") == "name"] \
        or [c for c in on_line if c.get("args")]


# -- the shape of an address ------------------------------------------------------

# stands for "whatever host the second argument of `new URL` has": the path does not change it
_SAME_HOST = "https://same.host.invalid"

WHOLE, FIXED, HOST, UNCLEAR = "whole", "fixed", "host", "unclear"


def parts(scope: Scope, e, depth: int = 0) -> list:
    """An address as a list of constant texts and expressions."""
    while isinstance(e, dict) and e.get("k") == "await":
        e = e.get("e")
    if not isinstance(e, dict):
        return []
    _tick(scope.model)
    k = e.get("k")
    if k == "str":
        return [e.get("v", "")]
    if depth > 6:
        return [e]
    if k == "tpl" and not e.get("tag"):
        return [x for p in e.get("parts") or [] for x in ([p] if isinstance(p, str) else parts(scope, p, depth + 1))]
    if k == "bin" and e.get("op") == "+":
        return parts(scope, e.get("l"), depth + 1) + parts(scope, e.get("r"), depth + 1)
    if k == "name":
        init, nodes = scope.binding(e.get("id"))
        if not isinstance(init, dict):
            return [e]
        start = parts(scope, init, depth + 1)
        changes = _reassigned(nodes, e.get("id"))
        if any(id(c) in nodes.inner for c in changes):
            return [{"k": "unknown", "text": "reassigned"}, e]
        if not changes:
            return start if len(start) > 1 or start and isinstance(start[0], str) else [e]
        if start and isinstance(start[0], str) and all(c.get("op") == "+=" for c in changes):
            return start + [c.get("value") for c in changes]
        return [{"k": "unknown", "text": "reassigned"}, e]
    if k in ("new", "call") and render(e.get("callee")) == "URL":
        args = e.get("args") or []
        if not args:
            return [e]
        first = parts(scope, args[0], depth + 1)
        if len(args) > 1 and _same_host_path(scope, first):
            return [_SAME_HOST, *first]
        return first
    if k == "call":
        callee = e.get("callee") or {}
        if callee.get("k") == "member" and callee.get("prop") == "toString":
            return parts(scope, callee.get("obj"), depth + 1)
    if k == "member" and e.get("prop") == "href":
        return parts(scope, e.get("obj"), depth + 1)
    return [e]


def _same_host_path(scope: Scope, items: list) -> bool:
    """A path that starts with one `/` whatever follows: read with a base, it keeps the base's host."""
    text, i = "", 0
    while i < len(items):
        piece = items[i] if isinstance(items[i], str) else _constant(items[i])
        if piece is None:
            break
        text, i = text + piece, i + 1
    if re.match(r"/[^/\\]", text):
        return True
    return text == "/" and (i == len(items) or _encoded(scope, items[i]))


def shape(scope: Scope, e, flow) -> tuple[str, list]:
    """Where in the address `e` the request data can be, and the expressions that follow a fixed host.
    WHOLE: the address is the value itself. FIXED: the host is written in the code. HOST: the request
    data is in the host. UNCLEAR: the address is put together and which part holds the data is not seen."""
    items = parts(scope, e)
    prefix, i = "", 0
    while i < len(items):
        text = items[i] if isinstance(items[i], str) else _constant(items[i])
        if text is None:
            break
        prefix, i = prefix + text, i + 1
    rest = [x for x in items[i:] if not isinstance(x, str)]
    if prefix:
        if re.match(r"([a-z][a-z0-9+.-]*:)?//[^/\\?#]+[/?#]", prefix, re.I) or prefix == _SAME_HOST:
            return FIXED, rest
        closed = not (re.match(r"([a-z][a-z0-9+.-]*:|[/\\]{2})", prefix, re.I) or prefix in ("/", "\\")) \
            and (re.match(r"/[^/\\]", prefix) or re.search(r"[/?#]", prefix) and not prefix.startswith(("/", "\\")))
        if closed:
            return FIXED, rest
        return (HOST, rest) if rest else (FIXED, [])
    if not rest or len(items) == 1:
        return WHOLE, rest
    first = items[0]
    following = items[1] if isinstance(items[1], str) else ""
    if (free(scope, first) or _own_url(scope, first)) and following.startswith(("/", "?", "#")):
        return FIXED, rest[1:]
    if reads(scope, first, flow) and not free(scope, first):
        return HOST, rest
    return UNCLEAR, rest


_HOST_PARTS = ("host", "hostname", "href", "protocol", "port")


def _own_url(scope: Scope, e, depth: int = 0) -> bool:
    """The address of the request itself, so its host is this server's."""
    if not isinstance(e, dict) or depth > 3:
        return False
    if re.fullmatch(r"(req|request)\.(url|nextUrl(\.origin|\.clone\(\))?)", render(e)):
        return True
    if e.get("k") == "member" and e.get("prop") == "origin":
        return _own_url(scope, e.get("obj"), depth + 1)
    if e.get("k") in ("new", "call") and render(e.get("callee")) == "URL":
        args = e.get("args") or []
        return len(args) == 1 and _own_url(scope, args[0], depth + 1)
    if e.get("k") == "name":
        init, nodes = scope.binding(e.get("id"))
        moved = any(w.prop in _HOST_PARTS for w in nodes.writes.get(e.get("id"), []))
        return not moved and not _reassigned(nodes, e.get("id")) and _own_url(scope, init, depth + 1)
    return False


def _composed_before(model, flow) -> bool:
    """Is the value put into a text with a fixed host somewhere on its way to the sink?"""
    for file, line, _ in flow.steps:
        if (file, line) == (flow.file, flow.line) or file not in model.ir:
            continue
        scope = Scope(model, file, line)
        for fn in scope.functions:
            for s in _decls(model, fn).built.get(line, []):
                if shape(scope, s, flow)[0] == FIXED:
                    return True
    return False


_ADDRESS_KEYS = ("url", "uri", "baseURL", "baseUrl", "prefixUrl", "origin", "href", "host", "hostname", "socketPath")
# calls whose argument may be an object of options that also holds what is sent
_CONFIG_SINKS = re.compile(r"npm:axios#(default|request|create)$|npm:(got|request|request-promise)#default$|"
                           r"node:https?#(request|get)$|npm:undici#(request|Client|Pool)$")


_HOST_BEARING = ("host", "hostname", "origin", "href")


def _is_url(e) -> bool:
    return isinstance(e, dict) and e.get("k") in ("new", "call") \
        and (render(e.get("callee")) == "URL" or render(e).endswith(".nextUrl.clone()"))


def _inner(e: dict) -> Optional[dict]:
    """What an address is written from: `x` in `x.href`, `x.toString()`, `String(x)`, `${x}..` and `x + ..`."""
    k = e.get("k")
    if k == "await":
        return e.get("e")
    if k == "member" and e.get("prop") == "href":
        return e.get("obj")
    if k == "bin" and e.get("op") == "+":
        return e.get("l")
    if k == "tpl" and not e.get("tag"):
        return next((p for p in e.get("parts") or [] if p != ""), None)
    if k == "call":
        callee = e.get("callee") or {}
        if callee.get("prop") == "toString":
            return callee.get("obj")
        if render(callee) == "String" and e.get("args"):
            return e["args"][0]
    return None


def _written(scope: Scope, e, depth: int = 0) -> list:
    """The writes of values, not constants, to the host of the URL object that `e` is, after it is made."""
    if not isinstance(e, dict) or depth > 4:
        return []
    if e.get("k") != "name":
        return _written(scope, _inner(e), depth + 1)
    name = e.get("id")
    init, decls = scope.binding(name)
    if not _is_url(init):
        out = _written(scope, init, depth + 1)
        if any(name not in {d.get("id") for d in iter_exprs([a.get("value") or {}]) if d["k"] == "name"}
               for a in _reassigned(decls, name)):
            out = [w._replace(maybe=True) for w in out]  # the name may hold another object by then
        return out
    # the order is only clear when the write and the call are both in the function that declares the object, or
    # the function the write is in has plainly run by then
    here = scope.functions[0] is decls.fn
    out = []
    for w in decls.writes.get(name, []):
        if w.prop not in _URL_PARTS or _constant_for(scope, w.value, w.local):
            continue
        if not w.nested:
            if here and w.line > scope.line:
                continue
        elif not (w.ran is not None and (not here or w.ran <= scope.line)
                  or not here and w.home[0] <= scope.line <= w.home[1] and w.line <= scope.line):
            w = w._replace(maybe=True)  # the function it is in may only run after this call
        out.append(w)
    if not out and name in decls.escaped and _loose_write(scope, decls):
        out = [_Write("?", None, "=", 0, maybe=True)]
    return out


def _constant_for(scope: Scope, value, local: frozenset) -> bool:
    """`free`, for a value written where the names in `local` mean something else than at the sink."""
    return not any(d.get("id") in local for d in iter_exprs([value or {}]) if d["k"] == "name") \
        and free(scope, value)


def _loose_write(scope: Scope, decls: _Decls) -> bool:
    """Does the file write a host on an object that may be one that was handed on?"""
    for fn in scope.model.ir[scope.rel].functions:
        _tick(scope.model)
        own = _decls(scope.model, fn)
        for name, value in own.loose:
            _tick(scope.model)
            if name in own.declared:
                made = next(iter(own.found.get(name) or []), None)
            else:
                made = scope.binding(name)[0] if name else None
            if _is_url(made):
                continue  # a URL object whose own writes are known
            if not _constant_for(scope, value, frozenset(own.declared)):
                return True
    return _written_by_a_helper(scope.model)


def _written_by_a_helper(model) -> bool:
    """Does a function anywhere in the project write a host, not a constant, on an object it is given?"""
    cache = _cache(model)
    if "helper" not in cache:
        cache["helper"] = any(
            name in own.params and not free(Scope(model, rel, fn.line), value)
            for rel, f in model.ir.items() for fn in f.functions
            for own in [_decls(model, fn)] for name, value in own.loose)
    return cache["helper"]


def _given_to_a_package(scope: Scope, name: str) -> bool:
    """Is the object given to code outside the project together with a value that is not a constant?"""
    for fn in scope.functions:
        for call in _decls(scope.model, fn).given:
            _tick(scope.model)
            args = call.get("args") or []
            root = call.get("callee") or {}
            while root.get("k") in ("member", "call"):
                root = root.get("obj") or root.get("callee") or {}
            if any(a.get("k") == "name" and a.get("id") == name for a in args) \
                    and any(not i.resolved for i in _imports(scope.model, scope.rel).get(root.get("id"), [])) \
                    and not all(a.get("id") == name or free(scope, a) for a in args):
                return True
    return False


def _may_be_moved(scope: Scope, e, seen: set, depth: int = 0) -> bool:
    """Is the address `e` read from a URL object whose host may be written, or that is handed to code which may
    write it? The analysis does not follow every such way, so a call it says nothing about is not proven quiet."""
    if not isinstance(e, dict) or depth > 40:
        return False
    _tick(scope.model)
    k = e.get("k")
    if k == "name":
        name = e.get("id")
        if name in seen:
            return False
        seen.add(name)
        _, decls = scope.binding(name)
        values = _set_to(scope, name)
        if any(_is_url(v) for v in values):
            writes = _written(scope, e)
            if len(values) > 1:
                writes = [*writes, *(w for w in decls.writes.get(name, [])
                                     if w.prop in _URL_PARTS and not _constant_for(scope, w.value, w.local))]
            # an `href` with a host written in the code does not move the call
            if any(w.prop != "href" or w.op != "=" or shape(scope, w.value, _Nothing)[0] != FIXED for w in writes) \
                    or _given_to_a_package(scope, name):
                return True
        return any(_may_be_moved(scope, v, seen, depth + 1) for v in values)
    if k == "await":
        return _may_be_moved(scope, e.get("e"), seen, depth + 1)
    if k == "member":
        return e.get("prop") in _HOST_BEARING and _may_be_moved(scope, e.get("obj"), seen, depth + 1)
    if k == "cond" or k == "bin" and e.get("op") in ("||", "??", "&&"):
        sides = (e.get("then"), e.get("else")) if k == "cond" else (e.get("l"), e.get("r"))
        return any(_may_be_moved(scope, x, seen, depth + 1) for x in sides)
    if k in ("tpl", "bin"):
        first = next(iter(parts(scope, e)), None)
        if isinstance(first, str) and re.match(r"([a-z][a-z0-9+.-]*:)?//[^/\\?#]+[/?#]", first, re.I):
            # the text starts with a host of its own, or with the one its URL object is made with
            return _may_be_moved(scope, _inner(e), seen, depth + 1)
        sides = (e.get("l"), e.get("r")) if k == "bin" else e.get("parts") or []
        return any(_may_be_moved(scope, x, seen, depth + 1) for x in sides)
    if k == "obj":
        return any(_may_be_moved(scope, p.get("value"), seen, depth + 1) for p in e.get("props") or []
                   if p.get("key") in _ADDRESS_KEYS)
    if _is_url(e):
        return any(_may_be_moved(scope, a, seen, depth + 1) for a in e.get("args") or [])
    return _may_be_moved(scope, _inner(e), seen, depth + 1)


_WRITTEN = "a part of the URL is written after it is made; which part holds the request data is not clear"


def _judge_written(scope: Scope, flow, writes: list, judge, made) -> Optional[tuple]:
    """The doubts about a URL object that is written to. `judge` reads a written `href` as an address of its
    own and `made` the object as it was made; both give None when the request data cannot move the call."""
    hosts = [w for w in writes if w.prop != "href"]
    hrefs = [w for w in writes if w.prop == "href"]
    got = []
    if any(not w.maybe and reads(scope, w.value, flow) for w in hosts):
        return ()
    if hosts:
        got.append((_WRITTEN,))
    for w in hrefs:
        verdict = judge(w.value) if w.op == "=" else (_WRITTEN,)
        if verdict == () and (w.maybe or not reads(scope, w.value, flow)):
            verdict = (_WRITTEN,)
        got.append(verdict)
    if hrefs or any(w.prop == "?" for w in hosts):
        verdict = made()
        # an `href` written later may have replaced what the object was made from
        got.append((_WRITTEN,) if verdict == () and hrefs else verdict)
    if () in got:
        return ()
    return next((v for v in got if v is not None), None)


def _names_of(scope: Scope, e, depth: int = 0) -> set:
    """The texts that stand for the address `e` or for what its URL object is made from."""
    if not isinstance(e, dict) or depth > 4:
        return set()
    out = set() if _is_url(e) else {render(e)} - {"?"}  # every `new URL(x)` is written `URL()`
    if _is_url(e):
        for a in (e.get("args") or [])[:1]:
            out |= _names_of(scope, a, depth + 1)
    elif e.get("k") == "name":
        init, _ = scope.binding(e.get("id"))
        out |= _names_of(scope, init, depth + 1)
    elif e.get("k") == "cond" or e.get("k") == "bin" and e.get("op") in ("||", "??", "&&"):
        for x in (e.get("then"), e.get("else")) if e.get("k") == "cond" else (e.get("l"), e.get("r")):
            out |= _names_of(scope, x, depth + 1)
    else:
        out |= _names_of(scope, _inner(e), depth + 1)
    return out


def _set_to(scope: Scope, name: str) -> list:
    """Every expression the name is declared or set with."""
    init, decls = scope.binding(name)
    values = [init, *(a.get("value") for a in _reassigned(decls, name))]
    return [v for v in values if isinstance(v, dict)]


def _tested_exprs(scope: Scope, test: dict, depth: int = 0) -> list:
    """What a condition tests, for names what they are set to: a test of a bare member is left out, as it
    only asks whether there is a host."""
    while test.get("k") == "unary" and test.get("op") == "!":
        test = test.get("e") or {}
    if test.get("k") == "member":
        return []
    if test.get("k") == "name":
        _tick(scope.model)
        return [x for v in _set_to(scope, test.get("id")) for x in _tested_exprs(scope, v, depth + 1)] \
            if depth < 4 else []
    return [test]


def _members_read(scope: Scope, e: dict, seen: set, depth: int = 0):
    """The member expressions that `e` reads, also through the constants it names."""
    for d in iter_exprs([e]):
        _tick(scope.model)
        if d["k"] == "member":
            yield d
        elif d["k"] == "name" and d.get("id") not in seen and depth < 4:
            seen.add(d.get("id"))
            for v in _set_to(scope, d.get("id")):
                yield from _members_read(scope, v, seen, depth + 1)


def _tests_of_hosts(scope: Scope, fn) -> list:
    """(URL object, what it is made with) for each host that a condition of the function reads."""
    cache = _cache(scope.model).setdefault("tested", {})
    if fn.id not in cache:
        out = cache[fn.id] = []
        seen: set = set()
        for kind, test in _decls(scope.model, fn).conditions:
            for e in [test] if kind == "switch" else _tested_exprs(scope, test):
                for d in _members_read(scope, e, seen):
                    if d.get("prop") not in _HOST_BEARING:
                        continue
                    made = scope.follow(d.get("obj"))
                    if _is_url(made) and made.get("args"):
                        out.append((d.get("obj"), made))
    return cache[fn.id]


def _host_tested(scope: Scope, e) -> bool:
    """Is there a test of the host of the same address? Whether it limits every way here is not proven."""
    tests = [t for fn in scope.functions for t in _tests_of_hosts(scope, fn)]
    if not tests:
        return False
    wanted = _names_of(scope, e)
    return any(wanted & (_names_of(scope, obj) | _names_of(scope, made)) for obj, made in tests)


_TESTED = "a test reads the host of this address; whether it limits every way to this call is not proven"


def _judge_address(model, scope, flow, e, depth: int = 0) -> Optional[tuple]:
    """The doubts about an address that is one expression, or None when the request data cannot
    change where the call goes."""
    written = _written(scope, e)
    if written:
        if depth > 1:
            return (_WRITTEN,)
        return _judge_written(scope, flow, written, lambda v: _judge_address(model, scope, flow, v, depth + 1),
                              lambda: _judge_shape(model, scope, flow, e))
    return _judge_shape(model, scope, flow, e)


def _judge_shape(model, scope, flow, e) -> Optional[tuple]:
    """`_judge_address` without what is written to a URL object after it is made."""
    where, tail = shape(scope, e, flow)
    if where == FIXED:
        if all(_encoded(scope, x) or free(scope, x) for x in tail):
            return None
        return ("the host is written in the code; the request data can only change the path or the query",)
    if where == UNCLEAR:
        return ("which part of the address holds the request data is not clear",)
    if where == WHOLE and _composed_before(model, flow):
        return ("the value is put into an address with a fixed host on the way; which part of it the request "
                "data can change is not clear",)
    return ()


def _judge_options(model, scope, flow, options: dict) -> Optional[tuple]:
    """`request({url, headers, data})`, `request({hostname, path})`."""
    props = options.get("props") or []
    values = {p.get("key"): p.get("value") for p in props if p.get("key") is not None and not p.get("spread")}
    verdicts = []
    for key in _ADDRESS_KEYS:
        value = values.get(key)
        if key not in values or free(scope, value):
            continue
        if key in ("host", "hostname", "socketPath"):
            verdicts.append(() if reads(scope, value, flow) else
                            ("whether the request data is in the host is not clear",))
            continue
        got = _judge_address(model, scope, flow, value)
        if got is not None:
            if not got and not reads(scope, value, flow):
                got = (f"whether the request data is in `{key}` is not clear",)
            verdicts.append(got)
    if verdicts:
        return min(verdicts, key=len)
    if any(p.get("spread") or p.get("key") is None for p in props):
        return ("the options of the call cannot all be read",)
    for key in ("path", "port"):
        if key in values and not free(scope, values[key]) and not _encoded(scope, values[key]):
            return (f"the request data can only change the {key}, not the host",)
    return None


_UNSURE_OPTIONS = "the options are set again or written after they are made; what `{}` holds at this call is not proven"


def _objects(scope: Scope, e: dict, key: str, depth: int = 0) -> list:
    """(object literal, whether its `key` surely holds at the call) for the options `e`: the literal itself, or
    those that a name is declared or set with when it is written to or set again, so `follow` stops at it."""
    if e.get("k") == "obj":
        return [(e, True)]
    if e.get("k") != "name" or depth > 3:
        return []
    name = e.get("id")
    _, decls = scope.binding(name)
    if not decls:
        return []
    found, changes = decls.found.get(name, []), _reassigned(decls, name)
    # a write to the key itself, or to a property that is not named
    sure = len(found) == 1 and not changes and not any(w.prop in (key, "*") for w in decls.writes.get(name, []))
    out = []
    for v in [*found, *(a.get("value") for a in changes)]:
        while isinstance(v, dict) and v.get("k") == "await":
            v = v.get("e")
        if isinstance(v, dict) and v.get("k") in ("obj", "name") and v.get("id") != name:
            out += [(obj, sure and inner) for obj, inner in _objects(scope, v, key, depth + 1)]
    return out


def _judge_base(model, scope, flow, url, options: dict) -> Optional[tuple]:
    """`axios.get('/x', {baseURL})`: the doubts, or None when the options do not move the call."""
    got = []
    for obj, sure in _objects(scope, options, "baseURL"):
        verdict = _base_of(model, scope, flow, url, obj)
        if verdict is not None:
            got.append(verdict if sure else (*verdict, _UNSURE_OPTIONS.format("baseURL")))
    return min(got, key=len) if got else None


def _base_of(model, scope, flow, url, options: dict) -> Optional[tuple]:
    base = next((p.get("value") for p in options.get("props") or [] if p.get("key") == "baseURL"), None)
    if base is None or free(scope, base) or not reads(scope, base, flow):
        return None
    first = parts(scope, url)
    if first and isinstance(first[0], str) and re.match(r"([a-z][a-z0-9+.-]*:)?//", first[0], re.I):
        return None  # an absolute address does not use it
    got = _judge_address(model, scope, flow, base)  # a host written in the code stays where it is
    if got is None or free(scope, url):
        return got
    return got or ("an absolute address as the first argument would not use `baseURL`",)


def _judge_ssrf(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return Verdict("JS-SSRF-001", "high", ("the argument at this call could not be read",))
    scope = Scope(model, flow.file, flow.line)
    e = args[pos]
    target = scope.follow(e)
    symbol = flow.sink.symbol
    if target.get("k") == "func":
        return None
    if pos and symbol.startswith("npm:axios#"):
        got = _judge_base(model, scope, flow, args[0], target)
        return None if got is None else Verdict("JS-SSRF-001", "high" if not got else "medium", got)
    if target.get("k") == "obj":
        got = _judge_options(model, scope, flow, target)
    elif re.match(r"node:(net|tls)#", symbol):
        if pos == 0 and len(args) > 1 and free(scope, args[1]):
            got = ("the host is written in the code; the request data can only change the port",)
        else:
            got = ()
    elif re.match(r"node:https?#", symbol) and pos == 1:
        got = ("whether the request data is in an address among the options is not clear",)
    else:
        got = _judge_address(model, scope, flow, e)
        if got == () and _CONFIG_SINKS.match(symbol) and target.get("k") == "name" \
                and (target.get("id") in scope.binding(target.get("id"))[1].filled or not reads(scope, e, flow)):
            got = ("the argument may be an object of options; whether the request data is in its address "
                   "is not clear",)
    if got is not None:
        addresses = [e]
        if target.get("k") == "obj":
            addresses = [p.get("value") for p in target.get("props") or [] if p.get("key") in _ADDRESS_KEYS]
        if any(_host_tested(scope, x) for x in addresses):
            got = (*got, _TESTED)
    return None if got is None else Verdict("JS-SSRF-001", "high" if not got else "medium", got)


def _target_of(model, scope, flow, e, depth: int = 0) -> Optional[tuple]:
    """The doubts about a redirect target, or None when it cannot leave the site."""
    if _own_url(scope, e) and not re.fullmatch(r"(req|request)\.url", render(scope.follow(e))):
        return None
    if _encoded(scope, e):
        return None
    tested = (_TESTED,) if _host_tested(scope, e) else ()
    written = _written(scope, e)
    if written:
        got = (_WRITTEN,) if depth > 1 else _judge_written(
            scope, flow, written, lambda v: _target_of(model, scope, flow, v, depth + 1),
            lambda: _target_shape(model, scope, flow, e, ()))
        return None if got is None else got + tested
    return _target_shape(model, scope, flow, e, tested)


def _own_address(scope, flow, e) -> bool:
    """The request's own address as a whole, after a parameter was written into it."""
    source = flow.source[2] if flow.source else ""
    own = re.search(r"\b(req|request|ctx)\.(url|originalUrl)\.(searchParams|href)$", source)
    return bool(own and (own[3] == "href" or any(re.match(r"stored in `[^`]*\.searchParams`", s[2]) for s in flow.steps))
                and "searchParams" not in render(e) + render(scope.follow(e)))


def _target_shape(model, scope, flow, e, tested: tuple) -> Optional[tuple]:
    where, _ = shape(scope, e, flow)
    if where == FIXED:
        return None
    items = parts(scope, e)
    if items and not isinstance(items[0], str) and _encoded(scope, items[0]) and reads(scope, items[0], flow):
        return None
    source = flow.source[2] if flow.source else ""
    if re.search(r"referr?er", source, re.I):
        return ("the Referer header names the page the visitor came from",)
    if re.search(r"(headers\.host|\.hostname|\.host|get\('host'\)|header\('host'\))$", source, re.I):
        return ("the Host header is the one the visitor's browser sends",)
    if re.search(r"\b(req|request|ctx)\.(url|originalUrl|path)$", source) or _own_address(scope, flow, e):
        return ("this is the path of the request itself; it leaves the site only when the path starts with `//`",)
    if where == UNCLEAR:
        return ("which part of the address holds the request data is not clear",)
    if where == WHOLE and _composed_before(model, flow):
        return ("the value is put into an address with a fixed start on the way",)
    return tested


def _judge_redirect(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    scope = Scope(model, flow.file, flow.line)
    if flow.sink.args:
        args = args[flow.sink.args[0]:flow.sink.args[0] + 1]
    urls = [a for a in args if a.get("k") != "num"]
    if not urls:
        return None
    e = next((a for a in urls if reads(scope, a, flow)), urls[-1])
    got = _target_of(model, scope, flow, e)
    return None if got is None else Verdict("JS-REDIR-001", "medium", got)


# -- headers ------------------------------------------------------------------------

def _header_value(model, scope, flow, name: Optional[str], value) -> Optional[Verdict]:
    """One header that is written; `name` None when it is computed."""
    low = name.lower() if name else None
    if low in ("location", "refresh"):
        got = _target_of(model, scope, flow, value)
        return None if got is None else Verdict("JS-REDIR-001", "medium", got)
    if all(_encoded(scope, x) or free(scope, x) for x in parts(scope, value) if not isinstance(x, str)):
        return None
    if low == "set-cookie":
        return Verdict("JS-INJ-006", "medium")
    if low is None:
        return Verdict("JS-INJ-006", "medium", ("the name of the header is computed",))
    if low == "access-control-allow-origin":
        return Verdict("JS-INJ-006", "medium", (
            "the request chooses which origin may read the response; check it against a list",))
    return Verdict("JS-INJ-006", "low", (
        "current Node refuses line breaks in header values, so no header can be added; check what reads "
        "this header",))


def _header_object(model, scope, flow, obj: dict) -> Optional[Verdict]:
    named, rest = [], []
    for p in obj.get("props") or []:
        value = p.get("value")
        if p.get("spread") or p.get("key") is None:
            rest.append(value)
        elif not free(scope, value):
            named.append((p["key"], value))
    seen = [(k, v) for k, v in named if reads(scope, v, flow)]
    found = [v for v in (_header_value(model, scope, flow, k, x) for k, x in seen or named) if v is not None]
    if not seen:
        found = [v._replace(doubts=v.doubts or ("which header holds the request data is not clear",)) for v in found]
    if any(not free(scope, x) for x in rest):
        found.append(Verdict("JS-INJ-006", "medium", ("which headers the object holds is not known",)))
    order = {"high": 0, "medium": 1, "low": 2}
    return min(found, key=lambda v: (bool(v.doubts), order[v.severity])) if found else None


# calls whose argument says which headers the response they make has
_MAKES_RESPONSE = re.compile(r"(global:Response|npm:next/server#NextResponse)(\.json)?$|"
                             r"npm:hono#Context\.(body|text|json|html)$")


def _judge_init(model, scope, flow, value) -> Optional[Verdict]:
    """The `{status, headers}` argument of a response, or Hono's headers argument after the status."""
    target = scope.follow(value)
    if target.get("k") in ("num", "str", "tpl"):
        return None  # a status
    if flow.sink.symbol.startswith("npm:hono#") and flow.sink.args[0] == 2:
        headers = target
    else:
        if target.get("k") != "obj":
            return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))
        props = target.get("props") or []
        headers = next((p.get("value") for p in props if p.get("key") == "headers"), None)
        if headers is None:
            if any(p.get("spread") and not free(scope, p.get("value")) for p in props):
                return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))
            return None
        headers = scope.follow(headers)
    if headers.get("k") == "obj":
        return _header_object(model, scope, flow, headers)
    if free(scope, headers):
        return None
    return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))


def _judge_header(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return None
    scope = Scope(model, flow.file, flow.line)
    if _MAKES_RESPONSE.match(flow.sink.symbol):
        return _judge_init(model, scope, flow, args[pos])
    member = _member(flow.sink.symbol)
    target = scope.follow(args[pos])
    if member in ("writeHead", "headers") or pos == 0:
        if target.get("k") == "obj":
            return _header_object(model, scope, flow, target)
        if member == "writeHead":
            if pos == 1 and len(args) > 2:
                return None  # the status message
            return Verdict("JS-INJ-006", "low", ("which headers the object holds is not known",))
        if len(args) > 1:  # the request chooses the name of the header
            return None if _constant(target) is not None else Verdict("JS-INJ-006", "medium")
        unsure = () if reads(scope, args[pos], flow) else ("which headers the object holds is not known",)
        return Verdict("JS-INJ-006", "medium", unsure)
    return _header_value(model, scope, flow, _constant(scope.follow(args[0])), args[pos])


# -- paths ------------------------------------------------------------------------

_ROOTED = {"sendFile": 1, "sendfile": 1, "download": 1}
_SENDERS = ("npm:send#", "npm:koa-send#")


def _root_option(scope: Scope, flow, call) -> Optional[tuple]:
    """For the senders that keep a name inside a `root`: None when a fixed root does so, else doubts."""
    args = call.get("args") or []
    member = _member(flow.sink.symbol)
    options = args[2:3] if flow.sink.symbol.startswith(_SENDERS) else args[_ROOTED.get(member, len(args)):]
    for a in options:
        target = scope.follow(a)
        if target.get("k") in ("func", "str", "tpl"):
            continue
        if target.get("k") == "obj":
            props = {p.get("key"): p.get("value") for p in target.get("props") or [] if not p.get("spread")}
            if "root" in props:
                return () if reads(scope, props["root"], flow) else None
            if not any(p.get("spread") for p in target.get("props") or []):
                continue
        return ("the options of the call, which may set a `root`, cannot be read",)
    if flow.sink.symbol.startswith("npm:koa-send#"):
        return ("`koa-send` keeps the file inside the working directory, which may hold the app's own files",)
    if flow.sink.symbol.startswith("npm:fastify#") and member == "sendFile":
        return None  # @fastify/static always sends from its root
    return ()


def _judge_root(scope: Scope, flow, call) -> Optional[Verdict]:
    """The request data is in an argument after the file name: it counts when it is the `root`."""
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return None
    target = scope.follow(args[pos])
    found = []
    for obj, sure in _objects(scope, target, "root"):
        root = next((p.get("value") for p in obj.get("props") or [] if p.get("key") == "root"), None)
        if root is not None and reads(scope, root, flow):
            found.append(() if sure else (_UNSURE_OPTIONS.format("root"),))
    if found:
        return Verdict("JS-PATH-001", "high", min(found, key=len))
    if target.get("k") == "obj":
        return None
    if flow.sink.symbol.startswith("npm:fastify#") and _member(flow.sink.symbol) == "sendFile" \
            and target.get("k") != "func":
        return Verdict("JS-PATH-001", "high")  # the second argument is the root itself
    return None


def _leaves(body) -> bool:
    return bool(body) and body[-1].get("k") in ("return", "throw")


def _is_prefix_test(scope: Scope, c, name: str, flow) -> bool:
    """`name.startsWith(base + path.sep)`."""
    if not isinstance(c, dict) or c.get("k") != "call" or render(c.get("callee")) != f"{name}.startsWith":
        return False
    args = c.get("args") or []
    if len(args) != 1:
        return False
    base = args[0]
    if base.get("k") == "name":
        init, _ = scope.binding(base.get("id"))
        base = init if isinstance(init, dict) else base
    items = parts(scope, base)
    if not items:
        return False
    last = items[-1]
    closed = last.endswith("/") if isinstance(last, str) else render(last) in ("path.sep", "sep")
    return closed and all(isinstance(x, str) or render(x) in ("path.sep", "sep") or not reads(scope, x, flow)
                          for x in items)


def _prefix_guard(scope: Scope, s: dict, name: str, flow) -> tuple:
    """(branches of the `if` in which the name is inside, whether it leaves the function when it is not)."""
    cond, negated = s.get("cond") or {}, False
    while cond.get("k") == "unary" and cond.get("op") == "!":
        cond, negated = cond.get("e") or {}, not negated
    if cond.get("k") == "bin" and cond.get("op") == "||" and not negated:
        # `if (!inside(p) || other) return`
        for side in (cond.get("l") or {}, cond.get("r") or {}):
            if side.get("k") == "unary" and side.get("op") == "!" \
                    and _is_prefix_test(scope, side.get("e"), name, flow):
                return ("else",), _leaves(s.get("then"))
        return (), False
    if not _is_prefix_test(scope, cond, name, flow):
        return (), False
    if negated:
        return ("else",), _leaves(s.get("then"))
    return ("then",), _leaves(s.get("else"))


def _inside_after(scope: Scope, stmts: list, name: str, flow) -> bool:
    """Is the name surely inside once one of these statements has completed?"""
    for s in stmts:
        _tick(scope.model)
        k = s.get("k")
        if k == "if":
            if _prefix_guard(scope, s, name, flow)[1]:
                return True
            if all(_leaves(b) or _inside_after(scope, b, name, flow)
                   for b in (s.get("then") or [], s.get("else") or [])):
                return True
        elif k == "block" and _inside_after(scope, s.get("body") or [], name, flow):
            return True
        elif k == "try":
            if _inside_after(scope, s.get("finally") or [], name, flow):
                return True
            caught = s.get("catch")
            if _inside_after(scope, s.get("body") or [], name, flow) \
                    and (caught is None or _leaves(caught) or _inside_after(scope, caught, name, flow)):
                return True
    return False


def _substatements(s: dict) -> list:
    out = [(label, s[label]) for label in ("then", "else", "body", "catch", "finally") if isinstance(s.get(label), list)]
    return out + [("case", c.get("body") or []) for c in s.get("cases") or []]


def _ways(model, rel: str, fn) -> tuple:
    """(id of a node -> the statements around it as (list, index, branch), the `if`s), for a function and
    the functions written in it."""
    cache = _cache(model).setdefault("ways", {})
    if fn.id not in cache:
        functions = {f.id: f for f in model.ir[rel].functions}
        ways, ifs, seen = {}, [], {fn.id}
        stack = [(fn.body, ())]
        while stack:
            stmts, above = stack.pop()
            for i, s in enumerate(stmts):
                _tick(model)
                if s.get("k") == "if":
                    ifs.append(s)
                here = above + ((stmts, i, ""),)
                own = [v for key, v in s.items() if key not in ("then", "else", "body", "catch", "finally", "cases")]
                for d in _walk(own + [c.get("test") for c in s.get("cases") or []]):
                    ways[id(d)] = here
                    ref = d.get("ref")
                    if d.get("k") == "func" and ref in functions and ref not in seen:
                        seen.add(ref)
                        stack.append((functions[ref].body, here))
                for label, inner in _substatements(s):
                    stack.append((inner, above + ((stmts, i, label),)))
        cache[fn.id] = ways, ifs
    return cache[fn.id]


def _prefix_check(model, flow, call) -> tuple:
    """`const p = path.resolve(base, x); if (!p.startsWith(base + path.sep)) return ...; read(p)`.
    (does a check cover every way to the call, the line of a check that does not)."""
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args) or args[pos].get("k") != "name":
        return False, None
    name = args[pos]["id"]
    scope = Scope(model, flow.file, flow.line)
    init, decls = scope.binding(name)
    if not isinstance(init, dict) or _reassigned(decls, name) or init.get("k") != "call" \
            or render(init.get("callee")) not in ("path.resolve", "path.join", "path.normalize"):
        return False, None
    ways, ifs = _ways(model, flow.file, decls.fn)
    known = _cache(model).setdefault("inside", {})
    for stmts, i, branch in ways.get(id(call), ()):
        # the first statement of each list after which the name is inside, found once
        key = (flow.file, id(stmts), name)
        if key not in known:
            known[key] = next((j for j, s in enumerate(stmts) if _inside_after(scope, [s], name, flow)),
                              len(stmts))
        if known[key] < i or branch and stmts[i].get("k") == "if" \
                and branch in _prefix_guard(scope, stmts[i], name, flow)[0]:
            return True, None
    for s in ifs:
        inside, leaves = _prefix_guard(scope, s, name, flow)
        if leaves or "then" in inside:
            return False, s.get("line")
    return False, None


def _leading_slash_normalize(scope: Scope, e, depth: int = 0) -> bool:
    """`normalize('/' + x)`: a common way to drop `..`, which works for `/` but not for every system."""
    for d in iter_exprs([e]):
        if d["k"] == "call" and render(d.get("callee")).endswith("normalize"):
            got = parts(scope, (d.get("args") or [{}])[0])
            if got and isinstance(got[0], str) and got[0].startswith("/"):
                return True
        if d["k"] == "name" and depth < 3:
            init, _ = scope.binding(d.get("id"))
            if isinstance(init, dict) and _leading_slash_normalize(scope, init, depth + 1):
                return True
    return False


def _parsed_pathname(scope: Scope, e, depth: int = 0) -> bool:
    """`new URL(..).pathname`, which has no `..` left in it unless it is decoded afterwards."""
    for d in iter_exprs([e]):
        if d["k"] == "call" and render(d.get("callee")).startswith("decodeURI"):
            return False
        if d["k"] == "member" and d.get("prop") == "pathname":
            made = scope.follow(d.get("obj"))
            if made.get("k") in ("new", "call") and render(made.get("callee")) == "URL":
                return True
        if d["k"] == "name" and depth < 3:
            init, _ = scope.binding(d.get("id"))
            if isinstance(init, dict) and _parsed_pathname(scope, init, depth + 1):
                return True
    return False


# Where an upload library put the file: only on the objects the library fills, never on a field of the body
# that happens to be called `file`.
_GENERATED = re.compile(r"^((req|request|ctx|ctx\.request)\.files?|@UploadedFiles?\(\) \w+)(\.\w+|\.\*)*"
                        r"\.(path|destination|filename|tempFilePath|filepath)$")


def _judge_path(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    member = _member(flow.sink.symbol)
    pos = flow.sink.args[0]
    scope = Scope(model, flow.file, flow.line)
    severity = "medium" if member.removesuffix("Sync") in _LOOKUPS else "high"
    doubts: tuple = ()
    source = flow.source[2]
    if _GENERATED.search(flow.source[2]):
        return None  # the client does not choose it
    if re.search(r"\.files?\b.*\.originalname$", source):
        doubts = ("multer removes the directories from the file name unless `preservePath` is set",)
    if member in _ROOTED or flow.sink.symbol.startswith(_SENDERS):
        if pos >= (2 if flow.sink.symbol.startswith(_SENDERS) else 1):
            return _judge_root(scope, flow, call)
        got = _root_option(scope, flow, call)
        if got is None:
            return None
        doubts += got
    if pos < len(args):
        e = args[pos]
        target = scope.follow(e)
        if target.get("k") == "member" and _GENERATED.search(render(target)):
            return None
        covered, partly = _prefix_check(model, flow, call)
        if covered and all("is checked on line" in d or "the simpler parser" in d for d in flow.doubts):
            return None
        if partly is not None and not covered:
            doubts += (f"the prefix check on line {partly} does not cover every way to this call",)
        if _parsed_pathname(scope, e):
            doubts += ("`new URL` removes `..` from a pathname; only an encoded form can be left",)
        if _leading_slash_normalize(scope, e):
            doubts += ("`normalize('/' + ...)` removes `..`, though not every form on every system",)
    return Verdict("JS-PATH-001", severity, doubts)


_JUDGES = {PATH: _judge_path, SSRF: _judge_ssrf, REDIRECT: _judge_redirect, HEADER: _judge_header}
_GENERIC = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "connect", "create",
            "default", "del"}
_CLIENT_NAMES = re.compile(r"axios|http|client|^api$|got|request|superagent|needle|fetch|agent", re.I)


def _not_a_client(flow) -> bool:
    """A call matched by a method name that any object may have (`cache.get`)."""
    if flow.sink.kind != SSRF or _member(flow.sink.symbol) not in _GENERIC:
        return False
    for doubt in flow.doubts:
        found = re.match(r"the object `(.*)` is not traced", doubt)
        if found:
            return not _CLIENT_NAMES.search(found[1].rsplit(".", 1)[-1])
    return False


def _redirects(fn) -> bool:
    """Is the method marked `@Redirect`, so that the `url` it returns is where the visitor goes?"""
    return any(render(d.get("callee")) == "Redirect" or str((d.get("callee") or {}).get("sym")).endswith("#Redirect")
               for d in fn.decorators)


def _prop(scope: Scope, e: dict, name: str) -> Optional[dict]:
    """The value written as `name` in the object `e` is."""
    e = scope.follow(e)
    if e.get("k") != "obj":
        return None
    return next((p.get("value") for p in e.get("props") or [] if p.get("key") == name), None)


def _judge_return(model, flow) -> Optional[Verdict]:
    """A redirect made from what the handler returns: `@Redirect` in NestJS, `redirect.destination` in Next.js."""
    target, _, path = flow.sink.symbol.removeprefix("return:").partition("#")
    scope = Scope(model, flow.file, flow.line)
    unread = ("which part of the returned value holds the request data is not clear",)
    found = None
    for fn in scope.functions:
        found = next((s for s in _decls(model, fn).nodes
                      if s.get("k") == "return" and s.get("line") == flow.line and s.get("e")), None)
        if found:
            break
    if target == "nestjs" and (found is None or not _redirects(fn)):
        return None
    if found is None:
        return Verdict("JS-REDIR-001", "medium", unread)
    value = scope.follow(found["e"])
    if not path:  # a value returned whole; one written out is for the sink of its property
        return None if value.get("k") == "obj" else Verdict("JS-REDIR-001", "medium", unread)
    for name in path.split("."):
        value = _prop(scope, value, name)
        if value is None:
            return Verdict("JS-REDIR-001", "medium", unread)
    got = _target_of(model, scope, flow, value)
    return None if got is None else Verdict("JS-REDIR-001", "medium", got)


def _judge(model, flow) -> Optional[Verdict]:
    if flow.sink.symbol.startswith("return:"):
        return _judge_return(model, flow)
    calls = _calls_at(model, flow)
    if not calls:
        return Verdict(flow.sink.rule, _SEVERITY[flow.sink.rule], ("the call at this line could not be read",))
    found = [_JUDGES[flow.sink.kind](model, flow, c) for c in calls]
    kept = [v for v in found if v is not None]
    # in doubt between calls of one line, report
    return min(kept, key=lambda v: len(v.doubts)) if kept else None


# -- what the older pattern detectors reported ---------------------------------------

_OLD_FS = {"readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "createReadStream",
           "createWriteStream"}
_OLD_VERBS = {"get", "post", "put", "patch", "delete", "request"}
_OLD_CLIENTS = {"axios", "http", "https"}
_BARE_CLIENTS = {"fetch", "axios", "got"}
_SET_HEADER = {"set", "header", "append", "setHeader"}
_OLD_SUFFIXES = (".js", ".ts")
_BUILD_SCRIPT = re.compile(r"(^|/)(scripts|tools|build)/|(^|/)[^/]*(\.config|gulpfile|gruntfile)[^/]*\.[cm]?[jt]s$", re.I)


class _Nothing:
    source = None
    steps = ()


def _harmless(model, rel: str, line: int, rule: str, e) -> bool:
    """Surely not something a client chooses."""
    scope = Scope(model, rel, line)
    if free(scope, e):
        return True
    if rule == "JS-PATH-001":
        target = scope.follow(e)
        return target.get("k") == "call" and render(target.get("callee")) == "path.basename"
    if _written(scope, e):
        return False
    where, tail = shape(scope, e, _Nothing)
    if rule == "JS-REDIR-001":
        return where == FIXED or _encoded(scope, e) or _own_url(scope, e)
    return where == FIXED and all(_encoded(scope, x) or free(scope, x) for x in tail)


def _old_rule(call: dict) -> Optional[tuple[str, str]]:
    """(rule, what is called) for a call an older detector reported when its first argument was built."""
    if call.get("k") != "call":
        return None
    callee = call.get("callee") or {}
    member = callee.get("k") == "member"
    name = callee.get("prop") if member else callee.get("id")
    if name in _OLD_FS:
        return "JS-PATH-001", name
    if not member:
        return None  # a bare `fetch` is the global one, which the analysis knows
    owner = callee.get("obj") or {}
    if name in _OLD_VERBS and owner.get("k") == "name" and owner.get("id") in _OLD_CLIENTS:
        return "JS-SSRF-001", f"{owner['id']}.{name}"
    if name == "redirect":
        return "JS-REDIR-001", "redirect"
    args = call.get("args") or []
    if name in _SET_HEADER and len(args) > 1 and (_constant(args[0]) or "").lower() == "location":
        return "JS-REDIR-001", f"{name}('Location', ...)"
    return None


def _package(spec: str) -> str:
    spec = spec.removeprefix("node:")
    return "/".join(spec.split("/")[:2 if spec.startswith("@") else 1])


# the packages the tables say something about; for the others a quiet line would be a guess
_KNOWN_PACKAGES = {_package(entry.symbol.split("#")[0].split(":", 1)[1])
                   for entry in (*PLACE_SINKS, *PLACE_SANITIZERS, *PLACE_MODELS)
                   if entry.symbol.startswith(("npm:", "node:"))}


def _from_package(model, rel: str, call: dict) -> bool:
    """Is the called thing one the data-flow analysis knows by its package? Then what it says stands."""
    e = call.get("callee") or {}
    while e.get("k") in ("member", "call"):
        e = e.get("obj") or e.get("callee") or {}
    sym = str(e.get("sym") or "")
    if sym.startswith(("npm:", "node:")):
        return _package(sym.split("#")[0].split(":", 1)[1]) in _KNOWN_PACKAGES
    return any(not i.resolved and not i.spec.startswith((".", "/")) and _package(i.spec) in _KNOWN_PACKAGES
               for i in _imports(model, rel).get(e.get("id"), []))


def _known_response(model, rel: str, line: int, call: dict, handlers) -> bool:
    """Is the object what answers the request: the response parameter of an Express, Fastify or pages API
    handler, or the context of a Koa or Hono one? The analysis knows those and what it says stands."""
    e = call.get("callee") or {}
    while e.get("k") in ("member", "call"):
        e = e.get("obj") or e.get("callee") or {}
    for fn in Scope(model, rel, line).functions:
        for i, p in enumerate(fn.params):
            if p.name != e.get("id"):
                continue
            entry = handlers.get(fn.id)
            if entry is None or p.decorators:
                return False
            if entry.framework in ("koa", "hono"):
                return i == 0
            typed = entry.framework in ("express", "fastify") \
                or entry.framework == "nextjs" and entry.kind == "pages_api"
            return typed and i > 0
    return False


def _old_calls(model, routes: list):
    """(rule, what, file, line) on objects that are not known by their package."""
    handlers = entries(model, routes)
    for rel in sorted(model.ir):
        if not rel.endswith(_OLD_SUFFIXES):
            continue
        for fn in model.ir[rel].functions:
            for call in iter_calls(fn):
                got = _old_rule(call)
                args = call.get("args") or []
                if got and got[1].endswith("('Location', ...)"):
                    args = args[1:]
                if not got or not args or _from_package(model, rel, call):
                    continue
                line = call.get("line", 0)
                if got[0] == "JS-REDIR-001" and _known_response(model, rel, line, call, handlers):
                    continue
                if not _harmless(model, rel, line, got[0], args[0]):
                    yield (*got, rel, line)


def _moved_calls(model):
    """(rule, what, file, line) of the clients and redirects given an address that may have been moved."""
    for rel in sorted(model.ir):
        for fn in model.ir[rel].functions:
            for call in iter_calls(fn):
                got, args = _old_rule(call), call.get("args") or []
                if got and got[1].endswith("('Location', ...)"):
                    args = args[1:]
                client = (call.get("callee") or {}).get("id")
                if got and got[0] != "JS-PATH-001" or client in _BARE_CLIENTS:
                    line = call.get("line", 0)
                    scope = Scope(model, rel, line)
                    if any(_may_be_moved(scope, a, set()) for a in args[:2]):
                        yield (*(got or ("JS-SSRF-001", client)), rel, line)


def _old_flow(model, flow) -> bool:
    """A sink reached by a value that was not traced counts only where an older detector looked."""
    if not flow.file.endswith(_OLD_SUFFIXES):
        return False
    member = _member(flow.sink.symbol)
    symbol = flow.sink.symbol
    if flow.sink.args and flow.sink.args[0] and symbol.startswith("npm:axios#"):
        return False  # the options; the address has its own entry
    if flow.sink.kind == PATH:
        wanted = member in _OLD_FS
    elif flow.sink.kind == SSRF:
        wanted = symbol == "global:fetch" or bool(re.match(r"(npm:axios|node:https?)#", symbol)) \
            and member in _OLD_VERBS
    else:
        wanted = flow.sink.kind == REDIRECT and member == "redirect"
    return wanted and any(
        c.get("args") and not _harmless(model, flow.file, flow.line, flow.sink.rule, c["args"][0])
        for c in _calls_at(model, flow))


# -- archive entries --------------------------------------------------------------

_ARCHIVES = {"adm-zip", "unzipper", "tar", "tar-stream", "yauzl", "unzip", "unzip-stream", "jszip", "decompress",
             "node-stream-zip", "yauzl-promise", "@zip.js/zip.js"}
_ENTRY_PROPS = {"entryName", "fileName"}  # names only an archive entry has
_ENTRY_OF = re.compile(r"(^|\.)(entry|header|zipEntry|file)\.(path|name)$", re.I)
_WRITES = {"createWriteStream", "writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync",
           "outputFile", "outputFileSync", "ensureDir", "ensureDirSync", "symlink", "symlinkSync"}


def _entry_name(scope: Scope, e, depth: int = 0) -> Optional[str]:
    """The text of the entry name that `e` is built from."""
    if not isinstance(e, dict) or depth > 4:
        return None
    if e.get("k") == "call" and render(e.get("callee")) in ("path.basename", "basename"):
        return None
    if e.get("k") == "member":
        text = render(e)
        if e.get("prop") in _ENTRY_PROPS or _ENTRY_OF.search(text):
            return text
    if e.get("k") == "name":
        init, _ = scope.binding(e.get("id"))
        return _entry_name(scope, init, depth + 1)
    for value in e.values():
        for child in value if isinstance(value, list) else [value]:
            got = _entry_name(scope, child, depth + 1) if isinstance(child, dict) else None
            if got:
                return got
    return None


def _checks_a_path(body) -> bool:
    return any(d.get("k") == "call" and render(d.get("callee")).rpartition(".")[2] in ("startsWith", "relative")
               or d.get("k") == "str" and d.get("v") == ".." for d in _walk(body))


def _zip_slip(model) -> list:
    """(file, line, entry name, checked) for entry names that are part of a path that is written."""
    out = []
    for rel in sorted(model.ir):
        f = model.ir[rel]
        if not any(i.spec in _ARCHIVES for i in f.imports):
            continue
        for fn in f.functions:
            for call in iter_calls(fn):
                callee = call.get("callee") or {}
                name = callee.get("prop") or callee.get("id")
                args = call.get("args") or []
                if name not in _WRITES or not args:
                    continue
                line = call.get("line", 0)
                scope = Scope(model, rel, line)
                used = args[:2 if "symlink" in name else 1]
                entry = next((x for x in (_entry_name(scope, a) for a in used) if x), None)
                if entry is not None:
                    known = _cache(model).setdefault("checks", {})
                    for g in scope.functions:
                        if g.id not in known:
                            known[g.id] = _checks_a_path(g.body)
                    checked = any(known[g.id] for g in scope.functions if g.id != f.top)
                    out.append((rel, line, entry, checked))
    return out


# -- the findings ------------------------------------------------------------------

def _describe(flow, certain: bool, doubts: list, others: int) -> str:
    file, line, read = flow.source
    what = "the redirect made from what the handler returns" if flow.sink.symbol.startswith("return:") \
        else _label(flow.sink.symbol)
    text = f"Request data reaches {what}. Source: {read} ({file}:{line})."
    if flow.steps:
        text += " Steps: " + " -> ".join(f"{step} ({f}:{n})" for f, n, step in flow.steps) + "."
    if not certain and doubts:
        text += " Not certain: " + "; ".join(doubts) + "."
    if others:
        text += f" Reached by {others} other traced value{'s' if others > 1 else ''} too."
    return text


def findings_of(model, routes: list, flows: list) -> list:
    """One finding for each rule and sink line from the flows that were traced; then, on lines with no
    such finding, at most one REVIEW for a value that was not traced."""
    spots: dict = {}
    untraced: dict = {}
    _cache(model)["work"] = 0
    spent = False

    def gap(rel, line, what):
        # one for each file
        noted = model.cache.setdefault("js_taint_gaps", {})
        if not any(r == rel and w == _SPENT + what for r, _, w in noted):
            noted[rel, line, _SPENT + what] = None

    for flow in flows:
        if flow.source is None:
            try:
                if not spent and _old_flow(model, flow):
                    untraced.setdefault((flow.file, flow.line), (flow.sink.rule, _label(flow.sink.symbol)))
            except _Spent:
                spent = True
            if spent:
                gap(flow.file, flow.line, "calls given a value that was not traced were not looked at")
            continue
        if _not_a_client(flow):
            continue
        try:
            verdict = None if spent else _judge(model, flow)
        except _Spent:
            spent = True
        if spent:
            gap(flow.file, flow.line, "what is done with request data at the calls after this was not read")
            verdict = Verdict(flow.sink.rule, _SEVERITY[flow.sink.rule], ("the call was not looked at",))
        if verdict is None:
            continue
        certain = bool(flow.certain) and not verdict.doubts
        doubts = list(dict.fromkeys([*flow.doubts, *verdict.doubts]))
        if not certain and not doubts:
            doubts = ["a step of the way could not be proven"]
        spots.setdefault((verdict.rule, flow.file, flow.line), []).append((certain, flow, verdict, doubts))

    out, taken = [], set()

    def add(rule, severity, title, text, file, line, source, confidence):
        route = _route_of(model, routes, source) or _route_of(model, routes, (file, line))
        out.append(js_finding(rule, severity, title, text, file, line, model=model, route=route,
                              api_surface=bool(route and route.meta.get("api_surface")), confidence=confidence))

    order = {"high": 0, "medium": 1, "low": 2}
    for (rule, file, line), found in sorted(spots.items()):
        certain, flow, verdict, doubts = min(
            found, key=lambda x: (not x[0], order[x[2].severity], len(x[3]), str(x[1].source)))
        others = len({f.source for _, f, _, _ in found} - {flow.source})
        taken.add((file, line))
        add(rule, verdict.severity, _TITLES[rule], _describe(flow, certain, doubts, others), file, line,
            flow.source[:2], None if certain else "REVIEW")

    try:
        for rule, what, file, line in _old_calls(model, routes):
            untraced.setdefault((file, line), (rule, what))
    except _Spent:
        for rel in sorted(model.ir):
            gap(rel, 1, "calls on objects that are not known were not all looked at")

    def add_untraced(rule, what, file, line):
        add(rule, "low", _UNTRACED[rule],
            f"{what} is given a value that is not a constant, and where it comes from was not traced. "
            "Check that no request data can reach it.", file, line, None, "REVIEW")

    for (file, line), (rule, what) in sorted(untraced.items()):
        if not ((file, line) in taken or rule == "JS-PATH-001" and _BUILD_SCRIPT.search(file)):
            add_untraced(rule, what, file, line)

    try:
        entries_written = _zip_slip(model)
    except _Spent:
        entries_written = []
        for rel in sorted(model.ir):
            gap(rel, 1, "archive entry names were not all looked at")
    for file, line, entry, checked in entries_written:
        if (file, line) in taken:
            continue
        why = "A check of the path is in this function; make sure it refuses every name that leaves the " \
              "target directory." if checked else "No check of the resulting path is in this function."
        add("JS-PATH-001", "medium" if checked else "high",
            "Zip slip: an archive entry name is part of a written path",
            f"`{posixpath.basename(entry)}` is the name stored in an archive and may hold `../`. {why} "
            "Whether the archive can come from a user is not known.", file, line, None, "REVIEW")

    # last, so that the work it takes is never missing above
    try:
        for rule, what, file, line in _moved_calls(model):
            if (file, line) not in taken and (file, line) not in untraced:
                untraced[file, line] = (rule, what)
                add_untraced(rule, what, file, line)
    except _Spent:
        for rel in sorted(model.ir):
            gap(rel, 1, "fixed addresses that may be moved were not all looked at")
    return sorted(out, key=lambda f: (f.file, f.line, f.check_id))


def check(model, routes: list) -> list:
    from checks.jsengine import taint

    flows = taint.flows(model, routes, PLACE_SINKS, PLACE_SANITIZERS, PLACE_MODELS)
    return findings_of(model, routes, flows)
