"""Calls, members and imported names for the data-flow solver: the sinks and tables, the built-in
functions of the language and what a first-party summary does to the caller."""
from __future__ import annotations

import re
from functools import partial

from checks.jsengine import project
from checks.jsengine import taint_doubts as D
from checks.jsengine import taint_values as V
from checks.jsengine.exprs import text as render
from checks.jsengine.taint_sources import Request, is_response, source
from checks.jsengine.taint_types import Flow

_NODE_BUILTINS = {"child_process", "fs", "fs/promises", "vm", "path", "util", "url", "http", "https", "net", "os",
                  "crypto", "querystring", "stream", "zlib", "module", "worker_threads", "dns", "tls", "events"}
_OBJECTS = ("Response", "Reply", "Context", "Request", "ServerResponse")
# the objects that answer a request, followed into the functions they are given to
_ANSWERS = {("Response",), ("Reply",), ("Context",), ("Context", "response"), ("ServerResponse",)}
_CHECK_NAME = re.compile(r"valid|check|assert|verify|ensure|sanitiz|guard|schema|parse|clean|allow|restrict|permit", re.I)
_REQUEST_NAMES = {"req", "request", "ctx"}
_REQUEST_PARTS = {"query", "body", "params", "headers", "cookies", "url", "originalUrl"}

# methods whose result is text whatever the receiver is, and those that give a list of texts
_TEXTUAL = {"trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase",
            "toString", "substring", "substr", "padStart", "padEnd", "repeat", "normalize", "charAt"}
_TEXTS = {"split", "match", "matchAll"}
_PASS = {"valueOf", "slice", "at", "get", "getAll", "entries", "values", "keys", "pop", "shift", "reverse", "flat",
         "next", "toSorted", "toReversed"}
# methods whose callback decides which elements count
_PICKS = {"find", "findLast", "findIndex", "findLastIndex", "some", "every", "filter"}
_TESTS = {"includes", "indexOf", "lastIndexOf", "startsWith", "endsWith", "test", "search", "has", "localeCompare"}
_FOLDS = {"reduce", "reduceRight"}
_STORES = {"push", "unshift", "add", "set", "append", "splice", "fill"}
_EACH = {"map", "flatMap", "forEach", "filter", "find", "findLast", "some", "every", "findIndex", "sort"}
_NUMERIC = {"Number", "parseInt", "parseFloat", "Boolean", "BigInt", "isNaN", "isFinite", "Symbol",
            "setImmediate", "clearTimeout", "clearInterval", "alert"}
_SAME = {"Object", "Array", "decodeURIComponent", "decodeURI", "atob", "btoa", "structuredClone", "Set", "Map",
         "URL", "URLSearchParams", "Error", "Buffer", "unescape", "FormData", "Headers"}
_PRISMA_CLIENT = re.compile(r"generated/(.*/)?prisma|prisma/(.*/)?client", re.I)
# a folder any generator may write to: Prisma's when its client is imported from it by name
_GENERATED_CLIENT = re.compile(r"generated/(.*/)?client", re.I)
# lodash functions that only copy: each value stays under its own name
_COPIES = {"clone", "cloneDeep", "pick", "omit", "merge", "assign", "defaults", "defaultsDeep"}
# methods whose name alone says that they take SQL text: reported on an object that is not traced, too
_TELLING = {"$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "andWhereRaw", "orWhereRaw", "orderByRaw",
            "groupByRaw", "havingRaw", "orHavingRaw", "joinRaw", "fromRaw"}
# methods that move the elements of a list to other positions
_MOVES = {"shift", "unshift", "splice", "reverse", "sort", "toSorted", "toReversed", "toSpliced"}
# of these, the ones after which it is open what stands at which position of the list itself
_REORDERS = {"shift", "splice", "reverse", "sort"}
_UNPLACED = V.UNPLACED
_ENCODERS = {"encodeURIComponent", "encodeURI", "escape"}
# Node functions that only build a new value from their arguments
_PURE = {("path", "join"), ("path", "resolve"), ("path", "relative"), ("path", "dirname"), ("path", "extname"),
         ("util", "format"), ("path", "parse"), ("path", "format")}
# Node and query-string functions that build an object from text, and what its members then are: with
# `qs` anything, else strings. The names of the members are the client's in every one.
_PARSERS = {("qs", "parse"): V.ANY, ("url", "parse"): V.ANY, ("querystring", "parse"): V.STRMAP,
            ("url", "URL"): V.STRMAP, ("url", "URLSearchParams"): V.STRMAP}
_URL_TEXT = ("href", "protocol", "host", "hostname", "port", "pathname", "path", "search", "hash", "auth")
# calls that hand the client they are called on to their callback
_HAND_ON = {"connect", "getConnection", "transaction", "$transaction"}


def parse_symbol(symbol: str) -> tuple:
    """(package, member path) of a symbol written in a table."""
    kind, _, rest = symbol.rstrip("=").partition(":")
    if kind == "any":
        return "any", (rest,)
    if kind == "global":
        return "global", tuple(rest.split("."))
    spec, _, export = rest.rpartition("#")
    if not spec:
        spec, export = export, ""
    return _spec(spec), _path(tuple(export.split(".")) if export else ())


def _spec(spec: str) -> str:
    return spec[5:] if spec.startswith("node:") else spec


def _path(path: tuple) -> tuple:
    while path and path[0] in ("default", "*"):
        path = path[1:]
    return path


def _within(wanted: tuple, path: tuple) -> bool:
    it = iter(path)
    return all(any(x == w for x in it) for w in wanted)


def _wild(want: tuple, path: tuple) -> str | None:
    """`*` stands for any chain of members: "exact" when every one stood for none, "loose" otherwise."""
    if not want:
        return "exact" if not path else None
    if want[0] != "*":
        return _wild(want[1:], path[1:]) if path and path[0] == want[0] else None
    for skip in range(len(path) + 1):
        got = _wild(want[1:], path[skip:])
        if got:
            return got if skip == 0 else "loose"
    return None


def match(sym: tuple, wanted: tuple) -> str | None:
    """"exact", "loose" (through a chain of calls) or None."""
    spec, path = sym[0], _path(sym[1])
    if spec != wanted[0]:
        return None
    if spec == "vm" and path[:1] == ("Script",) and len(path) > 1:
        return None  # the code was given to `new Script`; its methods take a context, not code
    want = wanted[1]
    if "*" in want:
        got = _wild(want, path)
        return got and ("exact" if got == "exact" else "loose")
    if path == want:
        return "exact"
    if not want or not path or path[-1] != want[-1]:
        return None
    if want[0] in _OBJECTS and path[0] == want[0]:
        return "exact"  # `res.status(200).send(..)`
    return "loose" if spec != "global" and _within(want, path) else None


def _by_package(table: list) -> dict:
    """package -> [(place in the table, parsed symbol, entry)]: an entry only matches symbols of its package."""
    out: dict = {}
    for at, (wanted, entry) in enumerate(table):
        out.setdefault(wanted[0], []).append((at, wanted, entry))
    return out


def _entries(by_package: dict, syms) -> list:
    """The entries for the packages of `syms`, in the order of the table."""
    found = [x for package in {s[0] for s in syms} for x in by_package.get(package, ())]
    return [(wanted, entry) for _, wanted, entry in sorted(found, key=lambda x: x[0])]


class Calls:
    def __init__(self, solver, sinks, sanitizers, models):
        self.solver = solver
        self.model = solver.model
        self.program = solver.program
        self.sinks = [(parse_symbol(s.symbol), s) for s in sinks]
        self.sanitizers = [(parse_symbol(s.symbol), s) for s in sanitizers]
        self.models = [(parse_symbol(m.symbol), m) for m in models]
        self.sanitizers_of = _by_package(self.sanitizers)
        self.models_of = _by_package(self.models)
        self.by_last: dict = {}
        self.by_assign: dict = {}  # property -> sinks that are written to, not called
        self.by_return: dict = {}  # framework -> (property path, sink) for what a route handler returns
        for s in sinks:
            if s.symbol.startswith("return:"):
                name, _, path = s.symbol[len("return:"):].partition("#")
                self.by_return.setdefault(name, []).append((tuple(path.split(".")) if path else (), s))
        self.sinks = [x for x in self.sinks if not x[1].symbol.startswith("return:")]
        for wanted, s in [x for x in self.sinks if x[1].symbol.endswith("=")]:
            self.by_assign.setdefault(wanted[1][-1], []).append((wanted, s))
        for wanted, s in [x for x in self.sinks if not x[1].symbol.endswith("=")]:
            self.by_last.setdefault(wanted[1][-1] if wanted[1] else "", []).append((wanted, s))
        self.packages = {_spec(i.spec) for f in self.model.ir.values() for i in f.imports
                         if not i.resolved and not i.spec.startswith((".", "/"))}
        self.patches: set = set()
        self.exporting: set = set()
        self.exports: dict = {}  # file -> what it exports and hands on

    # -- names of other files ---------------------------------------------------

    def outer_name(self, frame, e) -> V.Val:
        ident, sym = e.get("id", ""), e.get("sym")
        rel = frame.rel
        if ident == "this":
            cls = self.program.class_of(frame.fn.id)
            return V.Val(cls=frozenset([cls]) if cls else frozenset(), unk="`this`")
        found = []
        for imp in self.model.ir[rel].imports:
            for n in imp.names:
                if n.get("local") == ident:
                    found.append(self.imported(frame, imp, n.get("imported", "default")))
        if found:
            return V.join_all(found)
        if sym and sym.startswith("npm:"):
            spec, _, export = sym[4:].rpartition("#")
            return V.Val(syms=frozenset([(_spec(spec), _path((export,)))]))
        cls = self.program.class_named(rel, ident)
        if cls:
            return V.Val(cls=frozenset([cls]))
        if ident in ("undefined", "NaN", "Infinity", "__dirname", "__filename"):
            return V.CONST
        return V.Val(syms=frozenset([("global", (ident,))]), unk=f"`{ident}`, which the code does not declare")

    def imported(self, frame, imp, name) -> V.Val:
        if imp.resolved not in self.model.ir and (
                name == "PrismaClient" or name in ("Prisma", "default", "*") and (
                    _PRISMA_CLIENT.search(imp.spec) or _GENERATED_CLIENT.search(imp.spec)
                    and any(n.get("imported") in ("PrismaClient", "Prisma") for n in imp.names))):
            # Prisma writes its client into a folder of the app, which is not kept with the code
            return V.Val(syms=frozenset([("@prisma/client", _path((name,)))]))
        if imp.resolved is None:
            if imp.spec.startswith((".", "/")):
                return V.unknown(f"the import `{imp.spec}` is not resolved")
            return V.Val(syms=frozenset([(_spec(imp.spec), _path((name,)))]))
        if imp.resolved not in self.model.ir:
            return V.unknown(f"`{imp.resolved}` is not analysed")
        if name == "*":
            return V.Val(syms=frozenset([("module:" + imp.resolved, ())]))
        return self.exported(frame, imp.resolved, name)

    def exports_of(self, rel) -> tuple:
        """({name: exports}, [(import, name)] of what `export .. from` hands on) of the file."""
        got = self.exports.get(rel)
        if got is None:
            f = self.model.ir[rel]
            named: dict = {}
            for e in f.exports:
                named.setdefault(e.name, []).append(e)
            got = self.exports[rel] = named, [(imp, n) for imp in f.imports if imp.resolved in self.model.ir
                                              for n in imp.names if n.get("local") is None]
        return got

    def exported(self, frame, rel, name, depth=0) -> V.Val:
        """What the file `rel` exports as `name`."""
        key = (rel, name)
        if key in self.exporting or depth > 8 or rel not in self.model.ir:
            return V.CONST
        self.exporting.add(key)
        try:
            out = [self.solver.read_cell(frame, ("export", rel, name))]
            found = False
            named, handed_on = self.exports_of(rel)
            for e in named.get(name, ()):
                if e.value is not None:
                    found = True
                    out.append(self.value_in(frame, rel, e.value))
                elif e.sym:
                    found = True
                    local = e.sym.rpartition("@")[0].rpartition("#")[2]
                    out.append(self.value_in(frame, rel, {"k": "name", "id": e.local or local, "sym": e.sym,
                                                          "line": e.line}))
            for imp, n in handed_on:
                if n.get("exported") in (name, "*"):
                    found = True
                    wanted = name if n.get("imported") == "*" and n.get("exported") == "*" else n.get("imported")
                    if n.get("imported") == "*" and n.get("exported") != "*":
                        out.append(V.Val(syms=frozenset([("module:" + imp.resolved, ())])))
                    else:
                        out.append(self.exported(frame, imp.resolved, wanted, depth + 1))
            if name != "default":
                whole = self.solver.read_cell(frame, ("export", rel, "default"))
                if whole is not V.CONST:
                    found = True
                    out.append(self.member(frame, whole, name))
            got = V.join_all(out)
            if name == "default" and not found and got is V.CONST:
                return V.Val(syms=frozenset([("module:" + rel, ())]))
            return got
        finally:
            self.exporting.discard(key)

    def value_in(self, frame, rel, expr) -> V.Val:
        """The value of an expression of the module body of `rel`, seen from another function."""
        k = expr.get("k")
        top = self.program.top(rel)
        if k == "name":
            found = self.program.owner(top, expr.get("id", ""), expr.get("sym"))
            if found is None:
                return self.outer_name(_Elsewhere(self.program, rel, frame), expr)
            init = self.program.function_value(*found)
            if init and self.program.writes(*found) <= 1:
                return V.Val(funcs=frozenset([init]))
            return self.solver.read_cell(frame, found)
        if k == "func":
            return V.Val(funcs=frozenset([expr.get("ref")]))
        if k == "obj":
            fields = {p["key"]: self.value_in(frame, rel, p["value"]) for p in expr.get("props") or []
                      if p.get("key") is not None and not p.get("spread")}
            return V.Val(fields=fields, closed=len(fields) == len(expr.get("props") or []))
        if k == "class":
            cls = self.program.class_named(rel, expr.get("ref", ""), expr.get("line"))
            return V.Val(cls=frozenset([cls]) if cls else frozenset())
        other = _Elsewhere(self.program, rel, frame)
        return self.solver.eval(other, _state(), expr)

    # -- members ----------------------------------------------------------------

    def member(self, frame, base: V.Val, name: str) -> V.Val:
        got = V.member(base, name)
        modules = [s for s in base.syms if s[0].startswith("module:")]
        if modules:
            got = got.with_(syms=frozenset(s for s in got.syms if not s[0].startswith("module:")))
            for spec, path in modules:
                if not path:
                    got = V.join(got, self.exported(frame, spec[7:], name))
        if name == "locals" and is_response(base):
            stored = self.solver.request_attr(frame, name)
            got = got if stored is None else V.join(got, stored)
        for cls in base.cls:
            methods = []
            for fid in self.program.methods(cls, name):
                fn = self.program.functions[fid][1]
                if not fn.accessor:
                    methods.append(fid)
                elif not fn.params:  # a getter: reading it runs it
                    got = V.join(got, self.got(frame, fid))
            if methods:
                got = V.join(got, V.Val(funcs=frozenset(methods)))
            for key in self.program.lineage(cls):
                got = V.join(got, self.solver.read_cell(frame, ("this", key, name)))
                for field in self.program.classes[key].fields:
                    if field.get("name") == name and field.get("init") is not None:
                        got = V.join(got, self.value_in(frame, key[0], field["init"]))
        return got

    def got(self, frame, fid) -> V.Val:
        """What the getter `fid` gives."""
        summary = self.solver.summary(frame, fid)
        return V.CONST if summary is None else V.substitute(summary.ret, fid, [])

    def this_member(self, frame, name: str) -> V.Val:
        cls = self.program.class_of(frame.fn.id)
        if cls is None:
            return V.unknown(f"`this.{name}`")
        got = self.member(frame, V.Val(cls=frozenset([cls])), name)
        typed = self.program.constructor_type(cls, name)
        if typed and not got.funcs:
            value = V.Val(cls=frozenset([typed]))
            got = V.join(got.with_(unk=None), value) if got is not V.CONST else value
        packaged = None if typed or got.funcs else self.program.constructor_package(cls, name)
        if packaged:
            value = V.Val(syms=frozenset([(_spec(packaged[0]), _path((packaged[1],)))]))
            got = V.join(got.with_(unk=None), value) if got is not V.CONST else value
        if got is V.CONST and not any(f.get("name") == name for f in self.program.classes[cls].fields) \
                and ("this", cls, name) not in self.solver.cells:
            return V.unknown(f"`this.{name}`, which the class does not set")
        return got

    def patched(self, base: V.Val, path: list) -> None:
        for spec, p in base.syms:
            if all(x is not None for x in path):
                self.patches.add((spec, _path(p + tuple(path))))

    # -- calls ------------------------------------------------------------------

    def closure(self, frame, state, ref) -> V.Val:
        """A function literal: what it does with the names around it is done by the function it is in."""
        if ref not in self.program.functions:
            return V.CONST
        solver = self.solver
        solver.readers.setdefault(("fn", ref), set()).add(frame.fn.id)
        summary = solver.summaries.get(ref)
        if summary is not None:
            def not_own(t):
                return None if t.src[0] == "p" and t.src[1] == ref else t

            for key, record in summary.records.items():
                value = V.map_traces(record[3], not_own)
                if value.traces:
                    self.handle(frame, key, *record[:3], value.with_(unk=None), *record[4:])
            for cell, value in summary.writes.items():
                value = V.map_traces(value, not_own)
                if value.traces:
                    solver.keep_write(frame, cell, value)
        return V.Val(funcs=frozenset([ref]))

    def arguments(self, frame, state, e) -> tuple[list, int | None]:
        """(the values passed, the position from which a spread leaves it open which one is where)."""
        out, at = [], None
        given = e.get("args") or []
        for i, a in enumerate(given):
            if a.get("k") != "spread":
                out.append(self.solver.eval(frame, state, a))
                continue
            value = self.solver.eval(frame, state, a.get("e"))
            placed = self.positions(frame, a.get("e") or {}, value) if i == len(given) - 1 else None
            if placed is None:
                at = len(out) if at is None else at
                out.append(V.elements(value))
            else:
                if at is None:
                    at = len(out) + V.SPREAD  # from here on the positions are not told apart
                out += placed
        return [self.solver.poisoned(state, v) for v in out], at

    def positions(self, frame, node, v: V.Val) -> list | None:
        """The arguments `...node` hands on, by position, when `node` is a rest parameter that still
        holds what it was given."""
        if node.get("k") != "name" or v.obj is not None or v.unk or "*" in (v.fields or ()):
            return None
        held = {(t.src, t.path) for t in v.traces.values()}
        if len(held) != 1:
            return None
        src, path = held.pop()
        if path or src[0] != "p" or src[1] not in self.program.scope(frame.fn.id):
            return None
        params = self.program.functions[src[1]][1].params
        param = params[src[2]] if src[2] < len(params) else None
        if param is None or not param.rest or param.name != node.get("id") \
                or self.program.writes(src[1], param.name) > 1:
            return None
        # and, last, whatever there is after them
        return [V.member(v, str(k)) for k in range(V.SPREAD)] + [_unplaced(V.after_spread(v))]

    def call(self, frame, state, e) -> V.Val:
        solver = self.solver
        callee = e.get("callee") or {}
        line = e.get("line", 0)
        args_in = e.get("args") or []
        literal = args_in[0].get("v") if args_in and args_in[0].get("k") == "str" else None
        if callee.get("k") == "name" and callee.get("id") in ("require", "import") and not callee.get("sym"):
            if literal is not None:
                imps = [i for i in self.model.ir[frame.rel].imports if i.spec == literal]
                if imps:
                    return V.join_all(self.imported(frame, i, "default") for i in imps)
                return V.Val(syms=frozenset([(_spec(literal), ())]))
        recv, prop = None, None
        if callee.get("k") == "member":
            prop = callee.get("prop")
            computed = callee.get("computed") or {}
            if prop is None and computed.get("k") == "str":
                prop = computed["v"]
            obj = callee.get("obj") or {}
            recv = solver.eval(frame, state, obj)
            if prop is None:
                solver.eval(frame, state, computed)
                fnv = V.elements(recv).with_(syms=frozenset())
            elif obj.get("k") == "name" and obj.get("id") == "this":
                fnv = self.this_member(frame, prop)
            else:
                fnv = self.member(frame, recv, prop)
                stored = recv.fields or {}
                if prop in _STORES | _EACH | _PASS | _FOLDS and "*" in stored and prop not in stored:
                    # `cache.get(k)` calls the Map, not the package object that is kept in it
                    own = self.member(frame, recv.with_(fields={k: v for k, v in stored.items() if k != "*"}), prop)
                    fnv = fnv.with_(syms=own.syms)
                    if recv.closed and all(k == "*" or k.isdigit() for k in stored):
                        # and on a list, not one of the functions kept in it
                        fnv = fnv.with_(funcs=own.funcs)
            recv = solver.poisoned(state, recv)
        else:
            fnv = solver.eval(frame, state, callee)
        args, at = self.arguments(frame, state, e)
        name = render(callee)
        if recv is not None and recv.obj is not None and prop and (sym := recv.obj.receiver(prop)):
            fnv = fnv.with_(syms=fnv.syms | {sym})

        if prop in ("call", "apply") and recv is not None and recv.funcs | recv.syms \
                and ("global", ("Reflect",)) not in recv.syms:
            if prop == "call":
                rest, at = args[1:], None if at is None else max(at - 1, 0)
            else:
                # the list is the second argument, or comes out of a spread that stands for both
                listed = args[1] if len(args) > 1 else None
                if at is not None and at <= 1:
                    listed = V.join_all(args[at:])
                rest, at = [], None
                if listed is not None:
                    rest = self.positions(frame, args_in[1], listed) if len(args_in) > 1 else None
                    if rest is None:  # the list is made of anything: its parameters are not told apart
                        rest = [_unplaced(V.elements(listed))] * 6
                    else:
                        at = V.SPREAD
            fnv, args, recv, prop = recv, rest, None, None
        elif prop == "bind" and recv is not None and recv.funcs | recv.syms:
            return recv
        if any(spec == "util" and path == ("promisify",) for spec, path in fnv.syms) and args:
            return args[0]

        handed = frozenset(s for s in fnv.syms if s[0] != "global" and s[1] and s[1][-1] in _HAND_ON)
        for fid in (f for a in args if handed for f in a.funcs):
            solver.hand_on(fid, handed)

        self.check_sinks(frame, state, e, fnv, recv, prop, args, name, at)
        self.check_handed(frame, e, recv, args)
        self.uploads(frame, state, e, fnv, recv, prop, args, name, line)

        for i, a in enumerate(args):
            answers = frozenset(s for s in a.syms if s[1] in _ANSWERS)
            for fid in fnv.funcs if answers else ():
                solver.hand_on((fid, i), answers)
        if fnv.funcs:
            out = V.join_all(self.apply(frame, state, fid, self.spread(args, at, fid), line, name, e, at)
                             for fid in sorted(fnv.funcs))
            if len(fnv.funcs) + len(fnv.syms) > 1:
                out = V.doubt(out, f"`{name}` may be more than one function")
            return out
        if fnv.cls and (e["k"] == "new" or callee.get("k") == "name" and callee.get("id") == "super"):
            for cls in fnv.cls:
                for fid in self.program.constructors(cls):
                    self.apply(frame, state, fid, self.spread(args, at, fid), line, name, e, at)
            return V.Val(cls=fnv.cls)
        if recv is not None and recv.obj is not None and prop:
            if prop == "on" and len(args) > 1 and args[1].funcs:
                t = source(frame.rel, line, f"the request body ({name})", V.TEXT)
                for fid in args[1].funcs:
                    self.apply(frame, state, fid, [t], line, name, e)
                return V.CONST
            got = recv.obj.call(prop, args, line)
            if got is not None:
                return solver.poisoned(state, got)
        if any(spec == "next/headers" and path in (("cookies",), ("headers",)) for spec, path in fnv.syms):
            return V.Val(obj=Request("koa.cookies" if name.endswith("cookies") else "web", f"{name}()",
                                     (frame.rel, line)))
        if ("hono/cookie", ("getCookie",)) in fnv.syms:
            return source(frame.rel, line, f"{name}(...)", V.TEXT)

        got = self.tables(frame, fnv, recv, args, name)
        if got is not None:
            return got
        everything = V.join_all([recv or V.CONST] + [V.flat(a) for a in args])
        glob = next((path for spec, path in fnv.syms if spec == "global"), None)
        if glob:
            got = self.builtin(frame, state, e, glob, args, name, line)
            if got is not None:
                return got
        shape = next((_PARSERS[s] for s in ((spec, path[0] if path else "") for spec, path in fnv.syms)
                      if s in _PARSERS), None)
        if shape is not None:
            out = V.reshape(V.flat(everything), shape)
            if ("url", ("parse",)) in fnv.syms:
                out = out.with_(fields={k: V.as_text(out) for k in _URL_TEXT})
            return out
        if any((spec, path) in _PURE for spec, path in fnv.syms):
            out = V.as_text(everything) if recv is None or not recv.traces else V.flat(everything)
            return out.with_(unk=V.join_all(args).unk or V.flatten(V.join_all(args))[1])
        if prop and not _packaged(fnv):
            got = self.method(frame, state, e, recv, prop, args, name, line)
            if got is not None:
                return got
        # what an unknown function makes of a text may be an object again
        traces, _ = V.flatten(V.reshape(everything, V.ANY))
        if fnv.syms and not fnv.unk or _packaged(fnv):
            out = V.Val(traces, f"what `{name}` returns", syms=fnv.syms)
            return V.doubt(out, f"it passes through `{name}`, whose effect on it is not known")
        out = V.Val(traces, f"what `{name}` returns")
        return V.doubt(out, f"the call `{name}` on line {line} could not be followed")

    def tables(self, frame, fnv, recv, args, name) -> V.Val | None:
        for wanted, s in _entries(self.sanitizers_of, fnv.syms):
            if any(match(sym, wanted) for sym in fnv.syms):
                everything = V.join_all(V.flat(a) for a in args)
                if "*" in s.kinds:
                    return V.CONST
                return V.clean(V.as_text(everything), s.kinds).with_(unk=everything.unk)
        for wanted, m in _entries(self.models_of, fnv.syms):
            found = next((x for sym in fnv.syms if (x := match(sym, wanted))), None)
            if found:
                if m.passes is None:
                    values = ([recv] if recv is not None else []) + args
                else:
                    values = [recv if i == -1 else args[i] for i in m.passes
                              if (i == -1 and recv is not None) or 0 <= i < len(args)]
                if wanted[0].startswith("lodash") and wanted[1][-1] in _COPIES:
                    copied = args if m.passes is None else values
                    return V.join_all(copied).with_(syms=fnv.syms)
                out = V.flat(V.join_all(V.flat(v) for v in values))
                return out.with_(syms=fnv.syms)
        return None

    def builtin(self, frame, state, e, path, args, name, line) -> V.Val | None:
        head, tail = path[0], path[-1]
        everything = V.join_all(V.flat(a) for a in args)
        first = args[0] if args else V.CONST
        if head in _NUMERIC or head in ("Math", "Number", "Date", "console", "Reflect") or name == "Array.isArray":
            return V.CONST
        if head in ("String", "RegExp"):
            return V.as_text(first)
        if head == "JSON" and tail == "parse":
            return V.map_traces(V.flat(first), lambda t: t._replace(shape=V.ANY))
        if head == "JSON" and tail == "stringify":
            return V.doubt(V.as_text(first), "it is written as JSON first, which quotes it")
        if head in _ENCODERS:
            return V.doubt(V.as_text(first), f"`{head}` is applied, which may not be enough for this use")
        if head == "Promise":
            if e["k"] == "new":
                for fid in first.funcs:
                    self.apply(frame, state, fid, [V.unknown("a promise")] * 2, line, name, e)
                return V.unknown("what a promise resolves to")
            return first
        if head == "Object" and tail == "assign" and args:
            merged = V.join_all(args)
            self.write_back(frame, state, (e.get("args") or [None])[0], merged)
            return merged
        if head == "Object" and tail == "fromEntries":
            return V.reshape(V.flat(first), V.STRMAP, only=V.TEXT)
        if head in ("URL", "URLSearchParams", "FormData"):
            return V.reshape(everything, V.STRMAP)
        if head == "Object" and tail == "create":
            return V.CONST
        if head == "structuredClone":
            return first
        if head == "Object" and tail == "entries" and first.closed and first.fields is not None:
            values = list(first.fields.values()) + ([V.Val(first.traces)] if first.traces else [])
            # the names of a literal are written in the code, unless some were computed
            key = V.flat(first) if "*" in first.fields else V.CONST
            pairs = {str(i): V.Val(fields={"0": key, "1": v}, closed=True) for i, v in enumerate(values)}
            return V.Val(unk=first.unk, fields=pairs, closed=True)
        if head in _SAME:
            if head in ("Set", "Map", "Array", "Object") and first.closed:
                return first
            return everything
        if head in ("setTimeout", "setInterval", "queueMicrotask", "fetch"):
            out = everything if head == "fetch" else V.CONST
            return V.Val(out.traces, f"what `{name}` returns") if head == "fetch" else out
        return None

    def method(self, frame, state, e, recv, prop, args, name, line) -> V.Val | None:
        """A method of a string, array, collection or promise."""
        first = args[0] if args else V.CONST
        holder = (e.get("callee") or {}).get("obj")
        if prop in _REORDERS and holder and _is_list(recv):
            self.write_back(frame, state, holder, _reordered(recv))
        elif prop in _MOVES and holder and not recv.cls and self.positions(frame, holder, recv) is not None:
            self.write_back(frame, state, holder, _shifted(recv))
        if prop in _PICKS:
            for fid in first.funcs:
                if fid in self.program.functions:
                    self.closed_over(frame, state, fid, prop, line)
        if prop in _EACH and first.funcs:
            element = V.elements(recv)
            got = V.join_all(self.apply(frame, state, f, [element, V.CONST, recv], line, name, e) for f in first.funcs)
            if prop in ("map", "flatMap"):
                return V.Val(fields={"*": got}, closed=True)
            if prop in ("filter", "find", "findLast", "sort"):
                got = _shifted(recv) if prop in ("filter", "sort") else recv
                return V.doubt(got, f"it is picked by a function given to `{prop}` on line {line}")
            return V.CONST
        if prop in _FOLDS and first.funcs:
            start = args[1] if len(args) > 1 else V.CONST
            return V.join(start, V.join_all(
                self.apply(frame, state, f, [start, V.elements(recv)], line, name, e) for f in first.funcs))
        if prop in ("then", "catch", "finally") and first.funcs | (args[1].funcs if len(args) > 1 else frozenset()) \
                or prop in ("catch", "finally") and args:
            out = [] if prop == "then" else [recv]
            for i, a in enumerate(args[:2]):
                given = recv if prop == "then" and i == 0 else V.unknown("an error")
                out += [self.apply(frame, state, f, [given], line, name, e) for f in a.funcs]
            return V.join_all(out)
        if prop == "concat" and (recv.fields is not None or not args):  # of a list: its elements stay as they are
            return _concatenated([recv, *args]) if args else recv
        if prop == "slice" and recv.obj is None:
            if not args:
                return recv
            if recv.fields is None:
                return _shifted(recv.with_(lit=V.NOT_LITERAL))
            # the positions shift
            return recv.with_(fields={"*": V.join_all(recv.fields.values())}, lit=V.NOT_LITERAL)
        if prop in ("reverse", "sort", "toSorted", "toReversed", "toSpliced") and recv.obj is None:
            if _is_list(recv):
                return _reordered(recv)
            if any(t.src[0] == "p" for t in recv.traces.values()):
                return _shifted(recv)
        if prop in ("join", "concat"):
            joined = V.join_all([V.flat(recv)] + [V.flat(a) for a in args])
            return V.as_text(joined) if prop == "join" or recv.fields is None else joined
        if prop in ("replace", "replaceAll"):
            got = V.as_text(V.join(V.flat(recv), args[1] if len(args) > 1 else V.CONST))
            return V.doubt(got, f"the text is rewritten by `{prop}` on line {line}")
        if prop in _TESTS:
            seen = V.join_all([V.flat(recv)] + [V.flat(a) for a in args])
            return V.doubt(V.clean(seen, ["*"]), f"it is tested with `{prop}` on line {line}").with_(unk=None)
        if prop in _STORES:
            stored = V.join_all(args)
            if not recv.cls:
                self.write_back(frame, state, holder, V.set_path(recv, (None,), stored))
            return V.CONST
        if (prop in _TEXTUAL or prop in _TEXTS) and recv.obj is None:
            out = V.as_text(recv)
            return out if prop in _TEXTUAL else V.Val(out.traces, out.unk, fields={"*": out}, closed=True)
        if prop in _PASS:
            if recv.obj is not None:
                return None
            if prop in ("pop", "shift", "at") and _from_parameters(recv):
                # which of a helper's arguments it is, is not followed; `at(0)` also names its position
                out, n = V.any_one(recv), first.lit
                if prop == "at" and type(n) in (int, float) and n >= 0 and n == int(n):
                    out = V.join(V.member(recv, str(int(n))), out)
            else:
                out = V.elements(recv) if prop in ("get", "pop", "shift", "at") else V.flat(recv)
            if prop in ("get", "getAll") and args:
                out = out.with_(unk=recv.unk)
            return out
        return None

    def write_back(self, frame, state, holder, value) -> None:
        if holder and holder.get("k") in ("name", "member"):
            self.solver.store(frame, state, holder, value, holder.get("line", 0))

    def tagged(self, frame, state, e, parts) -> V.Val:
        tag = e.get("tag") or {}
        value = self.solver.eval(frame, state, tag)
        out = V.as_text(V.join_all(V.flat(p) for p in parts))
        name = render(tag)
        if value.syms == {("hono/html", ("html",))} and not value.funcs:
            return out  # Hono's own: it writes each value, escaped unless `raw()` made it
        if name.rpartition(".")[2] in ("sql", "$queryRaw", "$executeRaw", "gql"):
            if value.syms and not value.funcs:
                return V.clean(out, ["sql"])
            return V.doubt(out, f"it goes through the template tag `{name}`, which may parameterise it")
        return V.doubt(out, f"it goes through the template tag `{name}`, whose effect is not known")

    def check_name(self, frame, state, e) -> str | None:
        name = render(e.get("callee") or {})
        if _CHECK_NAME.search(name.rpartition(".")[2]):
            return name
        callee = e.get("callee") or {}
        if callee.get("k") == "name":
            value = self.solver.lookup(frame, state, callee)
            if any(getattr(self.solver.summaries.get(f), "throws", False) for f in value.funcs):
                return name
        return None

    def apply(self, frame, state, fid, args, line, name, e, at=None) -> V.Val:
        """What calling the first-party function `fid` does to its caller."""
        if fid not in self.program.functions:
            return V.CONST
        solver = self.solver
        _, fn = self.program.functions[fid]
        summary = solver.summary(frame, fid)
        if summary is None:
            return V.CONST
        given = [V.step(a, frame.rel, line, f"passed to `{name}`") if a.traces or a.fields else a for a in args]
        if fid in self.program.replaced:
            why = f"Nest is told to supply something else for `{self.program.replaced[fid]}`"
            given = [V.doubt(a, why) for a in given]
        for i, p in enumerate(fn.params):
            if p.rest:
                rest = given[i:]
                # each value at its position, up to the first spread that leaves it open
                placed = min(len(rest) if at is None else max(at - i, 0), V.MAX_FIELDS)
                fields = {str(j): v for j, v in enumerate(rest[:placed])}
                if rest[placed:]:
                    fields["*"] = V.join_all(rest[placed:])
                given[i:] = [V.Val(fields=fields, closed=True)] if rest else []
        for key, record in list(summary.records.items()):
            value = V.substitute(record[3], fid, given, pick=partial(self.picked, record[0]))
            self.handle(frame, key, *record[:3], value, *record[4:])
        for cell, value in list(summary.writes.items()):
            value = V.substitute(value, fid, given)
            solver.write_cell(cell, value)
            solver.keep_write(frame, cell, value)
        for (index, path), value in list(summary.param_writes.items()):
            holders = e.get("args") or []
            if index < len(holders) and holders[index].get("k") in ("name", "member"):
                target = holders[index]
                for prop in path:
                    target = {"k": "member", "obj": target, "prop": prop, "line": line}
                solver.store(frame, state, target, V.substitute(value, fid, given), line)
        if summary.throws:
            frame.thrown.append(V.flat(V.join_all(V.flat(a) for a in given)))
        out = V.substitute(summary.ret, fid, given)
        return V.step(out, frame.rel, line, f"returned by `{name}`") if out.traces else out

    def spread(self, args, at, fid) -> list:
        """The arguments as `fid` may get them when one is spread: from there on each parameter may hold
        any of the values."""
        if at is None or at >= len(args) or fid not in self.program.functions:
            return args
        params = len(self.program.functions[fid][1].params)
        pool = V.join_all(args[at:])
        # of a helper's own parameter, the values are not told apart at all
        rest = at < params and self.program.functions[fid][1].params[at].rest
        if params - at > 1 or len(args) - at > 1 or rest or _from_parameters(pool):
            pool = V.doubt(pool, "the arguments are spread, so which parameter holds the value is not followed")
        return args[:at] + [pool] * max(1, params - at)

    def uploads(self, frame, state, e, fnv, recv, prop, args, name, line) -> None:
        """The callbacks of multer and busboy are given the names and fields the client sent."""
        rel = frame.rel
        options = []
        for spec, path in fnv.syms:
            if spec == "multer" and args and args[0].fields is not None:
                given = args[0].fields
                if _path(path) == ("diskStorage",):
                    options += [given.get("filename"), given.get("destination")]
                elif not _path(path):
                    options.append(given.get("fileFilter"))
        for option in options:
            for fid in option.funcs if option is not None else ():
                request = V.Val(obj=Request("express", "req", (rel, line)))
                self.apply(frame, state, fid, [request, source(rel, line, "file"), V.CONST], line, name, e)
        event = args[0].lit if args else None
        if prop == "on" and len(args) > 1 and event in ("file", "field") and recv is not None \
                and any(spec in ("busboy", "@fastify/busboy") for spec, _ in recv.syms):
            for fid in args[1].funcs:
                given = [source(rel, line, f"the upload {event} ({name})") for _ in range(3)]
                self.apply(frame, state, fid, given, line, name, e)

    # -- writes and callbacks ---------------------------------------------------

    def store_aliases(self, frame, state, e, path, value, line):
        """A write through one name is one through each name that may stand for the same object."""
        found = self.solver.declaration(frame, e.get("id", ""), e.get("sym"))
        for under, other, onto, fid in self.solver.aliases.get(found, ())[:8]:
            if tuple(path[:len(under)]) != under or len(path) == len(under) or fid not in self.program.scope(frame.fn.id):
                continue
            target = other
            for prop in (*onto, *path[len(under):]):
                target = {"k": "member", "obj": target, "prop": prop, "line": line}
            why = f"`{e.get('id')}` and `{other.get('id')}` may be the same object"
            self.solver.store(frame, state, target, V.doubt(value, why), line, alias=True)

    def store_elsewhere(self, frame, state, base, path, value, line):
        """What a member write changes besides the name: a request, the response, a class or a setter."""
        name = path[0]
        if name is None:
            return
        rest = tuple(path[1:])
        if isinstance(base.obj, Request) and (not rest or not base.obj.reads(name)):
            self.solver.write_cell(("req", name), V.set_path(V.CONST, rest, value))
        if name == "locals" and is_response(base):
            self.solver.write_cell(("req", name), V.set_path(V.CONST, rest, value))
        for cls in base.cls:
            stored = V.set_path(V.CONST, rest, value)
            self.solver.write_cell(("this", cls, name), stored)
            self.solver.keep_write(frame, ("this", cls, name), stored)
            if not rest:
                for fid in self.program.methods(cls, name):
                    fn = self.program.functions[fid][1]
                    if fn.accessor and fn.params:
                        self.apply(frame, state, fid, [value], line, name, {"args": []})

    def closed_over(self, frame, state, fid, method, line):
        """A function given to `method` that compares the names around it may be a check of them."""
        _, fn = self.program.functions[fid]
        for name, props in D.reads_in(fn.body):
            found = self.program.owner(fid, name.get("id", ""), name.get("sym"))
            if found is None or found[0] == fid:
                continue
            for t in V.flatten(self.solver.path_value(frame, state, (name, props)))[0].values():
                label = ".".join((name.get("id", "?"),) + props)
                state.poison.setdefault(t.src, f"`{label}` is read by a function given to `{method}` at line {line}, "
                                               "which may be a check of it")

    # -- sinks ------------------------------------------------------------------

    def assigned(self, frame, state, target, prop, value, line) -> None:
        """A write to a property that a table names as a sink: `ctx.body = x`, `el.innerHTML = x`."""
        obj = target.get("obj") or {}
        base = self.solver.eval(frame, state, obj)
        syms = set(base.syms)
        if base.obj is not None and (sym := base.obj.receiver(prop)):
            syms.add((sym[0], sym[1][:-1]))
        for wanted, sink in self.by_assign.get(prop, ()):
            doubts, sure = set(), wanted[0] != "any"
            if not sure:
                doubts.add(f"what `{render(obj)}` is is not traced; it is matched by the property name")
            elif not any(match((spec, path + (prop,)), wanted) for spec, path in syms):
                continue
            key = (frame.rel, line, obj.get("col"), sink.rule, sink.kind, sink, 0)
            self.handle(frame, key, sink, frame.rel, line, self.sink_value(sink, self.solver.poisoned(state, value)),
                        frozenset(doubts), sure)

    def check_handed(self, frame, e, recv, args) -> None:
        """A sink given as a value: what it is then called with may be any other value of the call."""
        for i, a in enumerate(args):
            syms = a.syms.union(*(f.syms for f in (a.fields or {}).values()))
            for spec, path in syms:
                last = _path(path)[-1] if _path(path) else ""
                if spec != "global" and last[:1].isupper():
                    continue  # an object made by that class; its text was judged where it was made
                for wanted, sink in self.by_last.get(last, ()):
                    if sink.when is not None or sink.kind == "options" or sink.args and 0 not in sink.args \
                            or not match((spec, path), wanted):
                        continue
                    rest = [V.flat(x) for j, x in enumerate(args) if j != i]
                    if recv is not None and recv is not a:
                        rest.append(V.flat(recv))
                    written = render((e.get("args") or [])[i]) if i < len(e.get("args") or []) else "a sink"
                    why = f"`{written}` is handed on as a value; what it is then called with is not followed"
                    key = (frame.rel, e.get("line", 0), e.get("col"), sink.rule, sink.kind, sink, ("value", i))
                    self.handle(frame, key, sink, frame.rel, e.get("line", 0),
                                self.sink_value(sink, V.join_all(rest)), frozenset([why]), report=False)

    def check_sinks(self, frame, state, e, fnv, recv, prop, args, name, at=None) -> None:
        hits = []
        for spec, path in fnv.syms:
            last = _path(path)[-1] if _path(path) else ""
            for wanted, sink in self.by_last.get(last, ()):
                found = match((spec, path), wanted)
                if not found:
                    continue
                doubts = set()
                if found == "loose":
                    doubts.add(f"`{name}` is reached through a chain of calls on `{spec}`")
                if len(fnv.syms) + len(fnv.funcs) > 1:
                    doubts.add(f"`{name}` may be more than one function")
                if (spec, _path(path)) in self.patches:
                    doubts.add(f"`{name}` is replaced somewhere in the code")
                hits.append((sink, doubts, True))
        untraced = not (fnv.funcs or recv and recv.funcs) and all(
            spec == "global" for spec, _ in fnv.syms | (recv.syms if recv else frozenset()))
        sinks = self.by_last.get(prop, ()) if not hits and prop and recv is not None else ()
        texts = any(s.kind == "sql" for _, s in sinks) and not fnv.funcs and D.sql_text(self.model, frame.rel, e)
        if sinks and (untraced or texts):
            # the object cannot be traced: only request data that is followed is reported, as doubtful,
            # but for the names that say what they do
            if (not recv.closed or texts) and recv.obj is None and recv.lit is V.NOT_LITERAL \
                    and not any(t.src[0] == "s" for t in recv.traces.values()):
                telling = prop in _TELLING or texts
                for wanted, sink in sinks:
                    spec = wanted[0]
                    if texts and sink.kind != "sql":
                        continue
                    if not wanted[1] or spec == "global" or spec in _NODE_BUILTINS and not texts or (
                            spec not in self.packages and not telling):
                        continue
                    if wanted[1][0] == "*" and len(wanted[1]) < 2:
                        continue
                    if wanted[1][0] in _OBJECTS and render((e.get("callee") or {}).get("obj") or {}) not in (
                            "res", "response", "reply", "ctx", "c"):
                        continue
                    why = f"the object `{name.rpartition('.')[0]}` is not traced; it is read as `{spec}` from the method name"
                    if texts:
                        why = f"what `{name.rpartition('.')[0]}` is was not made out; it is read as a database from the SQL text"
                    hits.append((sink, {why}, telling))
                    break
        if untraced and not any(sure for _, _, sure in hits):
            self.check_shape(frame, e, args, name)
        seen = set()
        for sink, doubts, sure in hits:
            if sink not in seen:
                seen.add(sink)
                self.check_args(frame, state, e, sink, doubts, sure, args, at)

    def check_return(self, frame, value: V.Val, line: int) -> None:
        """The `return:` sinks: what a route handler returns, or a property inside it."""
        entry = self.solver.entries.get(frame.fn.id)
        if entry is None:
            return
        if entry.framework == "nextjs":
            name = f"nextjs.{entry.kind}"
        elif entry.kind in ("", "http"):  # not a resolver or a message handler
            name = entry.framework
        else:
            return
        for path, sink in self.by_return.get(name, ()):
            got = value
            for prop in path:
                if got.fields is None or prop not in got.fields and "*" not in got.fields:
                    break  # no such property is written; a value returned whole is for the sink without a path
                got = V.member(got, prop)
            else:
                key = (frame.rel, line, None, sink.rule, sink.kind, sink, 0)
                self.handle(frame, key, sink, frame.rel, line, self.sink_value(sink, got), frozenset())

    def check_shape(self, frame, e, args, name) -> None:
        """`exec`, or a spawn with a shell, on something that was not traced: by its name and arguments
        it may run a command, so it is reported to be looked at."""
        found = D.command_shape(self.model, frame.rel, e)
        if found is None or not args:
            return
        for wanted, sink in self.by_last.get(found, ()):
            if wanted[0] == "child_process" and sink.args in ((0,), (0, 1)):
                why = f"what `{name}` belongs to is not traced; it is read as a command from its name"
                line = e.get("line", 0)
                key = (frame.rel, line, e.get("col"), sink.rule, sink.kind, sink, 0)
                value = V.flat(args[0] if found in ("exec", "execSync") else V.join_all(args))
                if value.traces or value.unk:
                    self.handle(frame, key, sink, frame.rel, line, value, frozenset([why]), report=False)
                    if self.solver.collect:
                        self.solver.unknown_sites[key[:6]] = (sink, frame.rel, line)
                return

    def check_args(self, frame, state, e, sink, doubts, sure, args, at) -> None:
        if sink.when is not None:
            option, wanted = sink.when
            found = None
            for a in args:
                if a.fields is None:
                    continue
                if option in a.fields:
                    got = a.fields[option]
                    if got.lit is V.NOT_LITERAL:
                        found = "doubt"
                    elif got.lit == wanted or wanted is True and bool(got.lit):
                        found = "yes"
                elif not a.closed and found is None:
                    found = "doubt"
            last = args[-1] if len(args) > 1 else None
            if found is None and last is not None and last.fields is None and not last.funcs \
                    and last.lit is V.NOT_LITERAL and (last.unk or last.traces):
                found = "doubt"
            if found is None:
                return
            if found == "doubt":
                doubts = doubts | {f"whether the option `{option}` is set here cannot be read"}
        written = e.get("args") or []
        positions = sink.args or range(len(args))
        rel, line = frame.rel, e.get("line", 0)
        spread = written[at] if at is not None and at < len(written) else {}
        # `query(...[text, values])`: the list is handed on as one value
        mixed = spread.get("k") == "spread" and _several(self.solver.eval(frame, state, spread.get("e")))
        for pos in positions:
            if at is not None and pos >= at:
                pos = at
            if pos >= len(args):
                continue
            value = self.sink_value(sink, args[pos])
            expr = written[pos] if pos < len(written) else {}
            unsure = {_UNPLACED} if at is not None and pos >= at \
                and (mixed or _from_parameters(value)) else set()
            report = sure
            if parse_symbol(sink.symbol) in (("global", ("setTimeout",)), ("global", ("setInterval",))) \
                    and expr.get("k") not in ("tpl", "bin"):
                report = False  # it is almost always a function
            key = (rel, line, e.get("col"), sink.rule, sink.kind, sink, pos)
            self.handle(frame, key, sink, rel, line, value, frozenset(doubts | unsure), report)

    def picked(self, sink, a: V.Val, whole: bool) -> V.Val:
        """What counts of the argument `a` of a function that has `sink` in it."""
        if whole:
            return self.sink_value(sink, a)
        if sink.kind == "sql" and any(k in (f.fields or ()) for f in [a, *(a.fields or {}).values()]
                                      for k in ("text", "sql", "query")):
            return V.doubt(a, "the object may hold the text of the query and its values apart")
        return a

    def sink_value(self, sink, v: V.Val) -> V.Val:
        if sink.kind == "options":  # the object itself, not the values written into one
            if v.fields is not None:
                unnamed = V.flat(v.fields.get("*", V.CONST))
                return unnamed if v.closed else V.join(V.Val(v.traces, v.unk), unnamed)
            return V.Val(*V.everything_in(v))
        if sink.kind == "sql" and v.fields is not None:
            texts = [V.member(v, key) for key in ("text", "sql", "query") if key in v.fields]
            if texts:  # `{ text, values }`; what is not a literal may also be the text itself
                rest = [] if v.closed else [V.Val(v.traces, v.unk)]
                return V.Val(*V.everything_in(V.join_all([V.flat(t) for t in texts] + rest)))
        if sink.kind == "nosql":
            return _operators(v)
        return V.Val(*V.everything_in(v))

    def handle(self, frame, key, sink, file, line, value, doubts, report=True) -> None:
        """A value arrives at a sink, in this function or in one it calls."""
        solver = self.solver
        traces, unk = V.everything_in(value)
        scope = self.program.scope(frame.fn.id)
        keep: dict = {}
        for t in traces.values():
            if sink.kind in t.clean or "*" in t.clean:
                continue
            if t.src[0] == "s":
                if solver.collect:
                    self.emit(key, sink, file, line, t, doubts)
            elif t.src[1] in scope:
                V.add(keep, t)
            else:
                unk = unk or "a parameter of another function"
        if keep:
            old = frame.summary.records.get(key)
            new = V.Val(keep)
            if old is not None:
                new = V.join(old[3], new)
                doubts = doubts if len(doubts) <= len(old[4]) else old[4]
            frame.summary.records[key] = (sink, file, line, new, doubts, report)
        if unk and report and solver.collect:
            solver.unknown_sites[key[:6]] = (sink, file, line)

    def emit(self, key, sink, file, line, t, doubts) -> None:
        all_doubts = set(t.doubts) | set(doubts) | D.refused(self.solver.refusals, t.source[2])
        if sink.kind == "nosql" and self.solver.app_sanitizer:
            all_doubts.add(self.solver.app_sanitizer)
        steps = list(t.steps) + [(file, line, f"reaches `{sink.symbol}`")]
        if any(project.is_review(self.model, f) for f in {s[0] for s in steps} | {t.source[0]} if f in self.model.ir):
            all_doubts.add("part of the code was read by the simpler parser, which cannot prove a flow")
        site = key[:6]
        found = self.solver.sites.setdefault(site, {})
        flow = Flow(sink, file, line, t.source, steps, not all_doubts, sorted(all_doubts))
        old = found.get(t.source)
        if old is None or (len(flow.doubts), len(flow.steps)) < (len(old.doubts), len(old.steps)):
            found[t.source] = flow

    def finish(self) -> None:
        """Parameters that reach a sink in a function no caller of which was followed."""
        solver = self.solver
        for fid, summary in solver.summaries.items():
            if fid in solver.called or fid in solver.entries:
                continue
            rel, fn = self.program.functions[fid]
            for key, (sink, file, line, value, doubts, report) in summary.records.items():
                for t in value.traces.values():
                    if t.src[0] != "p" or t.src[1] != fid or sink.kind in t.clean or "*" in t.clean:
                        continue
                    name = fn.params[t.src[2]].name if t.src[2] < len(fn.params) else None
                    if name in _REQUEST_NAMES and t.path and t.path[0] in _REQUEST_PARTS:
                        text = ".".join((name,) + t.path).replace("?", "*").replace("+", "*")
                        why = f"this function is not known to handle a route; `{name}` is taken as a request from its name"
                        got = t._replace(src=("s", text), source=(rel, fn.line, text), path=(),
                                         doubts=t.doubts | {why},
                                         steps=((rel, fn.line, f"request data read from `{text}`"),) + t.steps)
                        self.emit(key, sink, file, line, got, doubts)
                    elif report:
                        solver.unknown_sites[key[:6]] = (sink, file, line)


class _Elsewhere:
    """A frame for reading an expression of the module body of another file."""

    def __init__(self, program, rel, frame):
        self.rel = rel
        self.fn = program.functions[program.top(rel)][1]
        self.summary = frame.summary
        self.thrown = []
        self.depth = frame.depth
        self.loops = frame.loops


def _state():
    from checks.jsengine.taint import State

    return State()


def _from_parameters(v: V.Val) -> bool:
    return any(t.src[0] == "p" for t in V.everything_in(v)[0].values())


def _unplaced(v: V.Val) -> V.Val:
    """`v`, taken from a helper's own list without knowing which of its elements it is."""
    return V.map_traces(v, lambda t: t._replace(doubts=t.doubts | {_UNPLACED})
                        if t.src[0] == "p" and _UNPLACED not in t.doubts else t)


def _several(v: V.Val) -> bool:
    """A list with more than one position."""
    return v.obj is None and sum(k == "*" or k.isdigit() for k in v.fields or ()) > 1


def _is_list(v: V.Val) -> bool:
    """A list with several positions, or one of a caller, who knows how many it has."""
    if v.obj is not None or v.cls:
        return False
    if v.fields:
        return all(k == "*" or k.isdigit() for k in v.fields) and (_several(v) or not v.closed and _from_parameters(v))
    return any(t.src[0] == "p" and t.shape not in (V.TEXT, V.STRMAP) for t in v.traces.values())


def _reordered(v: V.Val) -> V.Val:
    """`v`, a list of which it is no longer followed what stands where."""
    return V.Val(unk=v.unk, fields={"*": V.any_one(v)}, closed=True)


def _shifted(v: V.Val) -> V.Val:
    """`v`, a list whose elements moved: each position may hold any of them."""
    if v.obj is not None or not any(t.src[0] == "p" for t in v.traces.values()):
        return v
    fields = dict(v.fields or {})
    fields["*"] = V.join(fields.get("*", V.CONST), V.any_one(v))
    return v.with_(fields=fields)


def _concatenated(values) -> V.Val:
    """The list of the elements of `values`, lists or single values."""
    traces, unk, items = {}, None, []
    for v in values:
        if v.obj is not None:
            v = V.flat(v)
        if v.fields is not None and not all(k == "*" or k.isdigit() for k in v.fields):
            items.append(v)  # an object, which is one element
            continue
        for t in v.traces.values():
            V.add(traces, t)
        unk = unk or v.unk
        items += (v.fields or {}).values()
    return V.Val(traces, unk, fields={"*": V.join_all(items)} if items else {}, closed=not traces)


def _packaged(v: V.Val) -> bool:
    return any(spec != "global" and not spec.startswith("module:") for spec, _ in v.syms)


def _operators(v: V.Val, depth: int = 0) -> V.Val:
    """What in a query filter can be an operator: objects, and any text the server runs (`$where`)."""
    if v.obj is not None:
        v = V.flat(v)
    if v.fields is None:
        traces = {k: t for k, t in v.traces.items() if t.shape != V.TEXT}
        return V.Val(traces, v.unk)
    out = [V.Val({k: t for k, t in v.traces.items() if t.shape != V.TEXT}, v.unk)]
    for name, field in v.fields.items():
        if name in ("$where", "$function", "$accumulator"):
            out.append(V.flat(field))
        elif depth < V.MAX_DEPTH:
            out.append(_operators(field, depth + 1))
    return V.join_all(out)
