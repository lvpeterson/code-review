"""Fastify route discovery on the JS IR (`fastify`, `fastify-plugin`, `@fastify/autoload`).

Fastify has no mount table: a route belongs to the *encapsulation context* it is registered in, so
the code is walked the way plugins load. Each walk carries the names that hold an instance:

* `register(plugin, opts)` walks a first-party plugin in a child context, with its first parameter
  bound to it. A `fastify-plugin` wrapper (and `skip-override`) runs in the same context.
* a first-party function that is given the instance, or reaches it through a closure, is walked in
  the same context. The instance passed to anything that cannot be read, or an unknown plugin, leaves
  the context `unresolved`: unseen code may have added hooks or routes there.
* hooks, decorators and routes are recorded on their context; `auth_fastify` decides what covers what.

A hook is `provable` only when it is an unconditional statement of code that certainly runs for the
context it is added to. Its `order` says whether it was added before a child context was made.

Loading order is not source order: `register` and `after` only queue, and what they queue runs after the
current function, or at an `await` of them. A `Stamp` says when a statement runs, so that a decorator
is only taken to exist where its definition surely ran first.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field, replace

from checks.jsengine import inventory
from checks.jsengine import auth, classes, objuse, once
from checks.jsengine.auth_tables import (FASTIFY_AUTH_PLUGINS, FASTIFY_PLAIN_PLUGINS, FASTIFY_SEND_CHANGERS)
from checks.jsengine.bindings import export_names, export_origins, origins, resolve_function, resolve_objects, same_import, \
    resolve_value
from checks.jsengine.common import request_fields, route_gap, text_of, unrun
from checks.jsengine.exprs import is_name, literal_bool, nodes, pattern_names, unwrap_await
from checks.jsengine.flow import tree
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import FunctionIR, iter_calls, iter_exprs
from checks.jsengine.options import option_sets, plain_use, plain_value, walk_parents
from checks.jsengine.project import package_of
from checks.jsengine.routes_express import VERBS, _DYNAMIC, _literal_items, _path_one
from core.models import Route
from core.paths import join_path_segments

ROOT_KEYS = ("npm:fastify#default", "npm:fastify#fastify", "npm:fastify#Fastify")
FP_KEYS = ("npm:fastify-plugin#default", "npm:fastify-plugin#fastifyPlugin")
PROTECTING = ("onRequest", "preParsing", "preValidation", "preHandler")
LATE = float("inf")
_PASSTHROUGH = frozenset({"withTypeProvider", "register", "addHook", "decorate", "decorateRequest",
                          "decorateReply", "after", "setErrorHandler", "setNotFoundHandler",
                          "setValidatorCompiler", "setSerializerCompiler", "addSchema",
                          "addContentTypeParser", "route", *VERBS})
_METHODS = _PASSTHROUGH | {"ready"}
_SCHEMA_PARTS = ("body", "querystring", "params", "headers")
_AUTOHOOKS = re.compile(r"(?i)^[_.]?auto_?hooks(?:\.c?js|\.mjs|\.c?ts|\.mts)$")
# options that leave a file, or a hook file, out
_AUTOLOAD_FILTERS = {"ignorePattern", "ignoreFilter", "matchFilter", "scriptPattern", "indexPattern",
                     "autoHooksPattern", "overwriteHooks", "maxDepth"}
_AUTOLOAD_KEYS = {"dir", "options", "routeParams", "dirNameRoutePrefix", "autoHooks", "cascadeHooks",
                  "encapsulate"} | _AUTOLOAD_FILTERS
# a regular expression that Python reads as JavaScript does
_PLAIN_REGEX = re.compile(r"(?:[A-Za-z0-9_\- /.^$|()*+?\[\]]|\\[^A-Za-z0-9]|\\[dws])*")
_PLAIN_REGISTRATION = frozenset({"register", "after", "ready"})
_ADDERS = frozenset({*VERBS, "route", "register", "addHook"})
_SEND_CHAIN = {"code", "status", "header", "headers", "type", "serializer"}
_SENDS = {"send", "redirect"}
_MAX_DEPTH = 24
_PROMISE_CHAIN = {"then", "catch", "finally"}
_READS_ONLY = {"keys", "values", "entries", "freeze"}  # `Object.keys(deps)` changes nothing
# `fastify start` options that take a value, so that the value is not taken for the plugin file
_CLI_VALUED = {"-p", "--port", "-a", "--address", "-s", "--socket", "-l", "--log-level", "-L", "--logging-module",
               "-i", "--ignore-watch", "-I", "--debug-port", "--debug-host", "-r", "--require", "-x", "--prefix",
               "-b", "--body-limit", "-T", "--plugin-timeout", "--import"}
_CLI_UNSURE = {"-x", "--prefix", "-r", "-o", "--options"}  # the routes may be under a prefix not seen here


@dataclass(frozen=True)
class Stamp:
    """When a statement runs. `sure` counts only the awaits that certainly load what is queued, `every`
    all that may; a statement is before another only when both say so."""
    root: int
    sure: tuple
    every: tuple
    direct: bool  # run by the function that makes the instance, before anyone else has it
    branch: tuple = ()  # the functions nothing waits for whose first `await` is behind this statement


def _earlier(a: tuple, b: tuple) -> bool:
    for x, y in zip(a, b):
        if x != y:
            # files of one autoload have no order among themselves
            return not (isinstance(x, str) or isinstance(y, str)) and x < y
    return len(a) < len(b)


def before(first: Stamp | None, then: Stamp | None) -> bool:
    """Does `first` surely run before `then`?"""
    if first is None or then is None or not follows(first.branch, then.branch):
        return False
    if first.root != then.root:
        return first.direct
    return _earlier(first.sure, then.sure) and _earlier(first.every, then.every)


def follows(first: tuple, then: tuple) -> bool:
    """What runs behind an `await` that nothing waits for has no order with what is outside it."""
    return then[:len(first)] == first


class _Clock:
    """The load order within one function and what it calls: statements run, then what was queued."""

    def __init__(self, root: int, sure: tuple = (), every: tuple = (), direct: bool = False, branch: tuple = ()):
        self.root, self.sure, self.every, self.direct = root, sure, every, direct
        self.branch, self.armed = branch, ()  # armed: functions running that nothing waits for
        self.seg_sure = self.seg_every = self.count = self.queue = 0

    def stamp(self) -> Stamp:
        self.count += 1
        return Stamp(self.root, self.sure + (self.seg_sure, 0, self.count),
                     self.every + (self.seg_every, 0, self.count), self.direct, self.branch)

    def start(self) -> Stamp:
        return Stamp(self.root, self.sure, self.every, False, self.branch)

    def suspend(self) -> None:
        """An `await`: the callers that do not wait go on first."""
        self.branch, self.armed = self.branch + self.armed, ()

    def queued(self, name: str | None = None) -> "_Clock":
        self.queue += 1
        slot = name or self.queue
        return _Clock(self.root, self.sure + (self.seg_sure, 1, slot), self.every + (self.seg_every, 1, slot),
                      branch=self.branch)

    def flush(self, certain: bool) -> None:
        self.seg_every += 1
        if certain:
            self.seg_sure += 1


def send_call(e, reply: set, sends=frozenset(_SENDS)):
    """The call `e` when it is `[await] reply.[code(..).]send(..)`."""
    call, _ = unwrap_await(e)
    if not isinstance(call, dict) or call.get("k") != "call":
        return None
    callee = call.get("callee") or {}
    if callee.get("k") != "member" or callee.get("prop") not in sends:
        return None
    base = callee.get("obj") or {}
    while base.get("k") == "call" and (base.get("callee") or {}).get("prop") in _SEND_CHAIN:
        base = base["callee"].get("obj") or {}
    return call if base.get("k") == "name" and base.get("id") in reply else None


def plain_payload(model, rel: str, fn: FunctionIR, e, errors: set) -> bool:
    """Is what `reply.send` is given written out at once: not a stream, or anything that may be one?
    `errors`: the ids of the names that hold a caught error."""
    for _ in range(2):
        k = e.get("k")
        if k in ("str", "tpl", "num", "bool", "null", "obj", "arr") or k == "name" and e.get("id") == "undefined":
            return True
        if k == "new":
            return str((e.get("callee") or {}).get("id", "")).endswith("Error")
        if k != "name":
            return False
        if id(e) in errors:
            return True
        found = resolve_value(model, rel, e, fn)
        if not found or found[0] is e:
            return False
        e = found[0]
    return False


def _sends_now(model, rel: str, fn: FunctionIR, body, reply: set, errors: set) -> bool | None:
    """Do the statements answer before they end, on every way through them? None: they neither
    answer nor leave."""
    for s in body or []:
        k = s.get("k")
        if k in ("expr", "return"):
            call = send_call(s.get("e"), reply) if s.get("e") else None
            if call:
                args = call.get("args") or []
                return call["callee"].get("prop") != "send" or not args \
                    or plain_payload(model, rel, fn, args[0], errors)
            if k == "return":
                return False
        elif k == "throw":
            return False
        elif k == "block":
            got = _sends_now(model, rel, fn, s.get("body"), reply, errors)
            if got is not None:
                return got
        elif k == "if":
            got = [_sends_now(model, rel, fn, s.get(p), reply, errors) for p in ("then", "else")]
            if False in got:
                return False
            if got == [True, True]:
                return True
        elif any(n.get("k") in ("return", "throw") for n in nodes(s)):
            return False
    return None


@dataclass
class Hook:
    name: str | None  # None: the hook name is not a literal
    expr: dict
    file: str
    fn: FunctionIR
    line: int
    order: float  # position in the walk; LATE when added from outside the context
    provable: bool  # an unconditional statement of its plugin body
    inst: dict = field(default_factory=dict)  # name -> context id, where the expression is written
    bearer: "Registration | None" = None  # the hook `@fastify/bearer-auth` adds
    cid: str = ""
    # a route option hook that is not in a list is silently left out when it is undefined
    bare: bool = False
    at: Stamp | None = None  # when a bare one is read
    branch: tuple = ()  # see Stamp


@dataclass
class Registration:
    """A `register` of a table package that auth reads."""
    spec: str
    opts: list | None  # option maps (see options.option_sets); None when not readable
    file: str
    fn: FunctionIR
    line: int
    order: float
    provable: bool
    stamp: Stamp | None = None  # when the package is loaded


@dataclass
class Decorator:
    expr: dict | None
    file: str
    fn: FunctionIR
    provable: bool
    inst: dict
    line: int = 0
    stamp: Stamp | None = None


@dataclass
class Context:
    id: str
    parent: str | None
    prefix: list = field(default_factory=list)  # [(text, flags)]
    created: float = 0
    provable: bool = True
    hooks: list = field(default_factory=list)
    unresolved: list = field(default_factory=list)  # why unseen code may have added hooks or routes
    plugins: dict = field(default_factory=dict)  # package -> [Registration]
    orphan: bool = False  # a plugin that no `register` reached
    rewrites: list = field(default_factory=list)  # why the hooks of its routes may be replaced


@dataclass
class FastifyRoute:
    context: str
    hooks: list  # the route's own hooks
    options_unresolved: bool
    delays: bool = False  # a route option may hold up the writing of a reply
    branch: tuple = ()  # see Stamp


@dataclass
class FastifyContext:
    contexts: dict = field(default_factory=dict)
    routes: dict = field(default_factory=dict)  # id(Route) -> FastifyRoute
    decorators: dict = field(default_factory=dict)  # name (None: not readable) -> [(context id, Decorator)]
    sites: dict = field(default_factory=dict)  # id(creation call) -> context id
    changes_send: bool = False  # something may hold up the writing of a reply, so it has not ended
    delayed_now: bool = False  # ... for the route that is being resolved


@dataclass
class _Frame:
    rel: str
    fn: FunctionIR
    env: dict  # name, or `name.prop` -> context id, or None for a name that is something else
    homes: frozenset  # contexts whose own code this walk is in
    clock: _Clock = None
    late: bool = False
    depth: int = 0
    stack: tuple = ()
    waited: bool = True  # what this function returns is waited for
    items: dict = field(default_factory=dict)  # loop variable -> (file, function, the list item it holds)
    branching: int = 0  # how many conditions and loops of this function surround the statement


def _sure(certain, cid: str) -> bool:
    """`certain` is True, False, or the contexts made earlier in the same block: what is added to those
    right there runs whenever they exist."""
    return certain is True or bool(certain) and cid in certain


def _spec(key: str) -> str:
    return key[4:].rpartition("#")[0]


class _Walker:
    def __init__(self, model):
        self.model = model
        self.out = FastifyContext()
        self.routes: list[Route] = []
        self.tick = 0
        self.walked: set = set()  # (rel, fid) walked with an instance or as a root
        self.creators: dict = {}  # context id -> (rel, fid, origin)
        self.calls: dict = {}  # id(call) -> (rel, fn)
        self.seen_routes: set = set()
        self._touches: dict = {}
        self.used: set = set()  # contexts that were given a route or a plugin
        self.holders: dict = {}  # context id -> (rel, name of the class that holds the instance)
        self.roots: set = set()  # (rel, fid) of the functions that create an instance
        self.instance_syms: set = set()  # the syms of names that hold an instance
        self.clocks = 0
        self.written: dict = {}  # id(object literal) -> (stamp, file, fid) of when it is evaluated
        self.awaited: set = set()  # id(call) of the awaited calls
        self.root_options: dict = {}  # (rel, fid) of a root plugin -> the name of its options
        self._kept: dict = {}
        self._given: dict = {}

    def _clock(self, direct: bool = False) -> _Clock:
        self.clocks += 1
        return _Clock(self.clocks, direct=direct)

    # -- roots ------------------------------------------------------------------------------

    def find_roots(self) -> list:
        """[(rel, fn)] of the functions that create an instance."""
        out = []
        for rel in sorted(self.model.ir):
            f = self.model.ir[rel]
            for fn in f.functions:
                for c in iter_calls(fn):
                    self.calls[id(c)] = (rel, fn)
            top = f.function(f.top)
            for ex in f.exports:  # `export default fp(..)` is not a statement of the module
                for c in iter_exprs(ex.value) if ex.value else ():
                    if c["k"] == "call":
                        self.calls.setdefault(id(c), (rel, top))
            if unrun(self.model, rel) or not any(i.spec == "fastify" for i in f.imports):
                continue
            for fn in f.functions:
                made = False
                for c in iter_calls(fn):
                    made = self._root(rel, fn, c, fn.class_) or made
                if made:
                    out.append((rel, fn))
            top = f.function(f.top)
            for cls in f.classes:
                for x in cls.fields:
                    for c in iter_exprs(x.get("init")) if x.get("init") else ():
                        if c["k"] == "call":
                            self.calls[id(c)] = (rel, top)
                            self._root(rel, top, c, cls.name)
        return out

    def _root(self, rel: str, fn: FunctionIR, c: dict, holder: str | None) -> bool:
        """Record the instance the call `c` creates, if it creates one."""
        for o in origins(self.model, rel, c, fn):
            if o.kind == "call" and o.site is c and o.key in ROOT_KEYS:
                cid = f"{rel}:{c.get('line', 0)}:{c.get('col', 0)}"
                self.out.sites[id(c)] = cid
                self.out.contexts[cid] = Context(cid, None)
                self.creators[cid] = (rel, fn.id, o)
                if holder:
                    self.holders[cid] = (rel, holder)
                return True
        return False

    # -- instances --------------------------------------------------------------------------

    def instance(self, fr: _Frame, e) -> str | None:
        """The context of the instance `e` holds, or None."""
        while isinstance(e, dict) and e.get("k") in ("await", "assignx"):
            e = e.get("e") if e["k"] == "await" else e.get("value")
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "name":
            if e.get("id") in fr.env:
                return fr.env[e["id"]]
        elif k == "member" and (path := self._dotted(e)) in fr.env:
            return fr.env[path]
        if k == "call":
            if id(e) in self.out.sites:
                return self.out.sites[id(e)]
            callee = e.get("callee") or {}
            if callee.get("k") == "member" and callee.get("prop") in _PASSTHROUGH:
                got = self.instance(fr, callee.get("obj"))
                if got is not None:
                    return got
        elif k not in ("name", "member", "cond", "bin"):
            return None
        if not self.out.sites:
            return None
        found = origins(self.model, fr.rel, e, fr.fn)
        ids = {self.out.sites.get(id(o.site)) for o in found if o.kind == "call" and o.key in ROOT_KEYS} - {None}
        if len(ids) < 2:
            return ids.pop() if ids else self._assigned_member(fr, e)
        return self._one_of(ids)

    def _one_of(self, ids: set) -> str:
        """One of several instances: its routes are listed, and nothing around them is known."""
        cid = "one-of>" + ",".join(sorted(ids))
        if cid not in self.out.contexts:
            self.out.contexts[cid] = Context(cid, None, orphan=True)
            self.used |= ids
        return cid

    @staticmethod
    def _dotted(e) -> str | None:
        """`a.b.c` or `this.a` as text."""
        parts = []
        while isinstance(e, dict) and e.get("k") == "member" and e.get("prop"):
            parts.append(e["prop"])
            e = e.get("obj")
        if not isinstance(e, dict) or e.get("k") != "name":
            return None
        return ".".join([e.get("id"), *reversed(parts)])

    def _fields(self, fr: _Frame, e) -> dict:
        """{property path: context id} of the instances held by the object `e`."""
        if not isinstance(e, dict):
            return {}
        if e.get("k") == "obj":
            out = {}
            for p in e.get("props") or []:
                key, value = p.get("key"), p.get("value") or {}
                if p.get("spread") or key is None:  # it may put something else in the place of each
                    for cid in out.values():
                        self._unfollowed(cid, f"{fr.rel}:{e.get('line', 0)}: an object that holds the instance "
                                              f"is spread over")
                    out = {}
                    continue
                if value.get("k") == "func":
                    continue
                if value.get("k") in ("name", "member", "call", "await"):
                    cid = self.instance(fr, value)
                    if cid is not None:
                        out[key] = cid
                for k, cid in self._fields(fr, value).items():
                    out[f"{key}.{k}"] = cid
            return out
        path = self._dotted(e)
        if path is None:
            return {}
        out = {k[len(path) + 1:]: c for k, c in fr.env.items() if c is not None and k.startswith(path + ".")}
        if path == "this" and fr.fn.class_:  # what the class makes itself
            for g in self.model.ir[fr.rel].functions:
                for n in nodes(g.body) if g.class_ == fr.fn.class_ else ():
                    target = n.get("target") or {}
                    if n.get("k") == "assign" and (target.get("obj") or {}).get("id") == "this" \
                            and id(unwrap_await(n.get("value") or {})[0]) in self.out.sites:
                        cid = self.instance(fr, target)
                        if cid is not None:
                            out[target.get("prop")] = cid
        return out

    # -- is what holds an instance changed? -------------------------------------------------

    def _writes_to(self, rel: str, sym: str, path: tuple) -> int | None:
        """How often the file writes `name.path` of the variable `sym`, or something above it. None: the
        object is handed to code that may write it."""
        key = (rel, sym, path)
        if key not in self._kept:
            self._kept[key] = 0  # a cycle adds no write
            self._kept[key] = self._count_writes(rel, sym, path)
        return self._kept[key]

    def _count_writes(self, rel: str, sym: str, path: tuple) -> int | None:
        count = 0
        for g in self.model.ir[rel].functions:
            for n, parent, grand in walk_parents(g.body):
                k = n.get("k")
                if k in ("assign", "assignx"):
                    target, parts = n.get("target") or {}, []
                    while target.get("k") == "member":
                        parts.append(target.get("prop"))
                        target = target.get("obj") or {}
                    parts.reverse()
                    if target.get("k") == "name" and target.get("sym") == sym and len(parts) <= len(path) \
                            and all(a is None or a == b for a, b in zip(parts, path)):
                        count += 1
                elif k == "name" and n.get("sym") == sym and not self._leaves_it(rel, g, n, parent or {},
                                                                                 grand or {}, path):
                    return None
        exported = any(x.sym == sym for x in self.model.ir[rel].exports)
        if exported and objuse.importers(self.model, rel):
            name, _, line = sym.rpartition("#")[2].rpartition("@")
            if line.isdigit() and objuse.changed(self.model, ("var", rel, name, int(line))):
                return None
        return count

    def _leaves_it(self, rel, g, n, parent, grand, path) -> bool:
        """Does this use of an object that holds an instance leave it as it is?"""
        k = parent.get("k")
        if k == "member":
            if grand.get("k") == "call" and grand.get("callee") is parent and self._literal(rel, n.get("sym")):
                return False  # a method of a plain object may write it
            return not (grand.get("k") == "unary" and grand.get("op") == "delete")
        if k in ("call", "new") and any(a is n for a in parent.get("args") or []):
            callee, args = parent.get("callee") or {}, parent.get("args") or []
            index = next(i for i, a in enumerate(args) if a is n)
            base = callee.get("obj") or {}
            if is_name(base, "console") or is_name(base, "Object") and callee.get("prop") in _READS_ONLY:
                return True
            if k == "new":
                found = origins(self.model, rel, callee, g)
                hit = classes.find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" \
                    else None
                if hit is None:
                    return False
                methods = [self.model.ir[hit[0]].function(x) for x in hit[1].methods]
                target = next(((hit[0], m) for m in methods if m is not None and m.name is None), None)
            elif callee.get("prop") == "register" and index == 1:
                target = resolve_function(self.model, rel, args[0], g)
            else:
                target = resolve_function(self.model, rel, callee, g)
            return target is not None and self._param_kept(target[0], target[1], index, path)
        if k == "var":
            return parent.get("init") is n and bool(parent.get("pattern"))
        if k in ("assign", "assignx"):
            if parent.get("target") is n:
                return True  # counted as a write
            to = parent.get("target") or {}
            return objuse._is_export_target(to) or (to.get("obj") or {}).get("id") == "this"
        if k is None and parent.get("value") is n:
            return bool(parent.get("spread"))
        return k in ("expr", "bin", "unary", "if", "cond", "tpl")

    def _literal(self, rel: str, sym: str) -> bool:
        return any(n.get("k") == "var" and n.get("sym") == sym and (n.get("init") or {}).get("k") == "obj"
                   for g in self.model.ir[rel].functions for n in nodes(g.body))

    def _reassigned_elsewhere(self, rel: str, fn: FunctionIR, sym: str | None) -> bool:
        """Does another function of the file assign the variable `sym`?"""
        return bool(sym) and any(
            n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("sym") == sym
            and (n.get("target") or {}).get("k") == "name"
            for g in self.model.ir[rel].functions if g.id != fn.id for n in nodes(g.body))

    def _param_kept(self, rel: str, g: FunctionIR, index: int, path: tuple) -> bool:
        """Does `g` leave the object it is given as its parameter `index` as it is?"""
        if index >= len(g.params):
            return False
        name = g.params[index].name
        if not name:
            return True  # taken apart at once
        sym = next((n["sym"] for n in tree(self.model.ir[rel], g)
                    if n.get("k") == "name" and n.get("id") == name and n.get("sym")), None)
        return sym is None or self._writes_to(rel, sym, path) == 0

    def _holds(self, rel: str, sym: str | None, path: str, cid: str, why: str, writes: int = 0) -> bool:
        """May the instance be followed through `name.path`? It is noted when not."""
        if not sym or sym.startswith("npm:") or self._writes_to(rel, sym, tuple(path.split("."))) == writes:
            return True
        self._unfollowed(cid, f"{why} changes, or is handed to code that may change it")
        return False

    def _bind(self, env: dict, param, cid: str | None, fields: dict) -> bool:
        """Bind to `param` the instance it is given, or the object that holds instances. False: the
        pattern takes an instance apart, or one cannot be followed into it."""
        if param.name:
            if cid is not None:
                env[param.name] = cid
            env.update({f"{param.name}.{k}": c for k, c in fields.items()})
            return True
        if cid is not None or not param.pattern:
            return False
        bound = {".".join(path): n.get("id") for n, path, _ in pattern_names(param.pattern)
                 if path and None not in path}
        for key, c in fields.items():
            for k, name in bound.items():
                if k == key:
                    env[name] = c
                elif key.startswith(k + "."):
                    env[f"{name}.{key[len(k) + 1:]}"] = c
        rest = any(None in path for _, path, _ in pattern_names(param.pattern))
        return not rest

    def _assigned_member(self, fr: _Frame, e: dict) -> str | None:
        """`this.app` set by `this.app = Fastify()`, which the member resolution does not follow: its
        routes are listed, and nothing around them is taken as known."""
        if e.get("k") != "member" or (e.get("obj") or {}).get("id") != "this" or not fr.fn.class_:
            return None
        cid = f"held>{fr.rel}:{fr.fn.class_}.{e.get('prop')}"
        if cid in self.out.contexts:
            return cid
        for g in self.model.ir[fr.rel].functions:
            for n in nodes(g.body) if g.class_ == fr.fn.class_ else ():
                target = n.get("target") or {}
                if n.get("k") == "assign" and target.get("prop") == e.get("prop") \
                        and (target.get("obj") or {}).get("id") == "this":
                    made = self.out.sites.get(id(unwrap_await(n.get("value") or {})[0]))
                    if made is not None:
                        self.out.contexts[cid] = Context(cid, None, orphan=True)
                        self.used.add(made)
                        return cid
        return None

    def _position(self, fr: _Frame, cid: str, certain: bool) -> tuple[bool, float]:
        """(provable, order) of what `fr` adds to the context `cid`."""
        self.tick += 1
        certain = _sure(certain, cid)
        if cid in fr.homes:
            return certain, LATE if fr.late else self.tick
        made = self.creators.get(cid)
        # from outside: only the module body of the file that makes the one instance
        outside = (made is not None and certain and made[0] == fr.rel and fr.fn.id == self.model.ir[fr.rel].top
                   and not once.shared(self.model, made[2]))
        return outside, LATE

    # -- statements -------------------------------------------------------------------------

    def walk(self, rel, fn, env, homes, certain=True, late=False, depth=0, stack=(), clock=None, waited=True,
             items=None) -> None:
        if depth > _MAX_DEPTH or (rel, fn.id) in stack:
            for cid in homes:
                self._unresolved(cid, f"{rel}:{fn.line}: the plugins call each other too deeply to follow")
            return
        self.walked.add((rel, fn.id))
        env = dict(env)
        for n in nodes(fn.body):  # a local of the same name is not the instance
            if n.get("k") == "var":
                names = [n["name"]] if n.get("name") else [m.get("id") for m, _, _ in
                                                           pattern_names(n.get("pattern") or {})]
                for name in names:
                    for key in [k for k in env if k == name or k.startswith(f"{name}.")]:
                        env.pop(key)
        fr = _Frame(rel, fn, env, frozenset(homes), clock or self._clock(), late, depth, stack + ((rel, fn.id),),
                    waited, dict(items or {}))
        for n in nodes(fn.body):
            if n.get("k") == "name" and env.get(n.get("id")) and n.get("sym"):
                self.instance_syms.add(n["sym"])
        self.body(fr, fn.body, certain)

    def body(self, fr: _Frame, stmts, certain):
        """Walk `stmts`; returns whether what follows them certainly runs."""
        for s in stmts or []:
            k = s.get("k")
            if k == "expr":
                self.expr(fr, s.get("e"), certain)
            elif k == "var":
                init = s.get("init")
                if init is not None:
                    self.expr(fr, init, certain)
                    cid = self.instance(fr, init) if (init.get("k") != "func" and s.get("name")) else None
                    if cid is not None and s.get("sym"):
                        self.instance_syms.add(s["sym"])
                    if cid is not None and self._reassigned_elsewhere(fr.rel, fr.fn, s.get("sym")):
                        cid = self._one_of({cid})
                    if s.get("name") and (cid is not None or s["name"] in fr.env):
                        fr.env[s["name"]] = cid
                    self.declared(fr, s, init, cid)
                    made = self.out.sites.get(id(unwrap_await(init)[0]))
                    if made is not None and certain is not True:
                        certain = frozenset(certain or ()) | {made}
            elif k == "assign":
                self.assign(fr, s, certain)
            elif k in ("return", "throw"):
                if k == "return" and (fr.fn.is_async or fr.waited):
                    self._wait(s.get("e"))
                self.expr(fr, s.get("e"), certain)
                certain = False
            elif k == "block":
                certain = self.body(fr, s.get("body"), certain)
            elif k in ("if", "loop", "switch", "try"):
                if k == "if":
                    self.expr(fr, s.get("cond"), certain)
                    parts = [s.get("then"), s.get("else")]
                elif k == "loop":
                    self.expr(fr, s.get("head"), False)
                    parts = [s.get("body")]
                elif k == "switch":
                    self.expr(fr, s.get("e"), certain)
                    parts = [c.get("body") for c in s.get("cases") or []]
                else:
                    parts = [s.get("body"), s.get("catch"), s.get("finally")]
                fr.branching += 1
                if not (k == "loop" and self._for_of(fr, s)):
                    for part in parts:
                        self.body(fr, part, False)
                fr.branching -= 1
                if any(n.get("k") in ("return", "throw") for n in nodes(parts)):
                    certain = False
        return certain

    def declared(self, fr: _Frame, s, init, cid) -> None:
        """What a declaration takes over from an instance, or from an object that holds one."""
        if s.get("name"):
            for k, c in self._fields(fr, init).items():
                if self._holds(fr.rel, s.get("sym"), k, c, f"{fr.rel}:{s.get('line', 0)}: {s['name']}.{k}"):
                    fr.env[f"{s['name']}.{k}"] = c
            return
        pattern = s.get("pattern")
        if not pattern:
            return
        held = self.instance(fr, init)
        if held is not None:
            taken = sorted({path[0] for _, path, _ in pattern_names(pattern) if path and path[0] in _ADDERS})
            if taken:
                self._note(f"{fr.rel}:{s.get('line', 0)}: {', '.join(taken)} is taken off a Fastify instance; "
                           f"what is added that way is not listed")
            return
        fields = self._fields(fr, init)
        for n, path, _ in pattern_names(pattern):
            if path and None not in path and ".".join(path) in fields:
                fr.env[n.get("id")] = fields[".".join(path)]

    def assign(self, fr: _Frame, s, certain: bool) -> None:
        target, value = s.get("target") or {}, s.get("value")
        self.expr(fr, value, certain)
        if target.get("k") == "name":
            name = target.get("id")
            cid = self.instance(fr, value) if (value or {}).get("k") != "func" else None
            old = fr.env.get(name)
            if fr.branching and old is not None and cid != old:  # either may be held afterwards
                cid = self._one_of({old, cid} - {None})
            if cid is not None or name in fr.env:
                fr.env[name] = cid
        elif target.get("k") == "member":
            cid = self.instance(fr, target.get("obj"))
            path = self._dotted(target)
            if cid is not None:  # `app.authenticate = ..` replaces or adds a decorator
                self.out.decorators.setdefault(target.get("prop"), []).append(
                    (cid, Decorator(value, fr.rel, fr.fn, False, self._insts(fr), s.get("line", 0))))
            elif path is not None and (value or {}).get("k") != "func" \
                    and id(unwrap_await(value or {})[0]) not in self.out.sites:  # not the one that makes it
                held = self.instance(fr, value)
                root = target
                while root.get("k") == "member":
                    root = root.get("obj") or {}
                if held is None or root.get("id") == "this":
                    if held is not None:
                        fr.env[path] = held
                    return
                where = f"{fr.rel}:{s.get('line', 0)}: {path}"
                if fr.branching or path in fr.env:
                    fr.env.pop(path, None)
                    self._unfollowed(held, f"{where} is written more than once, or in a branch")
                elif self._holds(fr.rel, root.get("sym"), path.split(".", 1)[1], held, where, writes=1):
                    fr.env[path] = held

    def expr(self, fr: _Frame, e, certain: bool) -> None:
        if isinstance(e, list):
            for x in e:
                self.expr(fr, x, certain)
            return
        if not isinstance(e, dict):
            return
        k = e.get("k")
        if k == "obj":
            self.written[id(e)] = (fr.clock.stamp(), fr.rel, fr.fn.id)
        if k == "await":
            inner = e.get("e")
            self._wait(inner)
            self.expr(fr, inner, certain)
            if self._loads(fr, inner):
                fr.clock.flush(bool(certain))
            elif not fr.clock.sure:  # what the root queued may load during any wait
                fr.clock.flush(False)
            fr.clock.suspend()
        elif k in ("call", "new"):
            self.call(fr, e, certain)
        elif k == "bin" and e.get("op") in ("&&", "||", "??"):
            self.expr(fr, e.get("l"), certain)
            self.expr(fr, e.get("r"), False)
        elif k == "cond":
            self.expr(fr, e.get("test"), certain)
            self.expr(fr, [e.get("then"), e.get("else")], False)
        elif k == "assignx":
            self.assign(fr, e, certain)
        elif k != "func":
            for v in e.values():
                if isinstance(v, (dict, list)):
                    self.expr(fr, v, certain)

    def _wait(self, e) -> None:
        """`e` is waited for, and so is what it is chained on."""
        while isinstance(e, dict):
            self.awaited.add(id(e))
            callee = e.get("callee") or {}
            e = callee.get("obj") if e.get("k") == "call" and callee.get("prop") in _PROMISE_CHAIN else None

    def _detached(self, fr: _Frame, g: FunctionIR, call: dict, run) -> None:
        """Run the walk `run` of `g`, called by `call`: when nothing waits for it, what follows its first
        `await` has no order with what follows the call."""
        clock = fr.clock
        branch, armed, loaded = clock.branch, clock.armed, clock.seg_sure
        away = g.is_async and id(call) not in self.awaited
        if away:
            self.clocks += 1
            clock.armed = armed + (self.clocks,)
        run()
        if away:  # its awaits do not hold up the caller either
            clock.branch, clock.armed, clock.seg_sure = branch, armed, loaded

    def _loads(self, fr: _Frame, e) -> bool:
        """Does awaiting `e` load what has been queued?"""
        while isinstance(e, dict) and e.get("k") == "call":
            callee = e.get("callee") or {}
            if callee.get("k") != "member":
                break
            if callee.get("prop") in _PLAIN_REGISTRATION and self.instance(fr, callee.get("obj")) is not None:
                return True
            e = callee.get("obj")
        return isinstance(e, dict) and e.get("k") in ("name", "member") and self.instance(fr, e) is not None

    def _insts(self, fr: _Frame) -> dict:
        return {k: v for k, v in fr.env.items() if v is not None}

    @staticmethod
    def _shadow(env: dict, g: FunctionIR) -> None:
        """The parameters of `g` hide what the code around it calls by the same names."""
        for p in g.params:
            names = [p.name] if p.name else [m.get("id") for m, _, _ in pattern_names(p.pattern or {})]
            for name in names:
                for key in [k for k in env if k == name or k.startswith(f"{name}.")]:
                    env.pop(key)
                env[name] = None

    def _inline(self, fr: _Frame, e, certain: bool, call: dict | None = None) -> None:
        """Walk a function literal written where it is used."""
        g = self.model.ir[fr.rel].function(e.get("ref"))
        if g is None:
            return
        env = dict(fr.env)
        self._shadow(env, g)
        call = call if call is not None else {}
        self._detached(fr, g, call, lambda: self.walk(
            fr.rel, g, env, fr.homes, certain, fr.late, fr.depth + 1, fr.stack, fr.clock,
            id(call) in self.awaited, fr.items))

    # -- lists of functions -----------------------------------------------------------------

    def _list(self, fr: _Frame, e) -> tuple[list, bool]:
        """([(file, function, item)] of the list `e` that can be read, are these all of it?)."""
        rel, fn, whole, name_of = fr.rel, fr.fn, True, e
        if (e or {}).get("k") == "name":
            items = _literal_items(self.model, rel, e)
            if items is not None:
                return [(rel, fn, x) for x in items], True
            found = resolve_value(self.model, rel, e, fn, deep=True)
            if not found:
                return [], False
            e, rel, fn, whole = found[0], found[1], found[2], found[1] != fr.rel and self._only_walked(fr.rel, name_of)
        if (e or {}).get("k") != "arr":
            return [], False
        items = e.get("items") or []
        return [(rel, fn, x) for x in items if x.get("k") != "spread"], \
            whole and not any(x.get("k") == "spread" for x in items)

    def _only_walked(self, rel: str, name: dict) -> bool:
        """Is the list `name`, made in another file, only gone through here?"""
        return all(
            (parent or {}).get("k") == "member" and parent.get("prop") in ("forEach", "map")
            for g in self.model.ir[rel].functions for n, parent, _ in walk_parents(g.body)
            if n.get("k") == "name" and n.get("id") == name.get("id"))

    def _each(self, fr: _Frame, source, name: str | None, run) -> bool:
        """`run(frame)` once for each function in the list `source`, held by `name`. False: there is none,
        or the list may hold more, so the body is still to be walked without one."""
        items, whole = self._list(fr, source)
        readable = [item for item in items if name and any(
            got[0] == "fn" for got in self.plugins(item[0], item[1], item[2]))]
        for item in readable:
            run(replace(fr, items={**fr.items, name: item}))
        return bool(readable) and whole and len(readable) == len(items)

    def _for_of(self, fr: _Frame, s) -> bool:
        head, body = s.get("head") or [], s.get("body") or []
        source = head[0] if len(head) == 1 else {}
        source = source.get("e") if source.get("k") == "await" else source
        first = body[0] if body else {}
        if first.get("k") != "var" or not first.get("name") or first.get("init") != source:
            return False
        return self._each(fr, source, first["name"], lambda each: self.body(each, body[1:], False))

    def _target(self, fr: _Frame, callee) -> tuple | None:
        """(file, function) the call of `callee` runs."""
        if callee.get("k") == "name" and callee.get("id") in fr.items:
            rel, fn, item = fr.items[callee["id"]]
            got = [(g[1], g[2]) for g in self.plugins(rel, fn, item) if g[0] == "fn"]
            return got[0] if len(got) == 1 else None
        if callee.get("k") not in ("name", "member"):
            return None
        return resolve_function(self.model, fr.rel, callee, fr.fn)

    def _passes(self, rel: str, g: FunctionIR, held: set) -> bool:
        """Is a call in `g` given one of the instances `held` (names, or the syms of names)?"""
        key = (rel, g.id)
        if key not in self._given:
            self._given[key] = {x for n in tree(self.model.ir[rel], g) if n.get("k") in ("call", "new")
                                for a in n.get("args") or []
                                for x in (self._dotted(a), a.get("sym") if a.get("k") == "name" else None) if x}
        return bool(self._given[key] & held)

    def call(self, fr: _Frame, e, certain: bool) -> None:
        callee, args = e.get("callee") or {}, e.get("args") or []
        prop = None
        if callee.get("k") == "member":
            self.expr(fr, callee.get("obj"), certain)
            prop = callee.get("prop")
            if prop is None and self.instance(fr, callee.get("obj")) is not None:
                self._note(f"{fr.rel}:{e.get('line', 0)}: a method of a Fastify instance is picked by a key; "
                           f"what is added that way is not listed")
        elif callee.get("k") not in ("name", "func"):
            self.expr(fr, callee, certain)
        if prop in _METHODS:
            cid = self.instance(fr, callee.get("obj"))
            if cid is not None:
                if any(n.get("k") == "await" for n in nodes(args)):
                    fr.clock.suspend()
                self.instance_call(fr, e, cid, prop, certain)
                return
        if callee.get("k") == "func":
            self._inline(fr, callee, certain, e)
        looped = None
        if prop in ("forEach", "map") and args and args[0].get("k") == "func":
            g = self.model.ir[fr.rel].function(args[0].get("ref"))
            if g is not None and g.params and self._each(
                    fr, callee.get("obj"), g.params[0].name, lambda each: self._inline(each, args[0], False)):
                looped = args[0]
        given, held, fields = [], [], {}
        for i, a in enumerate(args):
            if a.get("k") in ("name", "member", "call", "await"):
                cid = self.instance(fr, a)
                if cid is not None:
                    given.append((i, cid))
                    continue
            if a.get("k") == "arr":
                held += [c for c in (self.instance(fr, x) for x in a.get("items") or []
                                     if (x or {}).get("k") == "name") if c]
            elif a.get("k") in ("obj", "name", "member"):
                got = self._fields(fr, a)
                if got:
                    fields[i] = got
        if e.get("k") == "new" and (given or fields) and self.constructed(fr, e, dict(given), fields, certain):
            pass
        elif given or held or fields:
            self.handed(fr, e, given, held, fields, certain)
        else:
            self.helper(fr, e, certain)
        for a in args:
            if a.get("k") == "func":
                g = self.model.ir[fr.rel].function(a.get("ref"))
                if g is not None and a is not looped \
                        and (self.touches(fr.rel, g) or self._passes(fr.rel, g, set(self._insts(fr)))):
                    self._inline(fr, a, False)
            else:
                self.expr(fr, a, certain)

    def touches(self, rel: str, g: FunctionIR) -> bool:
        """Does `g` (nested functions included) call a registration method on something?"""
        key = (rel, g.id)
        if key not in self._touches:
            self._touches[key] = any(
                n.get("k") == "call" and (n.get("callee") or {}).get("k") == "member"
                and n["callee"].get("prop") in _METHODS for n in tree(self.model.ir[rel], g))
        return self._touches[key]

    def _nested(self, fr: _Frame, rel: str, g: FunctionIR) -> bool:
        return rel == fr.rel and (fr.fn.id == self.model.ir[rel].top
                                  or fr.fn.line <= g.line and (g.end_line or g.line) <= (fr.fn.end_line or 0))

    def _enter(self, fr: _Frame, rel: str, g: FunctionIR, params: dict, certain: bool, call: dict) -> None:
        env = dict(fr.env) if self._nested(fr, rel, g) else {}
        self._shadow(env, g)
        env.update(params)
        homes = fr.homes
        for cid, held in self.holders.items():  # a method of the one object that holds the instance
            if held == (rel, g.class_) and _sure(certain, cid) and not once.shared(self.model, self.creators[cid][2]):
                homes = homes | {cid}
        self._detached(fr, g, call, lambda: self.walk(
            rel, g, env, homes, certain, fr.late, fr.depth + 1, fr.stack, fr.clock, id(call) in self.awaited))

    def helper(self, fr: _Frame, e, certain: bool) -> None:
        """A first-party function that reaches the instance through a closure."""
        callee = e.get("callee") or {}
        if callee.get("k") not in ("name", "member"):
            return
        hit = self._target(fr, callee)
        if hit is None or (hit[0], hit[1].id) in self.roots \
                or not (self.touches(*hit) or self._passes(*hit, self.instance_syms)):
            return
        self._enter(fr, hit[0], hit[1], {}, certain, e)

    def handed(self, fr: _Frame, e, given: list, held: list, fields: dict, certain: bool) -> None:
        """A call that is given the instance, or an object that holds it."""
        callee = e.get("callee") or {}
        base = callee
        while base.get("k") == "member":
            base = base.get("obj") or {}
        if base.get("id") == "console":
            return
        hit = None if held else self._target(fr, callee)
        where = f"{fr.rel}:{e.get('line', 0)}"
        if hit is not None:
            rel, g = hit
            params: dict = {}
            direct = dict(given)
            for i in sorted({*direct, *fields}):
                if i >= len(g.params) or not self._bind(params, g.params[i], direct.get(i), fields.get(i, {})):
                    for cid in [direct[i]] if i in direct else fields[i].values():
                        self._unfollowed(cid, f"{where}: the instance is taken apart by {text_of(callee)}")
            self._keep_params(rel, g, params, where)
            self._enter(fr, rel, g, params, certain, e)
            return
        for cid in [c for _, c in given] + held + [c for f in fields.values() for c in f.values()]:
            self._unfollowed(cid, f"{where}: the instance is passed to {text_of(callee)}, which is not read")

    def _keep_params(self, rel: str, g: FunctionIR, params: dict, where: str) -> None:
        """Drop what `g` itself changes in the objects it is given."""
        for key in [k for k in params if "." in k]:
            name, path = key.split(".", 1)
            sym = next((n["sym"] for n in tree(self.model.ir[rel], g)
                        if n.get("k") == "name" and n.get("id") == name and n.get("sym")), None)
            if not self._holds(rel, sym, path, params[key], f"{where}: {key}"):
                params.pop(key)

    def _unfollowed(self, cid: str, why: str) -> None:
        self._unresolved(cid, why)
        self._note(f"{why}; routes it adds are not listed")

    def constructed(self, fr: _Frame, e, given: dict, fields: dict, certain: bool) -> bool:
        """`new C(app)` of a first-party class that keeps the instance: walk its methods with it."""
        found = origins(self.model, fr.rel, e.get("callee") or {}, fr.fn)
        hit = classes.find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
        if hit is None or hit[1].extends is not None or not classes.made_at_one_site(self.model, *hit):
            return False
        rel, cls = hit
        methods = [m for m in (self.model.ir[rel].function(x) for x in cls.methods) if m is not None]
        ctor = next((m for m in methods if m.name is None), None)
        if ctor is None:
            return False
        params: dict = {}
        this: dict = {}
        for i in sorted({*given, *fields}):
            if i >= len(ctor.params) or not self._bind(params, ctor.params[i], given.get(i), fields.get(i, {})):
                return False
        for p in ctor.params:  # a TypeScript parameter property is not told apart: taken as one
            if p.name:
                this.update({f"this.{k}": c for k, c in params.items()
                             if k == p.name or k.startswith(p.name + ".")})
        arrows = [g for x in cls.fields if (x.get("init") or {}).get("k") == "func" and not x.get("static")
                  and (g := self.model.ir[rel].function(x["init"].get("ref"))) is not None]
        this = self._members_of(fr, e, rel, cls, ctor, methods + arrows, params, this)
        if this is None and not params:
            return True  # noted
        this = this or {}
        if not this and not params:
            return False
        for m in methods + arrows:
            env = dict(this)
            self._shadow(env, m)
            env.update(params if m is ctor else {})
            self.walk(rel, m, env, fr.homes, certain if m is ctor else False, fr.late, fr.depth + 1, fr.stack,
                      fr.clock)
        return True

    def _members_of(self, fr: _Frame, e, rel, cls, ctor, methods, params, this) -> dict | None:
        """{`this.path`: context id} of the instances the object keeps for good. None: it keeps one that
        cannot be followed."""
        writes: dict = {}  # `this.path` -> [the assignment]
        given: list = []  # (the function `this` is handed to, the argument it is), None for unread code
        file = self.model.ir[rel]
        for m in methods:
            inner = [file.function(n.get("ref")) for n in tree(file, m) if n.get("k") == "func"]
            for g in [m, *(x for x in inner if x is not None)]:
                for n, parent, _ in walk_parents(g.body):
                    if n.get("k") in ("assign", "assignx"):
                        path = self._dotted(n.get("target") or {})
                        if path and path.startswith("this."):
                            writes.setdefault(path, []).append(n)
                    elif n.get("k") == "name" and n.get("id") == "this" and (parent or {}).get("k") in ("call", "new"):
                        index = next((i for i, a in enumerate(parent.get("args") or []) if a is n), None)
                        callee = parent.get("callee") or {}
                        if index is None or is_name(callee.get("obj"), "console") or callee.get("prop") == "bind" \
                                and (self._dotted(callee.get("obj")) or "").startswith("this."):
                            continue  # a method bound to its own object is one of the class
                        hit = resolve_function(self.model, rel, parent.get("callee") or {}, g)
                        given.append(hit and (hit[0], hit[1], index))
        probe = _Frame(rel, ctor, dict(params), frozenset(), self._clock())
        first = {id(n) for n in ctor.body if n.get("k") == "assign"}
        lost = False
        for path, found in sorted(writes.items()):
            held = [c for n in found if (c := self.instance(probe, n.get("value") or {})) is not None]
            inner = [(k, c) for n in found for k, c in self._fields(probe, n.get("value") or {}).items()]
            previous = [this.pop(k) for k in [k for k in this if k == path or k.startswith(path + ".")]]
            if len(found) == 1 and id(found[0]) in first:
                if held:
                    this[path] = held[0]
                this.update({f"{path}.{k}": c for k, c in inner})
                continue
            for cid in {*held, *previous, *(c for _, c in inner)}:
                lost = True
                self._unfollowed(cid, f"{rel}:{found[-1].get('line', 0)}: {path} is written more than once, or "
                                      f"in a branch")
        # the variables the object is put in
        holders = [(n.get("sym"), n.get("line", 0)) for g in self.model.ir[fr.rel].functions for n in nodes(g.body)
                   if n.get("k") == "var" and n.get("sym") and unwrap_await(n.get("init") or {})[0] is e]
        for key, cid in list(this.items()):
            where = f"{fr.rel}:{e.get('line', 0)}: {key.replace('this', cls.name or 'the object', 1)}"
            if not all(x and self._param_kept(x[0], x[1], x[2], (key[5:],)) for x in given):
                self._unfollowed(cid, f"{where}: the object is handed to code that may change it")
            elif all(self._holds(fr.rel, sym, key[5:], cid, where) for sym, _ in holders):
                continue
            this.pop(key)
            lost = True
        return None if lost and not this else this

    def _unresolved(self, cid: str, why: str) -> None:
        ctx = self.out.contexts[cid]
        if why not in ctx.unresolved:
            ctx.unresolved.append(why)

    def _note(self, note: str) -> None:
        if note not in self.model.notes:
            self.model.notes.append(note)

    # -- calls on an instance ---------------------------------------------------------------

    def instance_call(self, fr: _Frame, e, cid: str, prop: str, certain: bool) -> None:
        args = e.get("args") or []
        line = e.get("line", 0)
        if prop == "register" and args:
            self.used.add(cid)
            self.register(fr, e, cid, certain)
        elif prop == "addHook" and len(args) >= 2:
            name = args[0].get("v") if args[0].get("k") == "str" else None
            provable, order = self._position(fr, cid, certain)
            hook = args[-1]
            if name in (None, "onSend", "onError") \
                    or name == "preSerialization" and not self._serializes_now(fr, hook):
                self.out.changes_send = True
            if name == "onRoute":
                self._on_route(fr, cid, hook, line)
                return
            self.out.contexts[cid].hooks.append(Hook(name, hook, fr.rel, fr.fn, line, order, provable,
                                                     self._insts(fr), cid=cid, branch=fr.clock.branch))
        elif prop in VERBS or prop == "route":
            self.used.add(cid)
            self.route(fr, e, cid, prop)
        elif prop == "decorate" and args:
            provable, _ = self._position(fr, cid, certain)
            name = args[0].get("v") if args[0].get("k") == "str" else None
            stamp = fr.clock.stamp()
            if stamp.direct and self._loads_between(fr.rel, line):
                stamp = replace(stamp, direct=False)
            self.out.decorators.setdefault(name, []).append(
                (cid, Decorator(args[1] if len(args) > 1 else None, fr.rel, fr.fn, provable, self._insts(fr), line,
                                stamp)))
        elif prop == "setErrorHandler" and args:
            if not self._answers_now(fr, args[0]):
                self.out.changes_send = True
        elif prop in ("after", "ready"):
            # `ready` runs when everything is loaded; `after` waits its turn in the queue
            last = (float("inf"),)
            clock = fr.clock.queued() if prop == "after" else _Clock(fr.clock.root, last, last)
            for a in args:
                if a.get("k") == "func":
                    self._inline(replace(fr, clock=clock), a, certain if prop == "after" else False)

    def _loads_between(self, rel: str, line: int) -> bool:
        """Is a first-party file loaded after this file exports something and before `line`? It may come
        back for the instance before what `line` adds is there."""
        f = self.model.ir[rel]
        exported = min((x.line for x in f.exports), default=line)
        own = {i.spec for i in f.imports if i.resolved}
        return any(is_name(c.get("callee"), "require") or is_name(c.get("callee"), "import")
                   for fn in f.functions for c in iter_calls(fn)
                   if exported <= c.get("line", 0) < line and (c.get("args") or [{}])[0].get("v") in own)

    def _serializes_now(self, fr: _Frame, e: dict) -> bool:
        """Is `e` a `preSerialization` hook that has handed the payload on when it returns?"""
        hit = resolve_function(self.model, fr.rel, e, fr.fn)
        if hit is None or hit[1].is_async or hit[1].generator:
            return False
        rel, g = hit
        done = g.params[3].name if len(g.params) > 3 else None
        for n, parent, _ in walk_parents(g.body):
            if n.get("k") == "return" and n.get("e"):
                value = n["e"]
                if value.get("k") not in ("name", "obj") and not (
                        done and value.get("k") == "call" and is_name(value.get("callee"), done)):
                    return False
            elif done and n.get("k") == "name" and n.get("id") == done \
                    and not ((parent or {}).get("k") == "call" and parent.get("callee") is n):
                return False  # handed on: it is called later
            elif n.get("k") == "func" and done and any(
                    is_name(x, done) for x in tree(self.model.ir[rel], self.model.ir[rel].function(n.get("ref")))):
                return False
        return True

    def _answers_now(self, fr: _Frame, e: dict) -> bool:
        """Is `e` an error handler that has answered when it returns?"""
        hit = resolve_function(self.model, fr.rel, e, fr.fn)
        if hit is None:
            return False
        rel, g = hit
        if g.is_async or g.generator or len(g.params) < 3 or not g.params[2].name:
            return False
        error = g.params[0].name
        errors = {id(n) for n in nodes(g.body) if n.get("k") == "name" and n.get("id") == error}
        return bool(_sends_now(self.model, rel, g, g.body, {g.params[2].name}, errors))

    def _rewrites(self, rel: str, g: FunctionIR) -> bool:
        """Does the `onRoute` hook `g` write to, delete from or hand on the route it is given?"""
        if not g.params:
            return any(n.get("k") == "name" and n.get("id") == "arguments" for n in tree(self.model.ir[rel], g))
        first = g.params[0]
        if first.name is None:
            harmless = {"method", "url", "path", "routePath", "prefix", "bodyLimit", "logLevel"}
            return any(len(path) != 1 or path[0] not in harmless for _, path, _ in pattern_names(first.pattern))
        name = first.name

        def rooted(e):
            while isinstance(e, dict) and e.get("k") == "member":
                e = e.get("obj")
            return isinstance(e, dict) and is_name(e, name)

        inner = [self.model.ir[rel].function(n.get("ref")) for n in tree(self.model.ir[rel], g)
                 if n.get("k") == "func"]
        for h in [g, *(x for x in inner if x is not None)]:
            for n, parent, grand in walk_parents(h.body):
                k = n.get("k")
                if k in ("assign", "assignx") and (n.get("target") or {}).get("k") == "member" \
                        and rooted(n["target"]):
                    return True
                if k == "unary" and n.get("op") == "delete" and rooted(n.get("e")):
                    return True
                if k == "name" and n.get("id") == name:
                    up = parent or {}
                    if up.get("k") == "member" and up.get("obj") is n:
                        continue
                    base = up.get("callee") or {}
                    if up.get("k") == "call" and is_name(base.get("obj"), "console"):
                        continue
                    return True
        return False

    def _on_route(self, fr: _Frame, cid: str, hook: dict, line: int) -> None:
        """An `onRoute` hook may rewrite the hooks of the routes it is told about."""
        hit = resolve_function(self.model, fr.rel, hook, fr.fn)
        keys = set(PROTECTING)
        if hit is None or self._rewrites(*hit) or any(
                n.get("prop") in keys or n.get("key") in keys or n.get("k") == "str" and n.get("v") in keys
                for n in tree(self.model.ir[hit[0]], hit[1])):
            why = f"{fr.rel}:{line}: an onRoute hook may change the hooks of the routes"
            self._unresolved(cid, why)
            self.out.contexts[cid].rewrites.append(why)

    # -- register ---------------------------------------------------------------------------

    def plugins(self, rel: str, fn: FunctionIR, e, depth=0) -> list:
        """What `register` is given: [("fn", file, function, fp options or None) | ("npm", spec) |
        ("unread",)]."""
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        if not isinstance(e, dict) or depth > 4:
            return [("unread",)]
        callee = e.get("callee") or {}
        if e.get("k") == "call" and is_name(callee, "import") and (e.get("args") or [{}])[0].get("k") == "str":
            spec = e["args"][0]["v"]
            imp = next((i for i in self.model.ir[rel].imports if i.spec == spec), None)
            files = [i.resolved for i in same_import(self.model.ir[rel], imp)] if imp is not None else []
            if len(files) > 1:
                return [p for r in files for p in (self._origins(export_origins(self.model, r, "default"), depth)
                                                   if r in self.model.ir else [("unread",)])]
            if files and files[0] in self.model.ir:
                return self._origins(export_origins(self.model, files[0], "default"), depth)
            return [("npm", spec)] if not spec.startswith((".", "/")) else [("unread",)]
        return self._origins(origins(self.model, rel, e, fn), depth)

    def _origins(self, found, depth) -> list:
        out = []
        for o in found or []:
            if o.kind == "func":
                f = self.model.ir[o.file].function(o.key) if o.file in self.model.ir else None
                out.append(("fn", o.file, f, None) if f else ("unread",))
            elif o.kind == "module" and o.key in self.model.ir:
                out += self._origins(export_origins(self.model, o.key, "default"), depth + 1) if depth < 4 \
                    else [("unread",)]
            elif o.kind == "call" and o.key in FP_KEYS and id(o.site) in self.calls:
                rel, fn = self.calls[id(o.site)]
                args = o.site.get("args") or []
                opts = option_sets(self.model, rel, args[1], fn) if len(args) > 1 else [{}]
                for got in self.plugins(rel, fn, args[0], depth + 1) if args else [("unread",)]:
                    out.append((*got[:3], (opts,)) if got[0] == "fn" else got)
            elif o.kind == "npm":
                out.append(("npm", _spec(o.key)))
            else:
                out.append(("unread",))
        return out or [("unread",)]

    def _skips_override(self, rel: str, g: FunctionIR) -> bool:
        for n in nodes(self.model.ir[rel].function(self.model.ir[rel].top).body):
            target = n.get("target") or {}
            computed = target.get("computed") or {}
            args = computed.get("args") or []
            if n.get("k") == "assign" and computed.get("k") == "call" and args \
                    and args[0].get("v") == "skip-override" and (target.get("obj") or {}).get("id") == g.name:
                return True
        return False

    def _options(self, fr: _Frame, args) -> list | None:
        if len(args) < 2:
            return [{}]
        sets = option_sets(self.model, fr.rel, self._without_root_options(fr, args[1]), fr.fn)
        return None if not sets or any(s is None or "__unreadable__" in s for s in sets) else sets

    def _without_root_options(self, fr: _Frame, e: dict) -> dict:
        """`e` without the options a root plugin is started with, which hold no prefix."""
        name = self.root_options.get((fr.rel, fr.fn.id))
        if not name:
            return e
        empty = {"k": "obj", "line": e.get("line", 0), "props": []}
        args = e.get("args") or []
        if is_name(e, name):
            return empty
        if e.get("k") == "call" and (e.get("callee") or {}).get("prop") == "assign" \
                and is_name(e["callee"].get("obj"), "Object") and len(args) == 2 \
                and args[0].get("k") == "obj" and not args[0].get("props") and is_name(args[1], name):
            return empty
        if e.get("k") == "obj":
            return {**e, "props": [p for p in e.get("props") or []
                                   if not (p.get("spread") and is_name(p.get("value"), name))]}
        return e

    def _prefix(self, fr: _Frame, opts) -> tuple[str, dict] | None:
        if opts is None:
            return _DYNAMIC, {"path_dynamic": True}
        found = [s["prefix"] for s in opts if "prefix" in s]
        if not found:
            return None
        texts = {self.text_value(fr.rel, fr.fn, v) for v in found}
        if len(found) != len(opts) or len(texts) != 1 or None in texts:
            return _DYNAMIC, {"path_dynamic": True}
        return texts.pop(), {}

    def text_value(self, rel, fn, e) -> str | None:
        if e.get("k") in ("name", "member"):
            found = resolve_value(self.model, rel, e, fn, deep=True)
            e = found[0] if found else {}
        text, flags = _path_one(e) if e.get("k") in ("str", "tpl") else (None, {})
        return None if flags else text

    def register(self, fr: _Frame, e, cid: str, certain: bool) -> None:
        args, line = e.get("args") or [], e.get("line", 0)
        rel_, fn_, given = fr.items.get(args[0].get("id"), (fr.rel, fr.fn, args[0])) \
            if args[0].get("k") == "name" else (fr.rel, fr.fn, args[0])
        found = self.plugins(rel_, fn_, given)
        provable, order = self._position(fr, cid, certain if len(found) == 1 else False)
        opts = self._options(fr, args)
        clock = fr.clock.queued()
        for got in found:
            if got[0] == "npm":
                self.package(replace(fr, clock=clock), got[1], opts, cid, provable, order, line, e)
                continue
            if got[0] == "unread":
                why = f"{fr.rel}:{line}: a plugin that cannot be read is registered ({text_of(args[0])})"
                self._unresolved(cid, why)
                self._note(f"{why}; routes it adds may not be listed")
                continue
            _, rel, g, fp = got
            same = self._skips_override(rel, g)
            if fp is not None:
                sets = fp[0]
                sets = [s for s in sets or [] if s is not None and "__unreadable__" not in s]
                flags = {literal_bool(s["encapsulate"]) if "encapsulate" in s else False for s in sets}
                if len(sets) != len(fp[0] or []) or not sets or len(flags) != 1 or None in flags:
                    self._unresolved(cid, f"{fr.rel}:{line}: the options of a fastify-plugin cannot be read")
                    same = False
                else:
                    same = flags == {False}
            if len(args) > 1 and len(g.params) > 1:
                for held in self._fields(fr, args[1]).values():
                    self._unfollowed(held, f"{fr.rel}:{line}: an instance is handed to a plugin in its options")
            params = [p.name for p in g.params[:1]]
            if params == [None]:
                self._unfollowed(cid, f"{rel}:{g.line}: a plugin takes the instance apart, so it is not read")
                continue
            if same:
                target, homes = cid, fr.homes | {cid} if provable else fr.homes - {cid}
                late = order == LATE
            else:
                prefix = self._prefix(fr, opts)
                target = f"{cid}>{fr.rel}:{line}:{self.tick}"
                parent = self.out.contexts[cid]
                self.out.contexts[target] = Context(
                    target, cid, parent.prefix + ([prefix] if prefix else []), order,
                    provable and parent.provable, orphan=parent.orphan)
                homes, late = fr.homes | {target}, False
            env = dict(fr.env) if self._nested(fr, rel, g) else {}
            self._shadow(env, g)
            env.update({n: target for n in params})
            self.walk(rel, g, env, homes, provable if same else True, late, fr.depth + 1, fr.stack, clock)

    def package(self, fr: _Frame, spec: str, opts, cid, provable, order, line, e) -> None:
        ctx = self.out.contexts[cid]
        if spec == "@fastify/autoload":
            self.autoload(fr, e, cid, provable, order, line)
            return
        if spec in FASTIFY_SEND_CHANGERS:
            self.out.changes_send = True
        if spec in inventory.FASTIFY:
            self.inventory_route(fr, e, cid, spec, opts, provable, order, line)
        if spec == "@fastify/static":
            self._note(f"static files served by @fastify/static are not listed (for example {fr.rel}:{line})")
        if spec in FASTIFY_AUTH_PLUGINS:
            reg = Registration(spec, opts, fr.rel, fr.fn, line, order, provable, fr.clock.start())
            ctx.plugins.setdefault(spec, []).append(reg)
            if spec == "@fastify/bearer-auth":
                flags = [s.get("addHook") for s in opts or []]
                if opts is None or not all(x is not None and literal_bool(x) is False for x in flags):
                    ctx.hooks.append(Hook("onRequest", e, fr.rel, fr.fn, line, order, provable, bearer=reg,
                                          cid=cid, branch=fr.clock.branch))
            return
        if spec not in FASTIFY_PLAIN_PLUGINS:
            why = f"{fr.rel}:{line}: {spec} is registered; it may add hooks or routes"
            self._unresolved(cid, why)
            self._note(f"{why} that are not listed")

    # -- documentation and GraphQL plugins --------------------------------------------------

    def inventory_route(self, fr: _Frame, e, cid: str, spec: str, opts, provable, order, line) -> None:
        """The route a documentation or GraphQL plugin adds in a context of its own."""
        kind, key, default = inventory.FASTIFY[spec]
        if opts is not None and all("routes" in s and literal_bool(s["routes"]) is False for s in opts) \
                and spec == "mercurius":
            return
        if (id(e), cid, spec) in self.seen_routes:
            return
        self.seen_routes.add((id(e), cid, spec))
        flags: dict = {}
        texts = {self.text_value(fr.rel, fr.fn, s[key]) if key in s else default for s in opts or []}
        text = texts.pop() if len(texts) == 1 else None
        if text is None:
            text, flags = _DYNAMIC, {"path_dynamic": True}
        # options that cannot be read are one unknown path, not an unknown prefix in front of it
        parent, prefix = self.out.contexts[cid], None if opts is None else self._prefix(fr, opts)
        self.tick += 1
        target = f"{cid}>{fr.rel}:{line}:{self.tick}"
        ctx = self.out.contexts[target] = Context(
            target, cid, parent.prefix + ([prefix] if prefix else []), order, provable and parent.provable,
            orphan=parent.orphan)
        self.used.add(cid)
        meta = {"framework": "fastify", "inventory": kind, "api_surface": True, "handler_fid": None,
                "handler_unresolved": True, "router": target, **flags}
        for _, pf in ctx.prefix:
            meta.update(pf)
        if not ctx.provable:
            meta["prefix_unverified"] = True
        if ctx.orphan:
            meta["router_unresolved"] = True
        route = Route(
            path=join_path_segments(*[p for p, _ in ctx.prefix], text), methods=list(inventory.METHODS[kind]),
            handler_name=text_of((e.get("args") or [{}])[0]), file=fr.rel, line=line,
            raw_snippet=f"register({spec!r}, ...)", meta=meta)
        self.routes.append(route)
        # hooks given in the options are not read: they never protect
        unread = opts is None or any(k in s for s in opts for k in ("uiHooks", "additionalRouteOptions"))
        self.out.routes[id(route)] = FastifyRoute(target, [], unread, False, fr.clock.branch)

    # -- autoload ---------------------------------------------------------------------------

    def _folder(self, rel: str, fn: FunctionIR, e) -> str | None:
        """The project folder an autoload `dir` names."""
        base = rel.rsplit("/", 1)[0] if "/" in rel else ""

        def here(x):
            if x.get("k") == "name" and x.get("id") == "__dirname" and not x.get("sym"):
                return True
            if x.get("k") == "member" and x.get("prop") == "dirname":
                return (x.get("obj") or {}).get("k") == "meta"
            return x.get("k") == "unknown" and x.get("text") == "import.meta.dirname"

        parts = None
        if e.get("k") == "str" and e.get("v", "").startswith("."):
            parts = [e["v"]]
        elif e.get("k") == "call" and (e.get("args") or []):
            found = origins(self.model, rel, e.get("callee") or {}, fn)
            if found and all(o.kind == "npm" and o.key.rpartition("#")[2].split(".")[-1] in ("join", "resolve")
                             and _spec(o.key) in ("path", "node:path") for o in found):
                first, *rest = e["args"]
                if here(first) and all(a.get("k") == "str" for a in rest):
                    parts = [a["v"] for a in rest]
        if parts is None:
            return None
        out = base.split("/") if base else []
        for seg in "/".join(parts).split("/"):
            if seg == "..":
                if not out:
                    return None
                out.pop()
            elif seg not in ("", "."):
                out.append(seg)
        return "/".join(out)

    def _export(self, rel: str, name: str) -> dict | None:
        """The value expression a plugin file gives `name`, as an export or a property of its plugin."""
        top = self.model.ir[rel].function(self.model.ir[rel].top)
        found = None
        for s in top.body:
            target = s.get("target") or {}
            if s.get("k") == "assign" and target.get("k") == "member" and target.get("prop") == name:
                found = s.get("value")
            elif s.get("k") == "var" and s.get("name") == name and name in export_names(self.model, rel):
                found = s.get("init")
        return found

    def autoload(self, fr: _Frame, e, cid, provable, order, line) -> None:
        args = e.get("args") or []
        opts = self._options(fr, args)
        one = opts[0] if opts and len(opts) == 1 else None
        where = f"{fr.rel}:{line}"
        folder = None
        if one is not None and "dir" in one:
            found = one["dir"]
            if found.get("k") == "name":
                r = resolve_value(self.model, fr.rel, found, fr.fn)
                found = r[0] if r else found
            folder = self._folder(fr.rel, fr.fn, found)
        files = [] if folder is None else [
            f for f in self.model.files if f in self.model.ir and (not folder or f.startswith(folder + "/"))
            and f != fr.rel and not unrun(self.model, f)]
        if not files:
            why = f"{where}: @fastify/autoload loads plugins that cannot be read"
            self._unresolved(cid, why)
            self._note(f"{why}; their routes may not be listed")
            return

        def flag(name, default):
            return literal_bool(one[name]) if name in one else default

        flags = {n: flag(n, d) for n, d in (("routeParams", False), ("autoHooks", False), ("cascadeHooks", False),
                                            ("encapsulate", True))}
        folders = True
        if "dirNameRoutePrefix" in one:
            folders = literal_bool(one["dirNameRoutePrefix"])
        extra = [k for k in one if k not in _AUTOLOAD_KEYS]
        skip_name, max_depth, loose, loose_hooks = self._filters(fr, one)
        outer = None
        if "options" in one:
            sub = option_sets(self.model, fr.rel, self._without_root_options(fr, one["options"]), fr.fn)
            outer = self._prefix(fr, None if not sub or None in sub else sub)
        if extra or None in flags.values():
            self._unresolved(cid, f"{where}: @fastify/autoload options cannot be read "
                                  f"({', '.join(extra) or 'a flag'})")
        by_dir: dict = {}
        unsure: set = set()  # files that may be left out
        for f in files:
            d, _, name = f[len(folder) + 1 if folder else 0:].rpartition("/")
            depth = d.count("/") + bool(d)
            if f.endswith((".d.ts", ".d.mts", ".d.cts")) or max_depth is not None and depth > max_depth:
                continue
            skipped = skip_name([*filter(None, d.split("/")), name]) if skip_name else False
            if skipped:
                continue
            if loose or skipped is None or max_depth is not None and depth == max_depth and depth:
                unsure.add(f)
            by_dir.setdefault(d, []).append((name, f))
        base = self.out.contexts[cid]
        clock = fr.clock.queued()

        def framed(f):
            return replace(fr, clock=clock.queued(f"file:{f}"))

        hooked: dict = {}  # folder -> the context its autohooks cover
        later = []  # plugins that run in the context above, loaded last

        def context_of(d):
            if flags["autoHooks"]:
                chain = [d]
                while chain[-1]:
                    chain.append(chain[-1].rpartition("/")[0])
                for x in chain if flags["cascadeHooks"] else chain[:1]:
                    if x in hooked:
                        return hooked[x]
            return cid

        for d in sorted(by_dir, key=lambda x: (x.count("/") + bool(x), x)):
            names = sorted(by_dir[d])
            hooks = [f for n, f in names if _AUTOHOOKS.match(n)]
            if flags["autoHooks"] and hooks:
                parent = context_of(d.rpartition("/")[0]) if flags["cascadeHooks"] and d else cid
                self.tick += 1
                target = f"{cid}>{where}:{d or '.'}"
                self.out.contexts[target] = Context(target, parent, list(base.prefix), self.tick,
                                                    provable and base.provable, orphan=base.orphan)
                hooked[d] = target
                for f in hooks:
                    for got in self._origins(export_origins(self.model, f, "default"), 0):
                        self._load(framed(f), got, target, f not in unsure and not loose_hooks, f)
            names = [(n, f) for n, f in names if not _AUTOHOOKS.match(n)]
            index = [(n, f) for n, f in names if n.rsplit(".", 1)[0] == "index"]
            # which file is the index is not known when the options leave that open
            for name, f in names if loose else index or names:
                if literal_bool(self._export(f, "autoload") or {}) is False:
                    continue
                under = context_of(d)
                found = self._origins(export_origins(self.model, f, "default"), 0)
                for got in found:
                    if got[0] != "fn":
                        if got[0] == "npm" and got[1] in FASTIFY_PLAIN_PLUGINS:
                            continue
                        why = f"{f}: the export of this autoloaded file cannot be read"
                        self._unresolved(under, why)
                        self._note(f"{why}; its routes are not listed")
                        continue
                    fp = got[3]
                    skip = self._skips_override(got[1], got[2])
                    if fp is not None:
                        sets = fp[0]
                        skip = bool(sets) and all(s is not None and "encapsulate" not in s for s in sets)
                    if skip or not flags["encapsulate"]:
                        later.append((got, under, f))
                        continue
                    prefix = list(base.prefix) + ([outer] if outer else []) + self._file_prefix(
                        f, d, flags["routeParams"], folders)
                    if self._export(f, "prefixOverride") is not None:
                        text = self.text_value(f, self.model.ir[f].function(self.model.ir[f].top),
                                               self._export(f, "prefixOverride"))
                        prefix = [(text, {}) if text is not None else (_DYNAMIC, {"path_dynamic": True})]
                    self.tick += 1
                    target = f"{cid}>{where}:{f}"
                    self.out.contexts[target] = Context(target, under, prefix, self.tick,
                                                        provable and base.provable, orphan=base.orphan)
                    self._load(framed(f), got, target, True, f)
        for got, under, f in later:
            self._load(framed(f), got, under, provable and f not in unsure, f)

    def _filters(self, fr: _Frame, one: dict) -> tuple:
        """(skips(path segments), the deepest folder level or None, may any file be left out, may an
        autohooks file be) of the autoload options that filter. `skips` answers True, False, or None
        when a compiled name would be judged differently."""
        loose = loose_hooks = False
        skips = max_depth = None
        for key in _AUTOLOAD_FILTERS & one.keys():
            value = one[key]
            if value.get("k") in ("name", "member"):
                found = resolve_value(self.model, fr.rel, value, fr.fn)
                value = found[0] if found else value
            if key == "ignorePattern" and (pattern := self._pattern(value)) is not None:
                def skips(parts, pattern=pattern):
                    # a version of the plugin looks at the name or at the path from `dir`
                    unsure = False
                    for i, name in enumerate(parts):
                        stem, dot, ext = name.rpartition(".")
                        names = [name]
                        if i == len(parts) - 1 and dot and ext in ("ts", "mts", "cts"):
                            names.append(stem + "." + ext.replace("t", "j"))
                        hits = {bool(pattern.search(x)) for n in names for x in (n, "/".join([*parts[:i], n]))}
                        if hits == {True}:
                            return True
                        unsure = unsure or len(hits) > 1
                    return None if unsure else False
            elif key == "maxDepth" and value.get("k") == "num" and str(value.get("v")).isdigit():
                max_depth = int(str(value.get("v")))
            elif key == "overwriteHooks":
                loose_hooks = literal_bool(value) is not False
            else:
                loose = loose_hooks = True
        return skips, max_depth, loose, loose_hooks

    @staticmethod
    def _pattern(e: dict):
        """The compiled form of a literal `ignorePattern`, or None."""
        text, flags = e.get("v"), ""
        if e.get("k") == "regex":
            text, _, flags = text[1:].rpartition("/")
        elif e.get("k") != "str":
            return None
        if flags not in ("", "i") or not _PLAIN_REGEX.fullmatch(text) or "[]" in text or "[^]" in text:
            return None
        try:
            return re.compile(text, re.IGNORECASE if flags else 0)
        except re.error:
            return None

    def _file_prefix(self, f, d, route_params, folders) -> list:
        top = self.model.ir[f].function(self.model.ir[f].top)

        def read(name):
            value = self._export(f, name)
            if value is None:
                return None
            text = self.text_value(f, top, value)
            return (text, {}) if text is not None else (_DYNAMIC, {"path_dynamic": True})

        own = read("autoPrefix")
        if own is not None:
            out = [own]
        elif folders is None:
            out = [(_DYNAMIC, {"path_dynamic": True})] if d else []
        elif folders:
            out = [(":" + s[1:] if route_params and s.startswith("_") else s, {}) for s in d.split("/") if s]
        else:
            out = []
        more = read("appendAutoPrefix")
        return out + ([more] if more else [])

    def _load(self, fr: _Frame, got, target, certain, file) -> None:
        if got[0] != "fn":
            self._unresolved(target, f"{file}: an autoloaded plugin cannot be read")
            return
        _, rel, g, _ = got
        self.used.add(target)
        params = [p.name for p in g.params[:1]]
        if params == [None]:
            self._unfollowed(target, f"{rel}:{g.line}: a plugin takes the instance apart, so it is not read")
            return
        homes = fr.homes | {target} if certain else fr.homes - {target}
        self.walk(rel, g, {n: target for n in params}, homes, certain, False, fr.depth + 1, fr.stack, fr.clock)

    # -- routes -----------------------------------------------------------------------------

    def options(self, rel, fn, e, depth=0) -> tuple[dict, bool]:
        """({key: (value, file, function, sure)}, not all read) of a route options expression. A key is
        not `sure` when something that cannot be read follows it and may replace it."""
        if e.get("k") != "obj":
            if e.get("k") == "name":
                # a variable the file keeps to itself and only hands to routes, or one nothing can change
                local = e.get("id") not in export_names(self.model, rel) and self._only_given(rel, e)
                found = resolve_objects(self.model, rel, e, fn) if local or plain_value(self.model, rel, e) else []
                if len(found) == 1 and found[0][1] is not None and found[0][1].get("k") == "obj" \
                        and (local or found[0][0].holder is None
                             or not objuse.changed(self.model, found[0][0].holder)):
                    o, lit = found[0]
                    f = self.model.ir[o.file]
                    return self.options(o.file, fn if o.file == rel else f.function(f.top), lit, depth + 1)
            return {}, True
        out: dict = {}
        unread = False
        for p in e.get("props") or []:
            if p.get("spread") or p.get("key") is None:
                sub, bad = self.options(rel, fn, p.get("value") or {}, depth + 1) \
                    if p.get("spread") and depth < 3 else ({}, True)
                if bad:
                    unread = True
                    out = {k: (*v[:3], False, v[4]) for k, v in out.items()}
                out.update(sub)
            else:
                out[p["key"]] = (p.get("value") or {}, rel, fn, True, id(e))
        return out, unread

    def _only_given(self, rel: str, name: dict) -> bool:
        """Is the options variable `name` only read, spread, or given to a route registration?"""
        sym = name.get("sym")
        if not sym or sym.startswith("npm:"):
            return False
        for g in self.model.ir[rel].functions:
            for n, parent, grand in walk_parents(g.body):
                if n.get("k") != "name" or n.get("sym") != sym or plain_use(self.model, rel, g, n, parent, grand):
                    continue
                callee = (parent or {}).get("callee") or {}
                if not (parent and parent.get("k") == "call" and callee.get("prop") in _PASSTHROUGH
                        and self._holds_instance(rel, g, callee.get("obj") or {})):
                    return False
        return True

    def _holds_instance(self, rel: str, g: FunctionIR, e: dict) -> bool:
        return e.get("sym") in self.instance_syms or self.instance(_Frame(rel, g, {}, frozenset()), e) is not None

    def route(self, fr: _Frame, e, cid: str, prop: str) -> None:
        args, line = e.get("args") or [], e.get("line", 0)
        flags: dict = {}
        handler = None
        if prop == "route":
            if not args:
                return
            opts, unread = self.options(fr.rel, fr.fn, args[0])
            where = opts.get("url") or opts.get("path")
            path = where[0] if where else None
            methods = self._methods(opts.get("method"))
            if methods is None:
                methods, flags = list(VERBS["all"]), {"method_dynamic": True}
        else:
            if len(args) < 2:
                return
            path, methods = args[0], list(VERBS[prop])
            opts, unread = {}, False
            second = args[1]
            if len(args) > 2:
                opts, unread = self.options(fr.rel, fr.fn, second)
                handler = args[2]
            elif second.get("k") == "obj":
                opts, unread = self.options(fr.rel, fr.fn, second)
            elif second.get("k") == "name" and any(
                    o.kind == "obj" for o in origins(self.model, fr.rel, second, fr.fn)):
                opts, unread = self.options(fr.rel, fr.fn, second)
            else:
                handler = second
        h_rel, h_fn = fr.rel, fr.fn
        if handler is None and "handler" in opts:
            handler, h_rel, h_fn = opts["handler"][:3]
        text = None
        if path is not None:
            where = opts.get("url") or opts.get("path")
            p_rel, p_fn = (where[1], where[2]) if prop == "route" and where else (fr.rel, fr.fn)
            text = self.text_value(p_rel, p_fn, path)
        if text is None:
            text, flags = _DYNAMIC, {**flags, "path_dynamic": True}
        ctx = self.out.contexts[cid]
        key = (id(e), cid)
        if key in self.seen_routes:
            return
        self.seen_routes.add(key)
        meta = {"framework": "fastify", "api_surface": True, "handler_fid": None, "router": cid, **flags}
        for _, pf in ctx.prefix:
            meta.update(pf)
        if not ctx.provable:
            meta["prefix_unverified"] = True
        if ctx.orphan:
            meta["router_unresolved"] = True
        schema = opts.get("schema")
        if schema:
            parts, _ = self.options(schema[1], schema[2], schema[0])
            meta["schema"] = [n for n in _SCHEMA_PARTS if n in parts]
        if "constraints" in opts:
            value = opts["constraints"][0]
            meta["constraints"] = ", ".join(
                f"{p.get('key')}={text_of(p.get('value'))}" for p in value.get("props") or []) or text_of(value)
        if "websocket" in opts:
            meta["websocket"] = True
        delays = unread or "onSend" in opts or "onError" in opts
        for name, ok in (("preSerialization", self._serializes_now), ("errorHandler", self._answers_now)):
            if name in opts:
                value, rel, fn = opts[name][:3]
                delays = delays or not ok(_Frame(rel, fn, {}, frozenset()), value)
        hooks = []
        inline = {id(a) for a in args}
        now = fr.clock.stamp()
        for name in PROTECTING:
            if name in opts:
                value, rel, fn, sure, literal = opts[name]
                at, written = now, self.written.get(literal)
                if literal not in inline:  # written elsewhere: read when that object is made
                    at = written[0] if written and written[1:] == (fr.rel, fr.fn.id) else None
                hooks.append(Hook(name, value, rel, fn, value.get("line", line), 0, sure,
                                  self._insts(fr), cid=cid, bare=value.get("k") != "arr", at=at))
        source_file = start = end = None
        extra: list = []
        resolved = resolve_handler(self.model, h_rel, handler, h_fn) if handler else None
        if resolved is not None:
            source_file, f = resolved.file, resolved.fn
            start, end = f.line, f.end_line or f.line
            meta["handler_fid"] = f.id
            reply = f.params[1].name if len(f.params) > 1 else None
            meta["api_surface"] = not (reply and any(
                (c.get("callee") or {}).get("prop") == "view" and is_name(c["callee"].get("obj"), reply)
                for c in iter_calls(f)))
            extra = request_fields(self.model, source_file, f)
        else:
            meta["handler_unresolved"] = True
        route = Route(
            path=join_path_segments(*[p for p, _ in ctx.prefix], text), methods=methods,
            handler_name=text_of(handler) if handler else "?", file=fr.rel, line=line,
            auth_decorators=[text_of(h.expr) for h in hooks], raw_snippet=f"{prop}({text!r}, ...)"[:120],
            source_file=source_file, source_start_line=start, source_end_line=end, extra_param_names=extra,
            meta=meta)
        self.routes.append(route)
        self.out.routes[id(route)] = FastifyRoute(cid, hooks, unread, delays, fr.clock.branch)

    def _methods(self, found) -> list | None:
        if found is None:
            return None
        value, rel, fn, sure = found[:4]
        if value.get("k") == "name":
            r = resolve_value(self.model, rel, value, fn)
            value = r[0] if r else value
        items = value.get("items") or [] if value.get("k") == "arr" else [value]
        if not sure or not items or not all(i.get("k") == "str" for i in items):
            return None
        return [i["v"].upper() for i in items]

    # -- the whole project ------------------------------------------------------------------

    def run(self) -> None:
        model = self.model
        roots = self.find_roots()
        self.roots = {(r, f) for r, f, _ in self.creators.values()}
        for rel, fn in roots:
            if (rel, fn.id) not in self.walked:
                homes = {c for c, (r, f, _) in self.creators.items() if (r, f) == (rel, fn.id)}
                self.walk(rel, fn, {}, homes, clock=self._clock(direct=True))
        self.started()
        if self.out.sites:
            files = [r for r in sorted(model.ir) if not unrun(model, r)]
            for rel in files:
                top = model.ir[rel].function(model.ir[rel].top)
                if top and (rel, top.id) not in self.walked and self.touches(rel, top):
                    self.walk(rel, top, {}, ())
            for rel in files:
                for fn in model.ir[rel].functions:
                    if (rel, fn.id) not in self.walked and self._reaches(rel, fn):
                        self.walk(rel, fn, {}, (), False)
        self.orphans()
        self._note_unused()
        # anything unseen may add an `onSend` hook
        self.out.changes_send = self.out.changes_send or any(c.unresolved for c in self.out.contexts.values())

    def _reaches(self, rel: str, fn: FunctionIR) -> bool:
        fr = _Frame(rel, fn, {p.name: None for p in fn.params if p.name}, frozenset())
        return any((c.get("callee") or {}).get("k") == "member" and c["callee"].get("prop") in _METHODS
                   and self.instance(fr, c["callee"].get("obj")) is not None
                   or any(a.get("k") == "member" and self.instance(fr, a) is not None for a in c.get("args") or [])
                   for c in iter_calls(fn))

    # -- plugins that are started from outside the code -------------------------------------

    def _exported_plugins(self, rel: str) -> list:
        return [got for got in self._origins(export_origins(self.model, rel, "default"), 0) if got[0] == "fn"]

    def _start(self, rel: str, g: FunctionIR, unsure_prefix: bool, flag: bool) -> None:
        cid = f"start>{rel}:{g.line}:{g.id}"
        self.out.contexts[cid] = Context(cid, None, provable=not unsure_prefix)
        self.used.add(cid)
        self.roots.add((rel, g.id))
        if len(g.params) > 1 and g.params[1].name:
            self.root_options[rel, g.id] = g.params[1].name
        first = len(self.routes)
        self.walk(rel, g, {g.params[0].name: cid}, {cid}, clock=self._clock())
        for route in self.routes[first:]:
            if flag:
                route.meta["start_unverified"] = True

    def _cli_files(self) -> list:
        """[(package, plugin file, may the prefix differ)] of the `fastify start` scripts."""
        out = []
        for pkg in self.model.packages:
            scripts = pkg.manifest.get("scripts")
            for script in scripts.values() if isinstance(scripts, dict) else ():
                words = [w.strip("'\"") for w in str(script).split()]
                for i, word in enumerate(words[:-1]):
                    tool = word.rsplit("/", 1)[-1]
                    if words[i + 1] != "start" or not (tool == "fastify" or tool == "cli.js" and "fastify-cli" in word):
                        continue
                    rest, at, unsure, file = words[i + 2:], 0, False, None
                    while at < len(rest) and rest[at] not in ("&&", "||", ";", "|", "--"):
                        flag = rest[at].partition("=")[0]
                        if flag.startswith("-"):
                            unsure = unsure or flag in _CLI_UNSURE
                            at += 2 if flag in _CLI_VALUED and "=" not in rest[at] else 1
                            continue
                        file = file or rest[at]
                        at += 1
                    if file is None:
                        continue
                    path = posixpath.normpath(posixpath.join(pkg.rel, file))
                    rel = next((path + x for x in ("", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts")
                                if path + x in self.model.ir), None)
                    if rel is not None:
                        out.append((pkg, rel, unsure))
        return out

    def _plugin_package(self, rel: str) -> bool:
        """May a plugin of this file be a Fastify one?"""
        pkg = package_of(self.model, rel)
        deps = pkg.deps if pkg else set()
        own = any(i.spec.startswith(("fastify", "@fastify/")) for i in self.model.ir[rel].imports)
        return own or bool(deps & {"fastify", "fastify-plugin"}) and not deps & {"express", "koa", "hono"}

    def started(self) -> None:
        """Walk the plugins a server is started with: those `fastify start` names, else the exported
        ones that register plugins and that nothing registers."""
        started = []
        for pkg, rel, unsure in self._cli_files():
            started.append(pkg)
            for got in self._exported_plugins(rel):
                _, at, g, _ = got
                if g.params and g.params[0].name and f"start>{at}:{g.line}:{g.id}" not in self.out.contexts:
                    self._start(at, g, unsure, False)
        found, targets = [], set()
        for rel in sorted(self.model.ir):
            if unrun(self.model, rel) or package_of(self.model, rel) in started or not self._plugin_package(rel):
                continue
            for _, at, g, fp in self._exported_plugins(rel):
                name = g.params[0].name if g.params else None
                calls = [c for c in iter_calls(g) if name and (c.get("callee") or {}).get("prop") == "register"
                         and is_name(c["callee"].get("obj"), name) and c.get("args")]
                if fp is not None or not calls:
                    continue
                autoload = False
                for c in calls:
                    for got in self.plugins(at, g, c["args"][0]):
                        if got[0] == "fn":
                            targets.add((got[1], got[2].id))
                        autoload = autoload or got == ("npm", "@fastify/autoload")
                found.append((not autoload, at, g.line, g))
        for _, rel, _, g in sorted(found, key=lambda x: x[:3]):
            if (rel, g.id) not in self.walked and (rel, g.id) not in targets:
                self._start(rel, g, False, True)

    def orphans(self) -> None:
        """List the routes of plugins that no `register` reached."""
        model = self.model
        for rel in sorted(model.ir):
            if unrun(model, rel):
                continue
            pkg = package_of(model, rel)
            deps = pkg.deps if pkg else set()
            imports = {i.spec for i in model.ir[rel].imports}
            own = any(s.startswith(("fastify", "@fastify/")) for s in imports)
            if not own and (not deps & {"fastify", "fastify-plugin"} or deps & {"express", "koa", "hono"}):
                if deps & {"fastify", "fastify-plugin"}:  # it may be a plugin, or another framework's
                    for fn in model.ir[rel].functions:
                        if (rel, fn.id) not in self.walked and self._shaped(fn):
                            self._note(f"{rel}:{fn.line}: a function registers routes on its parameter and no "
                                       f"register() of it was found; its routes are not listed for Fastify")
                continue
            for fn in model.ir[rel].functions:
                if (rel, fn.id) in self.walked:
                    continue
                if not self._shaped(fn):
                    self._note_class(rel, fn)
                    continue
                cid = f"orphan>{rel}:{fn.line}:{fn.id}"
                self.out.contexts[cid] = Context(cid, None, provable=True, orphan=True)
                self.used.add(cid)
                self.walk(rel, fn, {fn.params[0].name: cid}, {cid})

    def _note_class(self, rel: str, fn: FunctionIR) -> None:
        """A plugin no `register` reached that gives its instance to a class that adds routes."""
        name = fn.params[0].name if fn.params else None
        for c in iter_calls(fn) if name else ():
            if c.get("k") != "new" or not any(is_name(a, name) for a in c.get("args") or []):
                continue
            found = origins(self.model, rel, c.get("callee") or {}, fn)
            hit = classes.find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
            if hit and any(m is not None and self.touches(hit[0], m)
                           for m in map(self.model.ir[hit[0]].function, hit[1].methods)):
                self._note(f"{rel}:{c.get('line', 0)}: a class registers routes for a plugin that no register() "
                           f"reaches; its routes are not listed")

    def _shaped(self, fn: FunctionIR) -> bool:
        """Does `fn` register routes on its first parameter?"""
        name = fn.params[0].name if fn.params else None
        if not name:
            return False
        for c in iter_calls(fn):
            callee, args = c.get("callee") or {}, c.get("args") or []
            base = callee.get("obj") or {}
            while base.get("k") == "call":
                base = (base.get("callee") or {}).get("obj") or {}
            if callee.get("k") != "member" or not is_name(base, name):
                continue
            prop = callee.get("prop")
            if prop in VERBS and len(args) >= 2 and args[0].get("k") == "str" \
                    and args[0].get("v", "").startswith(("/", "*")):
                return True
            if prop == "route" and args and args[0].get("k") == "obj" and {"method", "handler"} <= {
                    p.get("key") for p in args[0].get("props") or []}:
                return True
        return False

    def _note_unused(self) -> None:
        unused = sorted((rel, o.line) for c, (rel, _, o) in self.creators.items() if c not in self.used)
        if unused:
            for rel, line in unused:
                if not unrun(self.model, rel):
                    route_gap(self.model, rel, line, "no routes were found on the Fastify instance created here; "
                                                     "any routes registered on it are not listed")
            rel, line = unused[0]
            many = "s" if len(unused) > 1 else ""
            self._note(f"no routes were found on {len(unused)} Fastify instance{many} that the code creates "
                       f"(for example {rel}:{line}); any routes registered there were not checked")


def discover(model) -> tuple[list[Route], FastifyContext]:
    """(routes, the encapsulation contexts with their hooks and decorators)."""
    walker = _Walker(model)
    walker.run()
    return walker.routes, walker.out
