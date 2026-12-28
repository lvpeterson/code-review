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
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from checks.jsengine import auth, objuse, once
from checks.jsengine.auth_tables import (FASTIFY_AUTH_PLUGINS, FASTIFY_PLAIN_PLUGINS, FASTIFY_SEND_CHANGERS)
from checks.jsengine.bindings import export_names, export_origins, origins, resolve_function, resolve_objects, \
    resolve_value
from checks.jsengine.common import request_fields, text_of, unrun
from checks.jsengine.exprs import is_name, literal_bool, nodes, unwrap_await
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
_AUTOLOAD_KEYS = {"dir", "options", "routeParams", "dirNameRoutePrefix", "autoHooks", "cascadeHooks",
                  "encapsulate", "maxDepth"}
_MAX_DEPTH = 24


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


@dataclass
class Decorator:
    expr: dict | None
    file: str
    fn: FunctionIR
    provable: bool
    inst: dict
    line: int = 0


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


@dataclass
class FastifyContext:
    contexts: dict = field(default_factory=dict)
    routes: dict = field(default_factory=dict)  # id(Route) -> FastifyRoute
    decorators: dict = field(default_factory=dict)  # name (None: not readable) -> [(context id, Decorator)]
    sites: dict = field(default_factory=dict)  # id(creation call) -> context id
    changes_send: bool = False  # an `onSend` hook or a package that adds one


@dataclass
class _Frame:
    rel: str
    fn: FunctionIR
    env: dict  # name -> context id, or None for a name that is something else
    homes: frozenset  # contexts whose own code this walk is in
    late: bool = False
    depth: int = 0
    stack: tuple = ()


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
        elif k == "call":
            if id(e) in self.out.sites:
                return self.out.sites[id(e)]
            callee = e.get("callee") or {}
            if callee.get("k") == "member" and callee.get("prop") in _PASSTHROUGH:
                got = self.instance(fr, callee.get("obj"))
                if got is not None:
                    return got
        elif k not in ("member", "cond", "bin"):
            return None
        if not self.out.sites:
            return None
        found = origins(self.model, fr.rel, e, fr.fn)
        ids = {self.out.sites.get(id(o.site)) for o in found if o.kind == "call" and o.key in ROOT_KEYS} - {None}
        if len(ids) < 2:
            return ids.pop() if ids else self._assigned_member(fr, e)
        # one of several instances: its routes are listed, and nothing around them is known
        cid = "one-of>" + ",".join(sorted(ids))
        if cid not in self.out.contexts:
            self.out.contexts[cid] = Context(cid, None, orphan=True)
            self.used |= ids
        return cid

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

    def walk(self, rel, fn, env, homes, certain=True, late=False, depth=0, stack=()) -> None:
        if depth > _MAX_DEPTH or (rel, fn.id) in stack:
            for cid in homes:
                self._unresolved(cid, f"{rel}:{fn.line}: the plugins call each other too deeply to follow")
            return
        self.walked.add((rel, fn.id))
        env = dict(env)
        for n in nodes(fn.body):  # a local of the same name is not the instance
            if n.get("k") == "var" and n.get("name") in env:
                env.pop(n["name"])
        fr = _Frame(rel, fn, env, frozenset(homes), late, depth, stack + ((rel, fn.id),))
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
                    if s.get("name") and (cid is not None or s["name"] in fr.env):
                        fr.env[s["name"]] = cid
                    made = self.out.sites.get(id(unwrap_await(init)[0]))
                    if made is not None and certain is not True:
                        certain = frozenset(certain or ()) | {made}
            elif k == "assign":
                self.assign(fr, s, certain)
            elif k in ("return", "throw"):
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
                for part in parts:
                    self.body(fr, part, False)
                if any(n.get("k") in ("return", "throw") for n in nodes(parts)):
                    certain = False
        return certain

    def assign(self, fr: _Frame, s, certain: bool) -> None:
        target, value = s.get("target") or {}, s.get("value")
        self.expr(fr, value, certain)
        if target.get("k") == "name":
            cid = self.instance(fr, value) if (value or {}).get("k") != "func" else None
            if cid is not None or target.get("id") in fr.env:
                fr.env[target.get("id")] = cid
        elif target.get("k") == "member":
            cid = self.instance(fr, target.get("obj"))
            if cid is not None:  # `app.authenticate = ..` replaces or adds a decorator
                self.out.decorators.setdefault(target.get("prop"), []).append(
                    (cid, Decorator(value, fr.rel, fr.fn, False, self._insts(fr), s.get("line", 0))))

    def expr(self, fr: _Frame, e, certain: bool) -> None:
        if isinstance(e, list):
            for x in e:
                self.expr(fr, x, certain)
            return
        if not isinstance(e, dict):
            return
        k = e.get("k")
        if k in ("call", "new"):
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

    def _insts(self, fr: _Frame) -> dict:
        return {k: v for k, v in fr.env.items() if v is not None}

    def _inline(self, fr: _Frame, e, certain: bool, params: dict | None = None) -> None:
        """Walk a function literal written where it is used."""
        g = self.model.ir[fr.rel].function(e.get("ref"))
        if g is None:
            return
        env = dict(fr.env)
        env.update({p.name: None for p in g.params if p.name})
        env.update(params or {})
        self.walk(fr.rel, g, env, fr.homes, certain, fr.late, fr.depth + 1, fr.stack)

    def call(self, fr: _Frame, e, certain: bool) -> None:
        callee, args = e.get("callee") or {}, e.get("args") or []
        prop = None
        if callee.get("k") == "member":
            self.expr(fr, callee.get("obj"), certain)
            prop = callee.get("prop")
        elif callee.get("k") not in ("name", "func"):
            self.expr(fr, callee, certain)
        if prop in _METHODS:
            cid = self.instance(fr, callee.get("obj"))
            if cid is not None:
                self.instance_call(fr, e, cid, prop, certain)
                return
        if callee.get("k") == "func":
            self._inline(fr, callee, certain)
        given = []
        for i, a in enumerate(args):
            if a.get("k") in ("name", "member", "call", "await"):
                cid = self.instance(fr, a)
                if cid is not None:
                    given.append((i, cid))
        held = []
        for a in args:
            items = [p.get("value") for p in a.get("props") or []] if a.get("k") == "obj" else \
                a.get("items") or [] if a.get("k") == "arr" else []
            held += [c for c in (self.instance(fr, x) for x in items if (x or {}).get("k") == "name") if c]
        if given or held:
            self.handed(fr, e, given, held, certain)
        else:
            self.helper(fr, e, certain)
        for a in args:
            if a.get("k") == "func":
                g = self.model.ir[fr.rel].function(a.get("ref"))
                if g is not None and self.touches(fr.rel, g):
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

    def _enter(self, fr: _Frame, rel: str, g: FunctionIR, params: dict, certain: bool) -> None:
        env = dict(fr.env) if self._nested(fr, rel, g) else {}
        env.update({p.name: None for p in g.params if p.name})
        env.update(params)
        homes = fr.homes
        for cid, held in self.holders.items():  # a method of the one object that holds the instance
            if held == (rel, g.class_) and _sure(certain, cid) and not once.shared(self.model, self.creators[cid][2]):
                homes = homes | {cid}
        self.walk(rel, g, env, homes, certain, fr.late, fr.depth + 1, fr.stack)

    def helper(self, fr: _Frame, e, certain: bool) -> None:
        """A first-party function that reaches the instance through a closure."""
        callee = e.get("callee") or {}
        if callee.get("k") not in ("name", "member"):
            return
        hit = resolve_function(self.model, fr.rel, callee, fr.fn)
        if hit is None or (hit[0], hit[1].id) in self.roots or not self.touches(*hit):
            return
        self._enter(fr, hit[0], hit[1], {}, certain)

    def handed(self, fr: _Frame, e, given: list, held: list, certain: bool) -> None:
        """A call that is given the instance."""
        callee = e.get("callee") or {}
        base = callee
        while base.get("k") == "member":
            base = base.get("obj") or {}
        if base.get("id") == "console":
            return
        hit = None if held or callee.get("k") not in ("name", "member") \
            else resolve_function(self.model, fr.rel, callee, fr.fn)
        if hit is not None:
            rel, g = hit
            params = {}
            for i, cid in given:
                if i < len(g.params) and g.params[i].name:
                    params[g.params[i].name] = cid
                else:
                    self._unresolved(cid, f"{fr.rel}:{e.get('line', 0)}: the instance is taken apart by "
                                          f"{text_of(callee)}")
            self._enter(fr, rel, g, params, certain)
            return
        for cid in [c for _, c in given] + held:
            self._unresolved(cid, f"{fr.rel}:{e.get('line', 0)}: the instance is passed to {text_of(callee)}, "
                                  f"which is not read")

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
            if name == "onSend":
                self.out.changes_send = True
            if name == "onRoute":
                self._on_route(fr, cid, hook, line)
                return
            self.out.contexts[cid].hooks.append(Hook(name, hook, fr.rel, fr.fn, line, order, provable,
                                                     self._insts(fr), cid=cid))
        elif prop in VERBS or prop == "route":
            self.used.add(cid)
            self.route(fr, e, cid, prop)
        elif prop == "decorate" and args:
            provable, _ = self._position(fr, cid, certain)
            name = args[0].get("v") if args[0].get("k") == "str" else None
            self.out.decorators.setdefault(name, []).append(
                (cid, Decorator(args[1] if len(args) > 1 else None, fr.rel, fr.fn, provable, self._insts(fr), line)))
        elif prop in ("after", "ready"):
            for a in args:
                if a.get("k") == "func":
                    self._inline(fr, a, certain if prop == "after" else False)

    def _on_route(self, fr: _Frame, cid: str, hook: dict, line: int) -> None:
        """An `onRoute` hook may rewrite the hooks of the routes it is told about."""
        hit = resolve_function(self.model, fr.rel, hook, fr.fn)
        keys = set(PROTECTING)
        if hit is None or any(n.get("prop") in keys or n.get("key") in keys or n.get("k") == "str" and n.get("v") in keys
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
            if imp is not None and imp.resolved in self.model.ir:
                return self._origins(export_origins(self.model, imp.resolved, "default"), depth)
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
        sets = option_sets(self.model, fr.rel, args[1], fr.fn)
        return None if not sets or any(s is None or "__unreadable__" in s for s in sets) else sets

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
        found = self.plugins(fr.rel, fr.fn, args[0])
        provable, order = self._position(fr, cid, certain if len(found) == 1 else False)
        opts = self._options(fr, args)
        for got in found:
            if got[0] == "npm":
                self.package(fr, got[1], opts, cid, provable, order, line, e)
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
            params = [p.name for p in g.params[:1]]
            if params == [None]:
                self._unresolved(cid, f"{rel}:{g.line}: a plugin takes the instance apart, so it is not read")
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
            env.update({p.name: None for p in g.params if p.name})
            env.update({n: target for n in params})
            self.walk(rel, g, env, homes, provable if same else True, late, fr.depth + 1, fr.stack)

    def package(self, fr: _Frame, spec: str, opts, cid, provable, order, line, e) -> None:
        ctx = self.out.contexts[cid]
        if spec == "@fastify/autoload":
            self.autoload(fr, e, cid, provable, order, line)
            return
        if spec in FASTIFY_SEND_CHANGERS:
            self.out.changes_send = True
        if spec == "@fastify/static":
            self._note(f"static files served by @fastify/static are not listed (for example {fr.rel}:{line})")
        if spec in FASTIFY_AUTH_PLUGINS:
            reg = Registration(spec, opts, fr.rel, fr.fn, line, order, provable)
            ctx.plugins.setdefault(spec, []).append(reg)
            if spec == "@fastify/bearer-auth":
                flags = [s.get("addHook") for s in opts or []]
                if opts is None or not all(x is not None and literal_bool(x) is False for x in flags):
                    ctx.hooks.append(Hook("onRequest", e, fr.rel, fr.fn, line, order, provable, bearer=reg,
                                          cid=cid))
            return
        if spec not in FASTIFY_PLAIN_PLUGINS:
            why = f"{fr.rel}:{line}: {spec} is registered; it may add hooks or routes"
            self._unresolved(cid, why)
            self._note(f"{why} that are not listed")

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
        outer = None
        if "options" in one:
            sub = option_sets(self.model, fr.rel, one["options"], fr.fn)
            outer = self._prefix(fr, None if not sub or None in sub else sub)
        if extra or None in flags.values():
            self._unresolved(cid, f"{where}: @fastify/autoload options cannot be read "
                                  f"({', '.join(extra) or 'a flag'})")
        by_dir: dict = {}
        for f in files:
            d, _, name = f[len(folder) + 1 if folder else 0:].rpartition("/")
            by_dir.setdefault(d, []).append((name, f))
        base = self.out.contexts[cid]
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
                        self._load(fr, got, target, True, f)
            names = [(n, f) for n, f in names if not _AUTOHOOKS.match(n)]
            index = [(n, f) for n, f in names if n.rsplit(".", 1)[0] == "index"]
            for name, f in index or names:
                if literal_bool(self._export(f, "autoload") or {}) is False:
                    continue
                under = context_of(d)
                for got in self._origins(export_origins(self.model, f, "default"), 0):
                    if got[0] != "fn":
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
                    self._load(fr, got, target, True, f)
        for got, under, f in later:
            self._load(fr, got, under, provable, f)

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
            self._unresolved(target, f"{rel}:{g.line}: a plugin takes the instance apart, so it is not read")
            return
        homes = fr.homes | {target} if certain else fr.homes - {target}
        self.walk(rel, g, {n: target for n in params}, homes, certain, False, fr.depth + 1, fr.stack)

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
                    out = {k: (*v[:3], False) for k, v in out.items()}
                out.update(sub)
            else:
                out[p["key"]] = (p.get("value") or {}, rel, fn, True)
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
            handler, h_rel, h_fn, _ = opts["handler"]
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
        if "onSend" in opts:
            self.out.changes_send = True
        hooks = []
        for name in PROTECTING:
            if name in opts:
                value, rel, fn, sure = opts[name]
                hooks.append(Hook(name, value, rel, fn, value.get("line", line), 0, sure,
                                  self._insts(fr), cid=cid))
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
        self.out.routes[id(route)] = FastifyRoute(cid, hooks, unread)

    def _methods(self, found) -> list | None:
        if found is None:
            return None
        value, rel, fn, sure = found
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
                self.walk(rel, fn, {}, homes)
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
                   and self.instance(fr, c["callee"].get("obj")) is not None for c in iter_calls(fn))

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
                continue
            for fn in model.ir[rel].functions:
                if (rel, fn.id) in self.walked or not self._shaped(fn):
                    continue
                cid = f"orphan>{rel}:{fn.line}:{fn.id}"
                self.out.contexts[cid] = Context(cid, None, provable=True, orphan=True)
                self.used.add(cid)
                self.walk(rel, fn, {fn.params[0].name: cid}, {cid})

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
            rel, line = unused[0]
            many = "s" if len(unused) > 1 else ""
            self._note(f"no routes were found on {len(unused)} Fastify instance{many} that the code creates "
                       f"(for example {rel}:{line}); any routes registered there were not checked")


def discover(model) -> tuple[list[Route], FastifyContext]:
    """(routes, the encapsulation contexts with their hooks and decorators)."""
    walker = _Walker(model)
    walker.run()
    return walker.routes, walker.out
