"""Express error handlers that may let a refused request go on, found from the handlers themselves.

Every project function Express would run as an error handler is judged; then every mention of a harmful
one has to be where it is added to the app, in sight. Otherwise it may be added anywhere."""
from __future__ import annotations

import re

from checks.jsengine import classes
from checks.jsengine.bindings import origins
from checks.jsengine.common import unrun
from checks.jsengine.exprs import hidden_writes, is_test_file
from checks.jsengine.exprs import nodes as _nodes
from checks.jsengine.ir import FunctionIR, ParamIR
from checks.jsengine.routes_express import EXPRESS, _Ctx, _identity, _param_args, _router_origins

_ARRAY = {"reduce", "reduceRight", "map", "forEach", "filter", "sort", "some", "every", "find", "findIndex",
          "findLast", "flatMap", "from"}
_REQUEST = {"headers", "body", "params", "query", "method", "url", "originalUrl", "user", "session", "cookies",
            "path", "ip", "get", "header"}
# what a response has: Node's and Express's
_RESPONSE = set(
    "status send json jsonp end write writeHead setHeader getHeader getHeaders removeHeader hasHeader set get "
    "header append type contentType format attachment download sendFile sendfile sendStatus redirect render "
    "location links vary cookie clearCookie locals headersSent statusCode statusMessage on once emit pipe "
    "addListener prependListener removeListener off flushHeaders writeContinue req app socket connection "
    "destroy cork uncork finished writableEnded writableFinished setTimeout".split())


# packages that hand on what they are given: helpers for lists and objects, and containers
_HANDS_ON = re.compile(
    r"npm:(node:)?(lodash|lodash-es|underscore|ramda|async|neo-async|extend|extend-shallow|xtend|merge|deepmerge|defu|"
    r"merge-descriptors|utils-merge|object-assign|just-extend|typedi|awilix|inversify|tsyringe|bottlejs|injection-js)"
    r"([./#]|$)")
_EACH = _ARRAY | {"each", "eachRight", "forEachRight", "forOwn", "forIn", "eachSeries", "eachLimit", "times",
                  "mergeWith", "assignWith", "extendWith"}
_FETCH = {"get", "resolve", "take", "make", "lookup", "fetch", "cradle"}
_NODE_SERVER = re.compile(r"npm:(node:)?(http|https|http2|spdy)#")
_NO_CODE = re.compile(r"\.(json|css|scss|svg|png|node|graphql|html)$")


def arity(f: FunctionIR) -> int:
    """JavaScript's `length`: the parameters before the first one with a default or a rest."""
    return next((i for i, p in enumerate(f.params) if p.rest or (p.pattern or {}).get("k") == "assignx"),
                len(f.params))


def _from_package(o) -> bool:
    while o is not None:
        if o.key.startswith("npm:"):
            return True
        o = o.base
    return False


def _root(o):
    while o.base is not None:
        o = o.base
    return o


def _stand_in(line: int, key) -> FunctionIR:
    """A function of which nothing is known: 4 nameless parameters, so it may do anything."""
    return FunctionIR(id=f"<unread>@{line}:{key}", line=line, params=[ParamIR() for _ in range(4)])


def _kids(n: dict):
    for k, v in n.items():
        if isinstance(v, dict):
            yield k, v
        elif isinstance(v, list):
            for x in v:
                if isinstance(x, dict):
                    if "k" in x:
                        yield k, x
                    else:  # a property or a case: its expressions are the node's
                        for kk, y in _kids(x):
                            yield f"{k}.{kk}", y


class _Project:
    """Every expression of the project's code, with the nodes above it."""

    def __init__(self, model, events):
        self.model = model
        self.events = [ev for evs in events.values() for ev in evs]
        self.rels = [r for r in sorted(model.ir) if not unrun(model, r, is_test_file)]
        self.nodes: list = []  # (rel, function, node, [(parent, key)] from the nearest)
        self.outer: dict = {}  # (rel, function id) -> the function it is written in
        self.made: dict = {}  # class name -> how often `new` makes one
        self.loops: set = set()  # (rel, name) of the variables of loops
        self._mentions: dict | None = None
        for rel in self.rels:
            for g in model.ir[rel].functions:
                todo = [(n, ()) for n in g.body] + [(p.pattern, ()) for p in g.params if p.pattern]
                while todo:
                    n, up = todo.pop()
                    self.nodes.append((rel, g, n, up))
                    if n.get("k") == "func":
                        self.outer[rel, n.get("ref")] = g
                    elif n.get("k") == "new":
                        c = n.get("callee") or {}
                        cls = c.get("id") or c.get("prop")
                        self.made[cls] = self.made.get(cls, 0) + 1
                    elif n.get("k") == "var" and up and up[0][0].get("k") == "loop":
                        self.loops.update((rel, x) for x in (n.get("name"), *(
                            y.get("id") for y in _nodes(n.get("pattern") or {}) if y.get("k") == "name")) if x)
                    todo += [(c, ((n, k), *up)) for k, c in _kids(n)]
        self._found: dict = {}
        self.in_file: dict = {rel: [] for rel in self.rels}
        for rel, g, n, up in self.nodes:
            self.in_file[rel].append((g, n, up))
        self.loads = _computed_loads(self)
        self._origins: dict = {}
        self.where = {id(n): (rel, g) for rel, g, n, _ in self.nodes}
        # the functions that add something to a router, or hold one that does
        self.adders: set = set()
        sites = {id(ev.site) for ev in self.events if ev.site}
        for rel, g, n, _ in self.nodes:
            if n.get("k") == "call" and (id(n) in sites or (n.get("callee") or {}).get("prop") in ("use", "all")):
                while g is not None and (rel, g.id) not in self.adders:
                    self.adders.add((rel, g.id))
                    g = self.outer.get((rel, g.id))
        self.own_param = any(f.name == "param" for rel in self.rels for f in model.ir[rel].functions)
        self.param_replaced = any(
            n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("prop") == "param"
            for _, _, n, _ in self.nodes)
        self._fetched: set | None = None
        # the names of properties that a pattern does not just put in a variable: `const { users: { ...all } } = ..`
        patterns = [n["pattern"] for _, _, n, _ in self.nodes if n.get("k") == "var" and n.get("pattern")]
        patterns += [q.pattern for rel in self.rels for f in model.ir[rel].functions for q in f.params if q.pattern]
        self.taken_apart = {x.get("key") for y in patterns for x in _nodes(y)
                            if x.get("key") and (x.get("value") or {}).get("k") != "name"}

    def origins(self, n, rel=None, g=None) -> list:
        """The origins of the node `n`, looked up where it is written."""
        if id(n) not in self._origins:
            rel, g = self.where.get(id(n), (rel, g))
            self._origins[id(n)] = origins(self.model, rel, n, g) if rel is not None and g is not None else []
        return self._origins[id(n)]

    def fetched(self) -> set:
        """The packages that `use` or a route is given something out of: `app.use(container.get('x'))`."""
        if self._fetched is None:
            self._fetched = set()
            for ev in self.events:
                for n in (x for a in ev.args for x in _nodes(a) if x.get("k") == "member" and x.get("prop") in _FETCH):
                    self._fetched |= {_spec(o) for o in self.origins(n.get("obj") or {}, ev.file, ev.fn)
                                      if _from_package(o)}
        return self._fetched

    def mentions(self, key) -> list:
        """[(rel, function, node, parents)] where the function `key` is named or written."""
        if self._mentions is None:
            self._mentions = {}
            for r, g, n, up in self.nodes:
                if n.get("k") in ("name", "member", "func") or _is_load(n):
                    for hit in self.funcs(r, g, n):
                        self._mentions.setdefault(hit, []).append((r, g, n, up))
        return self._mentions.get(key, [])

    def funcs(self, rel, g, n) -> list:
        """[(rel, id)] of the project functions that name, member or function `n` stands for."""
        if n.get("k") == "func":
            return [(rel, n.get("ref"))]
        if id(n) not in self._found:
            self._found[id(n)] = [(o.file, o.key) for o in origins(self.model, rel, n, g)
                                  if o.kind == "func" and o.file in self.model.ir]
        return self._found[id(n)]


def _spec(o) -> str:
    return _root(o).key.partition("#")[0]


def _unbound(e: dict) -> dict:
    """`x` for `x.bind(..)`."""
    c = e.get("callee") or {}
    return _unbound(c.get("obj") or {}) if e.get("k") == "call" and c.get("prop") == "bind" else e


def _given(e: dict):
    """The expressions that argument `e` itself adds: itself, or the items of a list written there."""
    if e.get("k") == "arr":
        for i in e.get("items") or []:
            yield from _given(i)
    else:
        yield _unbound(e)


def _sure_receiver(p: _Project, events, ev) -> bool:
    """Is what `ev` is called on surely the router of the event?"""
    obj = ((ev.site or {}).get("callee") or {}).get("obj") or {}
    while obj.get("k") == "call":  # `app.use(a).use(b)`, `router.route('/x').all(f)`
        c = obj.get("callee") or {}
        if c.get("prop") not in ("use", "route", "get", "post", "put", "patch", "delete", "all"):
            return c.get("k") == "name"  # `express().use(..)`
        obj = c.get("obj") or {}
    if obj.get("k") == "member" and _is_this(obj.get("obj") or {}):
        cls = ev.fn.class_
        return bool(cls) and p.made.get(cls, 0) <= 1
    root = obj
    while root.get("k") == "member":  # `server.app.use(..)`
        root = root.get("obj") or {}
    if root.get("k") != "name":
        return False
    name = root.get("id")
    fn = ev.fn
    while fn is not None:
        if any(x.name == name or any(n.get("k") == "name" and n.get("id") == name for n in _nodes(x.pattern or {}))
               for x in fn.params):
            return obj is root and any(x.name == name for x in fn.params) \
                and _each_call_made_its_own(p, events, ev, fn, name)
        if any(n.get("k") == "var" and n.get("name") == name for n in _own(fn)):
            break
        fn = p.outer.get((ev.fn_file, fn.id))
    return (ev.fn_file, name) not in p.loops  # a loop variable holds one after the other


def _own(fn):
    todo = list(fn.body)
    while todo:
        n = todo.pop()
        yield n
        todo += [c for _, c in _kids(n)]


def _each_call_made_its_own(p: _Project, events, ev, fn, name) -> bool:
    model, rel = p.model, ev.fn_file
    index = next(i for i, x in enumerate(fn.params) if x.name == name)
    routers = {u.router for evs in events.values() for u in evs if u.site is ev.site}
    ctx = _Ctx(model, EXPRESS)
    calls = 0
    for r, g, n, up in p.mentions((rel, fn.id)):
        if n.get("k") == "func" and up and up[0][0].get("k") == "var" or _binds(up) or _is_export(up):
            continue
        parent, key = up[0] if up else ({}, "")
        args = parent.get("args") or []
        if key != "callee" or len(args) <= index:
            return False
        got = [_identity(ctx, o) for o in _router_origins(ctx, r, args[index], g)[0]]
        if len(got) != 1 or got[0] not in routers:
            return False
        calls += 1
    return calls > 0


def _binds(up) -> bool:
    """Is the node a name that is given a value, not one that hands it on: `const {a} = ..`?"""
    return any(key == "pattern" and parent.get("k") == "var" or key == "target" and parent.get("k") in ("assign", "assignx")
               for parent, key in up)


def _is_export(up) -> bool:
    """Is the node only what a module hands out: `module.exports = x`, `exports.x = x`, `{x}` there?"""
    for parent, key in up:
        if parent.get("k") in ("assign", "assignx") and key == "value":
            t = parent.get("target") or {}
            while t.get("k") == "member":
                if (t.get("obj") or {}).get("id") == "module" and t.get("prop") == "exports":
                    return True
                t = t.get("obj") or {}
            return t.get("id") == "exports"
        if parent.get("k") != "obj":
            return False
    return False


def _kept_object(p: _Project, rel, up) -> bool:
    """Is the function a property of an object literal of which only named properties are used:
    `const users = { load(req, res, next, id) {..} }`, then `users.load`?"""
    if len(up) < 2 or up[0][0].get("k") != "obj" or up[1][0].get("k") != "var" or not up[1][0].get("name"):
        return False
    name = up[1][0]["name"]
    for g, n, above in p.in_file[rel]:
        if _is_this(n) and not _by_name(above):
            return False
        if n.get("k") == "name" and n.get("id") == name and not _by_name(above) and not _whole_export(above):
            return False
        if n.get("k") == "var" and n.get("name") == name and n is not up[1][0]:
            return False
    whole = any(n.get("k") == "name" and n.get("id") == name and not _by_name(above) for _, n, above in p.in_file[rel])
    names = {e.name for e in p.model.ir[rel].exports if name in (e.name, e.local)}
    if names - {name, "default"} or (whole or "default" in names) and not _imported_by_name(p, rel):
        return False
    # `export const users = {..}`: the files that import it use it the same way, not `const {users: {...all}} = ..`
    if name in names and name in p.taken_apart:
        return False
    return name not in names or not any(
        x.get("imported") == name and x.get("local") != name for r in p.rels for i in p.model.ir[r].imports
        for x in i.names) and not any(
        n.get("k") == "name" and n.get("id") == name and not _by_name(above) and not _binds(above)
        or n.get("k") == "member" and n.get("prop") == name and not _by_name(above) for _, _, n, above in p.nodes)


def _imported_by_name(p: _Project, rel) -> bool:
    """Is all that the project does with what the file `rel` exports to read named properties of it?"""
    used = False
    for r in p.rels:
        ir = p.model.ir[r]
        specs = {i.spec for i in ir.imports if i.resolved == rel}
        if not specs:
            continue
        used = True
        found = [x for i in ir.imports if i.resolved == rel for x in i.names or [{}]]  # {}: used where it is loaded
        if any(x.get("imported") not in ("default", "*") for x in found):
            return False
        local = {x.get("local") for x in found}
        if any(e.local in local or e.name in local or (e.sym or "").startswith(f"{rel}#") for e in ir.exports):
            return False
        for _, n, up in p.in_file[r]:
            if _is_load(n) and n.get("args") and n["args"][0].get("v") in specs:
                if not (up and up[0][0].get("k") == "var" and up[0][0].get("name")):
                    return False
            elif n.get("k") == "name" and n.get("id") in local and not (_by_name(up) and up[0][0]["prop"] != "default"):
                return False
    return used


def _whole_export(up) -> bool:
    """`module.exports = x`, or `export default x`, which is read as the bare expression `x`"""
    if len(up) == 1 and up[0][0].get("k") == "expr":
        return True
    t = (up[0][0].get("target") or {}) if up and up[0][1] == "value" else {}
    return t.get("prop") == "exports" and (t.get("obj") or {}).get("id") == "module"


def _placed(p: _Project, events, wanted: set) -> dict:
    """{id of the node: event} of those of the nodes `wanted` that a `use`, mount or route call is given,
    on a router in sight."""
    out: dict = {}
    for evs in events.values():
        for ev in evs:
            here = [id(n) for a in ev.args for n in _given(a) if id(n) in wanted and id(n) not in out]
            if here and _sure_receiver(p, events, ev):
                out.update((i, ev) for i in here)
    return out


def _body_stops(model, rel: str, f: FunctionIR, put_on_res: set) -> bool:
    """Whatever calls `f`, it cannot go on: the 4th parameter is only read and the 3rd is no response."""
    res, nxt = f.params[2].name, f.params[3].name
    if nxt is None or res is None or hidden_writes(model, rel):
        return False
    todo = [(n, {}, "") for n in f.body]
    ir = model.ir[rel]
    while todo:
        n, parent, key = todo.pop()
        k = n.get("k")
        if k == "func":
            g = ir.function(n.get("ref"))
            todo += [(x, {}, "") for x in (g.body if g else [])]
        elif k == "unknown" or k == "name" and n.get("id") == "arguments":
            return False
        elif k == "name" and n.get("id") == nxt:
            read = parent.get("k") == "unary" or parent.get("k") == "bin" and parent.get("op") not in (
                "&&", "||", "??", ",") or parent.get("k") == "member" and key == "obj" \
                and parent.get("prop") not in (None, "call", "apply", "bind")
            if not read:
                return False
        elif k == "name" and n.get("id") == res:
            prop = parent.get("prop") if parent.get("k") == "member" and key == "obj" else None
            if prop is None or prop in _RESPONSE or prop in put_on_res:
                return False
        todo += [(c, n, ck) for ck, c in _kids(n)]
    return True


def _express(o) -> bool:
    """Is it Express, a router, or read from one (`app.use`, `express.Router()`)?"""
    if EXPRESS.is_router(o):
        return True
    while o is not None:
        if re.match(r"npm:(express|router)\b", o.key):
            return True
        o = o.base
    return False


def _not_a_handler(p: _Project, rel, g, n, up) -> bool:
    """Is this mention one that hands the function to something that is not Express?"""
    i = 0  # in a list it may come back out; an object of options is only looked into
    while i < len(up) and up[i][0].get("k") == "obj":
        i += 1
    if i >= len(up) or up[i][0].get("k") not in ("call", "new") or not up[i][1].startswith("args"):
        return False
    call = up[i][0]
    callee = call.get("callee") or {}
    args = call.get("args") or []
    if call.get("k") == "call" and callee.get("prop") == "param" and not i and len(args) == 2 and args[1] is n:
        # `router.param('id', (req, res, next, id) => ..)`: called for a request, never for an error
        on = origins(p.model, rel, callee.get("obj") or {}, g)
        return not p.param_replaced and (not p.own_param or any(_express(o) for o in on))
    found = origins(p.model, rel, callee, g)
    if any(_express(o) for o in found):
        return False
    if callee.get("prop") in _ARRAY and not any(_from_package(o) for o in found):
        obj = origins(p.model, rel, callee.get("obj") or {}, g)
        return not any(EXPRESS.is_router(o) for o in obj)
    if any(_from_package(o) for o in found) and _comes_back(p, rel, g, n, call, found, bool(i)):
        return False
    if call.get("k") == "new":  # an object that a package makes, no function
        return bool(found) and all(_from_package(o) for o in found)
    if not _to_package(p, rel, g, call):
        return False
    for parent, key in up[i + 1:]:  # the package's result: dropped, or given to packages only
        k = parent.get("k")
        if k == "expr":
            return True
        if k in ("call", "new"):
            if key == "callee" or not _to_package(p, rel, g, parent):
                return False
        elif k not in ("arr", "obj", "await") and not (k == "member" and key == "obj"):
            return False
        if k == "member":  # a chain of the package: `yargs.command(..).option(..)`
            return _dropped_chain(up[i + 1:])
    return False


def _comes_back(p: _Project, rel, g, n, call, found, inside: bool) -> bool:
    """May the package that `call` gives the function `n` to hand it to the app, or back to the project?"""
    callee = call.get("callee") or {}
    args = call.get("args") or []
    if callee.get("prop") == "emit" or _of_app(p, args):
        return True
    if any(_HANDS_ON.match(_root(o).key) for o in found):
        # what is called for each item is not handed on itself
        last = args[1:2] if callee.get("prop") in ("reduce", "reduceRight") else args[1:]
        return inside or callee.get("prop") not in _EACH or not any(a is n for a in last)
    if any(_spec(o) in p.fetched() for o in found):
        return True
    for a in args:
        if a is n:
            continue
        if a.get("k") == "name" and a.get("id") == "exports" or a.get("k") == "member" \
                and a.get("prop") == "exports" and (a.get("obj") or {}).get("id") == "module":
            return True
        if a.get("k") in ("func", "name", "member") and any(f in p.adders for f in p.funcs(rel, g, a)):
            return True  # `each(handlers, (m) => app.use(m))`
    return False


def _of_app(p: _Project, args, seen=frozenset()) -> bool:
    """Is the app, or what a package made of it, among `args`? A server that only listens is not."""
    for n in (x for a in args for x in _nodes(a)):
        if n.get("k") not in ("name", "member", "this", "call", "new"):
            continue
        for o in p.origins(n):
            if (o.kind, o.key, o.file, o.line) in seen:
                continue
            now = seen | {(o.kind, o.key, o.file, o.line)}
            if o.kind == "param":
                given = _param_args(_Ctx(p.model, EXPRESS), o)
                if any(_of_app(p, [a], now) for _, _, a in given) or not given and _app_name(n):
                    return True
            elif _express(o):
                if o.key != "listen" and not o.key.startswith("npm:express#"):
                    return True
                if EXPRESS.is_router(o):
                    return True
            elif _made_of_app(p, o, now):
                return True
    return False


def _made_of_app(p: _Project, o, seen=frozenset()) -> bool:
    if not _from_package(o) or _NODE_SERVER.match(_root(o).key):
        return False
    while o is not None:
        if _of_app(p, (o.site or {}).get("args") or [], seen):
            return True
        o = o.base
    return False


def _app_name(n: dict) -> bool:
    return (n.get("id") or n.get("prop")) in ("app", "router")


def _dropped_chain(up) -> bool:
    for parent, key in up:
        if parent.get("k") == "expr":
            return True
        if not (parent.get("k") == "member" and key == "obj" or parent.get("k") == "call" and key == "callee"
                or parent.get("k") == "await"):
            return False
    return False


def _to_package(p: _Project, rel, g, call) -> bool:
    """Is `call` one of a package's function, or of a method of a package object, that is not Express?"""
    callee = call.get("callee") or {}
    if callee.get("k") == "member":
        return _package_object(p, rel, g, callee.get("obj") or {})
    found = origins(p.model, rel, callee, g)
    return bool(found) and all(_from_package(o) and not _express(o) and not _made_of_app(p, o) for o in found)


def _package_object(p: _Project, rel, g, e, seen=frozenset()) -> bool:
    """Is `e` an object of a package that is not Express: `passport`, `io.on(.., (socket) => ..)`?"""
    found = origins(p.model, rel, e, g)
    return bool(found) and all(_packaged(p, o, seen) for o in found)


def _packaged(p: _Project, o, seen) -> bool:
    if o.key in seen or _express(o):
        return False
    if o.kind != "param":
        return _from_package(o) and not _made_of_app(p, o)  # not `ws(app).app`
    seen = seen | {o.key}
    fid, _, name = o.key.rpartition(":")
    written = [(r, outer, n, up) for r, outer, n, up in p.nodes
               if r == o.file and n.get("k") == "func" and n.get("ref") == fid]
    for r, outer, n, up in written:  # a callback of a package object's method, or of a callback of one
        call = up[0][0] if up else {}
        c = call.get("callee") or {}
        if c.get("k") == "member" and c.get("prop") in ("on", "once") \
                and up[0][1] == "args" and len(call.get("args") or []) > 1 and _package_object(p, r, outer, c.get("obj") or {}, seen):
            return True
    given = _param_args(_Ctx(p.model, EXPRESS), o)
    return bool(given) and all(_package_object(p, r, fn, a, seen) for r, fn, a in given)


def _takes_next(f: FunctionIR) -> bool:
    names = {x.name for x in f.params if x.name}
    for n in _own(f):
        if n.get("k") == "call":
            used = [n.get("callee") or {}, *(n.get("args") or [])]
            if any(u.get("k") == "name" and u.get("id") in names for u in used):
                return True
    return False


def _reads_request(f: FunctionIR) -> bool:
    """Is the first parameter used as a request, or the second as a response?"""
    second = f.params[1].name if len(f.params) > 1 else None
    first = f.params[0].name if f.params else None
    if f.params and first is None:  # taken apart: `({ headers }, res, next)`
        return any(x.get("key") in _REQUEST for x in (f.params[0].pattern or {}).get("props") or [])
    for n in _own(f):
        if second and n.get("k") == "member" and (n.get("obj") or {}).get("id") == second and n.get("prop") in _RESPONSE:
            return True
        t = n.get("target") or {}  # `req.thing = ..`, but not what is written on an error
        if n.get("k") in ("assign", "assignx") and (t.get("obj") or {}).get("id") == first \
                and t.get("prop") not in ("message", "status", "statusCode", "code", "name", "expose"):
            return True
        if n.get("k") == "member" and n.get("prop") in _REQUEST and (n.get("obj") or {}).get("id") == first:
            return True
    return False


def _made_by_packages(p: _Project, events, add) -> None:
    """A project function of fewer than 4 parameters that a package turns into what `use` adds."""
    for evs in events.values():
        for ev in evs:
            if ev.kind == "route":
                continue
            for e in (x for a in ev.args for x in _given(a)):
                calls = [e] if e.get("k") == "call" else [
                    o.site for o in origins(p.model, ev.file, e, ev.fn)
                    if o.kind in ("call", "method") and o.site] if e.get("k") == "name" else []
                for c in calls:
                    found = origins(p.model, ev.file, c.get("callee") or {}, ev.fn)
                    if not found or not all(_from_package(o) for o in found):
                        continue
                    for a in (x for a in c.get("args") or [] for x in _given(a)):
                        if a.get("k") not in ("name", "member", "func"):
                            continue
                        for rel, fid in p.funcs(ev.file, ev.fn, a):
                            f = p.model.ir[rel].function(fid)
                            if f and arity(f) < 4 and _takes_next(f) and not _reads_request(f):
                                add(id(e), rel, _stand_in(f.line, fid))


def _unread_code(p: _Project, events) -> list:
    """[(file, line)] of the imports of code that is not read and may reach the app."""
    model = p.model
    unread = {r for r in model.files if r not in model.ir or model.ir[r].too_deep}
    unread |= {r for r in p.rels if hidden_writes(model, r)} | set(model.excluded_files)
    own = {pk.name for pk in model.packages if getattr(pk, "name", None)} | set(model.workspace_entries)
    code = [r for r in unread if r.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"))]
    out = [(r, line) for r, line, folder in p.loads if any(x.startswith(folder) for x in code)]

    def missing(i) -> bool:
        spec = i.spec or ""
        if i.resolved:
            return i.resolved in unread
        if spec.startswith("."):
            return not _NO_CODE.search(spec)
        return "/".join(spec.split("/")[:2 if spec.startswith("@") else 1]) in own

    imports = {rel: [i for i in model.ir[rel].imports if missing(i)] for rel in p.rels}
    if not any(imports.values()):
        return out

    def source(n, rel=None, g=None):
        """Where the unread code that node `n` stands for is imported."""
        if n.get("k") not in ("name", "member", "call", "import"):
            return None
        rel, g = p.where.get(id(n), (rel, g))
        spec = ((n.get("args") or [{}])[0] or {}).get("v") if _is_load(n) else None
        if spec:
            return next(((rel, i.line) for i in imports.get(rel, ()) if i.spec == spec), None)
        for o in p.origins(n, rel, g):
            o = _root(o)
            if o.kind != "unknown" and o.file in unread:
                return o.file, o.line
            for i in imports.get(o.file, ()):
                if o.kind == "unknown" and o.key in (f"import {i.spec} not resolved", f"{i.resolved} not analysed",
                                                     f"may come from export * of {i.spec}") \
                        or o.key == "unresolved name import" and o.line == i.line \
                        or o.key.startswith(f"npm:{i.spec}#") or o.kind == "module" and o.key == i.resolved:
                    return o.file, i.line
        return None

    kept: dict = {}  # (file, name) -> the values the variable is given
    written: dict = {}  # (file, line) -> the lists and objects written there
    for rel, g, n, _ in p.nodes:
        if n.get("k") == "var" and n.get("init"):
            for name in {n.get("name"), *(x.get("id") for x in _nodes(n.get("pattern") or {}) if x.get("k") == "name")}:
                kept.setdefault((rel, name), []).append((n["init"], g))
        elif n.get("k") in ("arr", "obj"):
            written.setdefault((rel, n.get("line")), []).append((n, g))

    def made(n, rel):
        """The `new` that the node is, or that its variable holds."""
        if n.get("k") == "name":
            n = next((v for v, _ in kept.get((rel, n.get("id")), ())), {})
        while n.get("k") == "await":
            n = n.get("e") or {}
        return n if n.get("k") == "new" else None

    def through(n, rel, g, seen=frozenset(), given=True):
        """The unread code that may be, or be in, what the node `n` stands for."""
        k = n.get("k")
        new = made(n, rel) if k in ("name", "new") else None
        if new:  # an object is no handler, but its methods are
            for a in new.get("args") or []:
                yield from through(a, rel, g, seen, given) if (rel, id(new)) not in seen else ()
            return
        if k in ("name", "member") or _is_load(n):
            hit = source(n, rel, g)
            if hit:
                yield hit
            for o in p.origins(n, rel, g):
                if (o.kind, o.key, o.file, o.line) in seen:
                    continue
                now = seen | {(o.kind, o.key, o.file, o.line)}
                if o.kind == "param":
                    for r, fn, a in _param_args(_Ctx(model, EXPRESS), o):
                        yield from through(a, r, fn, now, given)
                elif o.kind == "obj" or o.key == "arr expression":
                    for v, fn in written.get((o.file, o.line), ()):
                        yield from through(v, o.file, fn, now, False)
        if k == "name":
            if (rel, n.get("id")) not in seen:
                for v, fn in kept.get((rel, n.get("id")), ()):
                    yield from through(v, rel, fn, seen | {(rel, n.get("id"))}, False)
        elif k == "member":
            new = made(n.get("obj") or {}, rel)
            if new:
                hit = source(new.get("callee") or {}, rel, g)
                if hit:
                    yield hit
            yield from through(n.get("obj") or {}, rel, g, seen, given)
        elif k == "call" and not given and p.funcs(rel, g, n.get("callee") or {}):
            # what the project's own function makes of it is not followed: `__importDefault(require('./x'))` is
            for a in n.get("args") or []:
                if _is_load(a):
                    yield from through(a, rel, g, seen, given)
        elif k != "func" and not _is_load(n):
            for _, c in _kids(n):
                yield from through(c, rel, g, seen, given)

    lists = set()  # the files where `use` is given an item of a list
    for ev in p.events:
        out += (hit for a in ev.args for hit in through(a, ev.file, ev.fn))
        if any(o.kind == "param" or o.kind == "unknown" for a in ev.args for x in _given(a) if x.get("k") == "name"
               for o in p.origins(x, ev.file, ev.fn)):
            lists.add(ev.file)
    routers = {(((ev.site or {}).get("callee") or {}).get("obj") or {}).get("id") for ev in p.events} - {None}
    for rel, g, n, up in p.nodes:
        if n.get("k") in ("call", "new"):
            args = n.get("args") or []
            callee = n.get("callee") or {}
            hit = next(through(callee, rel, g), None) if callee.get("k") == "name" else \
                next(filter(None, (source(x) for x in _nodes(callee))), None)
            if callee.get("prop") in _EACH or any(source(a) for a in args if a.get("k") != "member"):
                # `all.forEach((m) => app.use(m))`, `each(all, (m) => app.use(m))`
                if any(f in p.adders for a in args if a.get("k") in ("func", "name", "member") for f in p.funcs(rel, g, a)):
                    out += filter(None, (hit, *(source(a) for a in args)))
            if hit and n.get("args") and (_of_app(p, n["args"]) or any(
                    _app_name(x) or x.get("id") in routers for a in n["args"] for x in _nodes(a)
                    if x.get("k") in ("name", "member"))):
                out.append(hit)
        elif rel in lists and up and up[0][0].get("k") in ("arr", "obj"):
            hit = source(n)
            if hit:
                out.append(hit)
    return sorted(set(out))


def _is_this(e: dict) -> bool:
    return e.get("k") == "this" or e.get("k") == "name" and e.get("id") == "this"


def _is_load(n: dict) -> bool:
    return n.get("k") in ("call", "import") and (n.get("callee") or {}).get("id") in ("require", "import")


def _computed_loads(p: _Project) -> list:
    """[(file, line, folder)] of each `require` or `import` of a name that is worked out, and the folder whose
    files it may load: "" for any."""
    out = []
    for r, g, n, up in p.nodes:
        args = n.get("args") or []
        if not _is_load(n) or not args or args[0].get("k") == "str":
            continue
        used = list(_nodes(args[0]))
        words = [str(x.get("v")) for x in used if x.get("k") == "str"]
        words += [str(q) for x in used if x.get("k") == "tpl" for q in x.get("quasis") or x.get("parts") or []
                  if isinstance(q, str)]
        here = any(x.get("id") == "__dirname" for x in used) or bool(words) and words[0].startswith("./")
        folder = r.rpartition("/")[0]
        out.append((r, n.get("line", 0), f"{folder}/" if folder and here and not any(".." in w for w in words) else ""))
    return out


def _bare_modules(p: _Project) -> tuple[set, set]:
    """The files whose exports are used other than by their names (`Object.values(require('./x'))`), and those
    given whole to a package that is not Express (`new ApolloServer({ resolvers })`)."""
    out: set = set()
    packages: set = set()
    for rel in p.rels:
        ir = p.model.ir[rel]
        whole: dict = {}  # name -> files
        loaded: dict = {}  # spec -> files
        for i in ir.imports:
            if i.resolved:
                loaded.setdefault(i.spec, set()).add(i.resolved)
        for i in ir.imports:
            for x in i.names:
                if i.resolved and x.get("local") and x.get("name", x.get("imported")) in ("*", "default"):
                    whole.setdefault(x["local"], set()).add(i.resolved)
        here = p.in_file[rel]
        for g, n, up in here:
            if _is_load(n) and n.get("args") and n["args"][0].get("k") == "str":
                to = loaded.get(n["args"][0].get("v"))
                parent, key = up[0] if up else ({}, "")
                if to and parent.get("k") == "var" and parent.get("name"):
                    whole[parent["name"]] = to
                elif to and not p.funcs(rel, g, n) and not _by_name(up) and parent.get("k") not in ("expr", "var"):
                    (packages if _not_a_handler(p, rel, g, n, up) else out).update(to)
        for g, n, up in here:
            if n.get("k") == "name" and n.get("id") in whole and not p.funcs(rel, g, n) and not _by_name(up) and not _binds(up) \
                    and not (up and up[0][0].get("k") == "var" and up[0][0].get("pattern") and not any(
                        x.get("spread") or x.get("computed") for x in up[0][0]["pattern"].get("props") or [])):
                (packages if _not_a_handler(p, rel, g, n, up) else out).update(whole[n["id"]])
    return out, packages


def _by_name(up) -> bool:
    return bool(up) and up[0][1] == "obj" and up[0][0].get("prop") is not None


def judge(model, events, may_go_on) -> tuple[dict, list]:
    """({id of a node given to `use` or a route: [(file, function)]}, [(file, function)] of those that may
    be added anywhere)."""
    p = _Project(model, events)
    functions = [(rel, f) for rel in p.rels for f in model.ir[rel].functions if arity(f) >= 4]
    at: dict = {}
    anywhere: list = []

    def add(key, rel, f):
        if (rel, f) not in at.setdefault(key, []):
            at[key].append((rel, f))

    harmful: dict = {}
    for rel, f in functions:
        if arity(f) == 4 and any(may_go_on(model, events, rel, f)):
            harmful[rel, f.id] = f
    longer = {(rel, f.id): f for rel, f in functions if arity(f) > 4}
    if harmful or longer:
        bare, to_packages = _bare_modules(p)
        computed = {g.class_ for _, g, n, _ in p.nodes if n.get("k") == "member" and n.get("prop") is None
                    and _is_this(n.get("obj") or {}) and g.class_}  # `this[name]`
        put_on_res = {(n.get("target") or {}).get("prop") for _, _, n, _ in p.nodes
                      if n.get("k") in ("assign", "assignx") and ((n.get("target") or {}).get("obj") or {}).get("id")
                      in ("res", "response")} | {
            (n.get("target") or {}).get("prop") for r, g, n, _ in p.nodes
            if n.get("k") in ("assign", "assignx") and len(g.params) > 1
            and ((n.get("target") or {}).get("obj") or {}).get("id") == g.params[1].name} - {None}
        # the names of methods and object properties: `x.name` mentions them though `x` is not read
        named: dict = {}
        for (rel, fid), f in {**harmful, **longer}.items():
            if f.name:
                named.setdefault(f.name, []).append((rel, fid))
        mentions: dict = {}
        for r, g, n, up in p.nodes:
            k = n.get("k")
            if k not in ("name", "member", "func") and not _is_load(n):
                continue
            got = p.funcs(r, g, n)
            if not got and k == "member" and n.get("prop") in named:
                base = origins(model, r, n.get("obj") or {}, g)
                if not (base and all(_from_package(o) for o in base)):
                    got = named[n["prop"]]
            for key in got:
                if key in harmful or key in longer:
                    mentions.setdefault(key, []).append((r, g, n, up))
        placed = _placed(p, events, {id(x) for hits in mentions.values() for _, _, n, up in hits
                                     for x in (n, *(a for a, _ in up[:4]))})
        for key, f in {**harmful, **longer}.items():
            rel = key[0]
            seen = mentions.get(key, [])
            found = proven = 0
            loose = bool(f.class_ and f.class_ in computed)
            # what a file hands out may be loaded by a name that is worked out, or taken without its name
            if any(_is_export(up) for _, _, _, up in seen) or any(
                    f.name and f.name in (e.name, e.local) or any(
                        key in p.funcs(rel, model.ir[rel].function(model.ir[rel].top), x) for x in _nodes(e.value or {})
                        if x.get("k") in ("name", "member", "func")) for e in model.ir[rel].exports):
                proven += rel in to_packages
                loose = loose or rel in bare or any(rel.startswith(folder) for _, _, folder in p.loads)
            for r, g, n, up in seen:
                parent, pkey = up[0] if up else ({}, "")
                while pkey == "obj" and parent.get("prop") == "bind" and len(up) > 2:
                    n, up = up[1][0], up[2:]
                    parent, pkey = up[0] if up else ({}, "")
                bound = n.get("k") == "call"
                if key in longer and not (bound and len(f.params) and
                                          arity(f) - max(len(n.get("args") or []) - 1, 0) == 4):
                    continue
                if (n.get("k") == "func" or _is_load(n)) and parent.get("k") == "var" or _binds(up) or _is_export(up):
                    continue
                if id(n) in placed or bound and id(_unbound(n)) in placed:
                    add(id(_unbound(n)), rel, f if key in harmful else _stand_in(f.line, f.id))
                    found += 1
                elif pkey == "callee":
                    found += 1
                elif n.get("k") == "func" and _kept_object(p, r, up):
                    loose = loose or rel in bare or any(rel.startswith(folder) for _, _, folder in p.loads)
                elif not _not_a_handler(p, r, g, n, up):
                    loose = True
                else:
                    proven += 1
            if key in longer:
                if loose:
                    anywhere.append((rel, _stand_in(f.line, f.id)))
            elif (loose or not (found or proven)) and not _body_stops(model, rel, f, put_on_res):
                anywhere.append((rel, f))
    _made_by_packages(p, events, add)
    anywhere += [(rel, _stand_in(line, "import")) for rel, line in _unread_code(p, events)]
    return at, anywhere
