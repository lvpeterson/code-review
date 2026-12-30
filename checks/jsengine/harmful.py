"""Express error handlers that may let a refused request go on, found from the handlers themselves.

Every project function Express would run as an error handler is judged; then every mention of a harmful
one has to be where it is added to the app, in sight. Otherwise it may be added anywhere."""
from __future__ import annotations

import re

from checks.jsengine import classes
from checks.jsengine.bindings import origins
from checks.jsengine.common import load_kind, unrun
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

    def __init__(self, model):
        self.model = model
        self.rels = [r for r in sorted(model.ir) if not unrun(model, r, is_test_file)]
        self.nodes: list = []  # (rel, function, node, [(parent, key)] from the nearest)
        self.outer: dict = {}  # (rel, function id) -> the function it is written in
        for rel in self.rels:
            for g in model.ir[rel].functions:
                todo = [(n, ()) for n in g.body] + [(p.pattern, ()) for p in g.params if p.pattern]
                while todo:
                    n, up = todo.pop()
                    self.nodes.append((rel, g, n, up))
                    if n.get("k") == "func":
                        self.outer[rel, n.get("ref")] = g
                    todo += [(c, ((n, k), *up)) for k, c in _kids(n)]
        self._found: dict = {}

    def funcs(self, rel, g, n) -> list:
        """[(rel, id)] of the project functions that name, member or function `n` stands for."""
        if n.get("k") == "func":
            return [(rel, n.get("ref"))]
        if id(n) not in self._found:
            self._found[id(n)] = [(o.file, o.key) for o in origins(self.model, rel, n, g)
                                  if o.kind == "func" and o.file in self.model.ir]
        return self._found[id(n)]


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
    if obj.get("k") == "member" and (obj.get("obj") or {}).get("k") == "this":
        cls = ev.fn.class_
        made = sum(1 for _, _, n, _ in p.nodes if n.get("k") == "new"
                   and ((n.get("callee") or {}).get("id") == cls or (n.get("callee") or {}).get("prop") == cls))
        return bool(cls) and made <= 1
    if obj.get("k") != "name":
        return obj.get("k") == "member"  # `server.app.use(..)`, a property of a module
    name = obj.get("id")
    fn = ev.fn
    while fn is not None:
        if any(x.name == name for x in fn.params):
            return _each_call_made_its_own(p, events, ev, fn, name)
        if any(n.get("k") == "var" and n.get("name") == name for n in p.model.ir[ev.fn_file].functions and
               _own(fn)):
            break
        fn = p.outer.get((ev.fn_file, fn.id))
    for rel, _, n, up in p.nodes:  # a loop variable holds one after the other
        if rel == ev.fn_file and n.get("k") == "var" and n.get("name") == name \
                and any(a.get("k") == "loop" for a, _ in up[:1]):
            return False
    return True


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
    for r, g, n, up in p.nodes:
        if n.get("k") not in ("name", "member", "func") or (rel, fn.id) not in p.funcs(r, g, n):
            continue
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


def _placed(p: _Project, events) -> dict:
    """{id of the node: event} of what a `use`, mount or route call is given, on a router in sight."""
    out: dict = {}
    for evs in events.values():
        for ev in evs:
            if ev.site is None or any(id(n) not in out for a in ev.args for n in _given(a)):
                if _sure_receiver(p, events, ev):
                    out.update((id(n), ev) for a in ev.args for n in _given(a))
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
            read = parent.get("k") in ("bin", "unary") or parent.get("k") == "member" and key == "obj" \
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
    if callee.get("k") == "member" and call.get("k") == "call" and _package_object(p, rel, g, callee.get("obj") or {}):
        return True
    found = origins(p.model, rel, callee, g)
    if any(_express(o) for o in found):
        return False
    if callee.get("prop") in _ARRAY and not any(_from_package(o) for o in found):
        obj = origins(p.model, rel, callee.get("obj") or {}, g)
        return not any(EXPRESS.is_router(o) for o in obj)
    if callee.get("prop") == "use" or not found or not all(_from_package(o) for o in found):
        return False
    for parent, key in up[i + 1:]:  # the package's result: dropped, or given to packages only
        k = parent.get("k")
        if k == "expr":
            return True
        if k in ("call", "new") and key.startswith("args"):
            c = parent.get("callee") or {}
            if c.get("k") == "member" and _package_object(p, rel, g, c.get("obj") or {}):
                return True
            got = origins(p.model, rel, parent.get("callee") or {}, g)
            if not got or not all(_from_package(o) for o in got) \
                    or any(EXPRESS.is_router(o) for o in got) or (parent.get("callee") or {}).get("prop") == "use" \
                    and any(EXPRESS.is_router(o) for o in
                            origins(p.model, rel, (parent.get("callee") or {}).get("obj") or {}, g)):
                return False
        elif k not in ("arr", "obj", "await"):
            return False
    return False


def _package_object(p: _Project, rel, g, e, seen=frozenset()) -> bool:
    """Is `e` an object of a package that is not Express: `passport`, `io.on(.., (socket) => ..)`?"""
    found = origins(p.model, rel, e, g)
    return bool(found) and all(_packaged(p, o, seen) for o in found)


def _packaged(p: _Project, o, seen) -> bool:
    if o.key in seen or _express(o):
        return False
    if o.kind != "param":
        # not what a package makes of the app (`ws(app).app`)
        args = (o.site or {}).get("args") or []
        return _from_package(o) and not any(a.get("k") in ("name", "member", "this") and any(
            _express(x) for x in origins(p.model, o.file, a, p.model.ir[o.file].function(p.model.ir[o.file].top)))
            for a in args)
    seen = seen | {o.key}
    fid, _, name = o.key.rpartition(":")
    written = [(r, outer, n, up) for r, outer, n, up in p.nodes
               if r == o.file and n.get("k") == "func" and n.get("ref") == fid]
    for r, outer, n, up in written:  # a callback of a package object's method, or of a callback of one
        call = up[0][0] if up else {}
        c = call.get("callee") or {}
        if c.get("k") == "member" and c.get("prop") in ("on", "once") and _package_object(p, r, outer, c.get("obj") or {}, seen):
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
    first = f.params[0].name if f.params else None
    if f.params and first is None:  # taken apart: `({ headers }, res, next)`
        return any(x.get("key") in _REQUEST for x in (f.params[0].pattern or {}).get("props") or [])
    for n in _own(f):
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
    own = {pk.name for pk in model.packages if getattr(pk, "name", None)}
    out: list = []
    given: dict = {}  # file -> names given to `use` or a route
    for evs in events.values():
        for ev in evs:
            given.setdefault(ev.file, []).extend(n for a in ev.args for n in _nodes(a) if n.get("k") == "name")
    routers: dict = {}
    for rel, events_ in ((r, e) for r, e in given.items()):
        routers[rel] = {(((u.site or {}).get("callee") or {}).get("obj") or {}).get("id")
                        for evs in events.values() for u in evs if u.file == rel}
    for rel in p.rels:
        for i in model.ir[rel].imports:
            spec = i.spec or ""
            if i.resolved:
                missing = i.resolved in unread
            elif spec.startswith("."):
                missing = not re.search(r"\.(json|css|scss|svg|png|node|graphql|html)$", spec)
            else:
                name = "/".join(spec.split("/")[:2 if spec.startswith("@") else 1])
                missing = name in own or name in model.workspace_entries
            if not missing:
                continue
            names = {n.get("local") for n in i.names} - {None}
            for r, g, n, up in p.nodes:
                if r == rel and n.get("k") == "var" and any(
                        x.get("k") == "str" and x.get("v") == spec for x in _nodes(n.get("init") or {})):
                    names |= {n.get("name")} | {x.get("id") for x in _nodes(n.get("pattern") or {})
                                               if x.get("k") == "name"}
            names.discard(None)
            touches = any(n.get("id") in names for n in given.get(rel, []))
            for r, g, n, up in p.nodes:
                if touches or r != rel or n.get("k") != "call":
                    continue
                used = [x.get("id") for x in _nodes(n.get("callee") or {}) if x.get("k") == "name"]
                args = [x.get("id") for a in n.get("args") or [] for x in _nodes(a) if x.get("k") == "name"]
                touches = bool(set(used) & names) and bool(set(args) & (routers.get(rel) or set()) - {None})
            if touches:
                out.append((rel, i.line))
    if any(r.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")) for r in unread):
        for r, g, n, up in p.nodes:
            c = n.get("callee") or {}
            if n.get("k") == "call" and c.get("id") in ("require", "import") \
                    and (n.get("args") or [{}])[0].get("k") != "str" and load_kind(model, r, n, g) != "str":
                out.append((r, n.get("line", 0)))
    return out


def judge(model, events, may_go_on) -> tuple[dict, list]:
    """({id of a node given to `use` or a route: [(file, function)]}, [(file, function)] of those that may
    be added anywhere)."""
    p = _Project(model)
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
        placed = _placed(p, events)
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
            if k not in ("name", "member", "func"):
                continue
            got = p.funcs(r, g, n)
            if not got and k == "member" and n.get("prop") in named:
                base = origins(model, r, n.get("obj") or {}, g)
                if not (base and all(_from_package(o) for o in base)):
                    got = named[n["prop"]]
            for key in got:
                if key in harmful or key in longer:
                    mentions.setdefault(key, []).append((r, g, n, up))
        for key, f in {**harmful, **longer}.items():
            rel = key[0]
            seen = mentions.get(key, [])
            found = proven = 0
            loose = False
            for r, g, n, up in seen:
                parent, pkey = up[0] if up else ({}, "")
                while pkey == "obj" and parent.get("prop") == "bind" and len(up) > 2:
                    n, up = up[1][0], up[2:]
                    parent, pkey = up[0] if up else ({}, "")
                bound = n.get("k") == "call"
                if key in longer and not (bound and len(f.params) and
                                          arity(f) - max(len(n.get("args") or []) - 1, 0) == 4):
                    continue
                if n.get("k") == "func" and parent.get("k") == "var" or _binds(up) or _is_export(up):
                    continue
                if id(n) in placed or bound and id(_unbound(n)) in placed:
                    add(id(_unbound(n)), rel, f if key in harmful else _stand_in(f.line, f.id))
                    found += 1
                elif pkey == "callee":
                    found += 1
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
