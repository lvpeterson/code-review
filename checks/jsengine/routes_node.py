"""Plain Node servers, and the packages whose server framework is not modelled.

A `createServer(handler)` of `http`, `https` or `http2` is listed as the route `*`, with one more
route for each path the handler compares the request URL with. Nothing is known about what such a
handler checks, so the state of these routes is always `unknown`.

A server whose handler is an app of one of the modelled frameworks is that framework's to list.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from checks.jsengine import auth
from checks.jsengine.auth import AuthState
from checks.jsengine.bindings import origins, resolve_function
from checks.jsengine.common import call_sites, is_test_file, request_fields, text_of, unrun
from checks.jsengine.exprs import is_test_file as is_test_code, nodes, pattern_names, prop_of
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import iter_calls
from checks.jsengine.project import Package, package_of
from checks.jsengine.routes_express import VERBS, ROUTER_KEYS
from checks.jsengine.routes_fastify import ROOT_KEYS as FASTIFY_KEYS
from checks.jsengine.routes_hono import HONO_KEYS
from core.models import Route

_MODULES = ("http", "https", "http2")
_CREATE_KEYS = frozenset(f"npm:{p}{m}#{e}{n}" for m in _MODULES for p in ("", "node:") for e in ("", "default.")
                         for n in ("createServer", "createSecureServer"))
# frameworks whose routes the engine reads
_FRAMEWORKS = frozenset(("express", "hono", "koa", "fastify", "next", "@nestjs/core", "@nestjs/common",
                         "@hono/zod-openapi"))
_UNMODELLED = (
    "@hapi/hapi", "restify", "polka", "@sveltejs/kit", "@remix-run/node", "@remix-run/server-runtime",
    "@react-router/node", "nuxt", "h3", "elysia", "@adonisjs/core", "@feathersjs/feathers", "sails", "@loopback/core",
    "micro", "@trpc/server")
# a server given to one of these serves sockets
_SOCKETS = ("socket.io", "ws", "sockjs", "engine.io", "primus", "faye-websocket", "websocket")
_LISTEN = {"on", "addListener", "prependListener", "once"}
# what a framework app gives that is its request handler
_HANDLER_OF = {"callback", "getRequestHandler"}
_REQUEST_LISTENER = "npm:@hono/node-server#getRequestListener"
_PARSERS = frozenset(f"npm:{p}url#{n}" for p in ("", "node:") for n in ("parse", "default.parse"))
_MAX_DEPTH = 3
_MAX_PASSES = 3
_MAX_CHAIN = 30  # members and calls a URL value is read through
_ALL = VERBS["all"]


@dataclass
class NodeContext:
    routes: set = field(default_factory=set)  # id(Route)


@dataclass
class _Server:
    file: str
    line: int
    handlers: list  # [(file, function, expr)]; none: nothing is known to answer


# -- what the framework apps are ----------------------------------------------

def _app_origin(o) -> bool:
    if o.kind == "new":
        return o.key == "npm:koa#default" or o.key in HONO_KEYS
    if o.kind == "call":
        return (o.key in ROUTER_KEYS or o.key in FASTIFY_KEYS or o.key == "npm:next#default"
                or o.key.startswith("npm:@nestjs/core") and o.key.endswith("#NestFactory.create"))
    return False


def _this_values(model, rel, e, fn) -> list:
    """[(function, expr)] the class of `fn` gives `this.<name>`."""
    name, out = e.get("prop"), []
    if not fn.class_ or name is None:
        return out
    f = model.ir[rel]
    top = f.function(f.top)
    for cls in f.classes:
        if cls.name == fn.class_:
            out += [(top, x["init"]) for x in cls.fields if x.get("name") == name and x.get("init")]
    for g in f.functions:
        if g.class_ != fn.class_:
            continue
        for n in nodes(g.body):
            target = n.get("target") or {}
            if n.get("k") in ("assign", "assignx") and target.get("prop") == name \
                    and (target.get("obj") or {}).get("id") == "this":
                out.append((g, n.get("value") or {}))
    return out


def _is_app(model, rel, e, fn, depth=0) -> bool:
    """Is `e` an app of a modelled framework, or its request handler, whatever its value is?"""
    if depth > _MAX_DEPTH or not isinstance(e, dict):
        return False
    while e.get("k") == "await":
        e = e.get("e") or {}
    k = e.get("k")
    if k == "member" and (e.get("obj") or {}).get("id") == "this":
        values = _this_values(model, rel, e, fn)
        return bool(values) and all(_is_app(model, rel, v, g, depth + 1) for g, v in values)
    if k == "member" and e.get("prop") in ("fetch", "handler", "server", *_HANDLER_OF):
        return _is_app(model, rel, e.get("obj"), fn, depth + 1)
    if k == "call":
        callee = e.get("callee") or {}
        if prop_of(callee) in _HANDLER_OF:
            return _is_app(model, rel, callee.get("obj"), fn, depth + 1)
        if prop_of(callee) == "bind":
            return _is_app(model, rel, callee.get("obj"), fn, depth + 1)
        if any(o.kind == "npm" and o.key == _REQUEST_LISTENER for o in origins(model, rel, callee, fn)):
            args = e.get("args") or []
            return bool(args) and _is_app(model, rel, args[0], fn, depth + 1)
    found = origins(model, rel, e, fn)
    if not found:
        return False

    def one(o) -> bool:
        if _app_origin(o):
            return True
        if o.kind == "method" and o.key in _HANDLER_OF and o.base is not None:
            return _app_origin(o.base)
        if o.kind == "param":
            fid, _, name = o.key.rpartition(":")
            target = model.ir[o.file].function(fid) if o.file in model.ir else None
            at = next((i for i, p in enumerate(target.params) if p.name == name), None) if target else None
            if at is None:
                return False
            given = [(r, g, (c.get("args") or [])[at]) for r, g, c in call_sites(model, o.file, fid)
                     if at < len(c.get("args") or [])]
            return bool(given) and all(_is_app(model, r, a, g, depth + 1) for r, g, a in given)
        return False

    return all(one(o) for o in found)


def _delegates(model, rel, e, fn) -> bool:
    """Is `e` a function that hands each request to a framework app and answers none itself?"""
    hit = resolve_function(model, rel, e, fn)
    if hit is None:
        return False
    frel, f = hit
    response = f.params[1].name if len(f.params) > 1 else None
    todo, seen, handed = [(f, False)], set(), False
    while todo:
        g, _ = todo.pop()
        if g.id in seen:
            continue
        seen.add(g.id)
        caught: set = set()
        for n in nodes(g.body):
            if n.get("k") == "try" and n.get("catch"):
                caught.update(id(x) for x in nodes(n["catch"]))
        for n in nodes(g.body):
            if n.get("k") == "func":
                inner = model.ir[frel].function(n.get("ref"))
                if inner is not None:
                    todo.append((inner, False))
            if n.get("k") != "call" or id(n) in caught:
                continue
            callee = n.get("callee") or {}
            base = callee
            while base.get("k") == "member" or base.get("k") == "call":
                base = base.get("obj") or base.get("callee") or {}
            if response and base.get("id") == response and prop_of(callee) in ("end", "write", "writeHead"):
                return False
            if _is_app(model, frel, callee, g) or callee.get("k") == "member" \
                    and prop_of(callee) in ("emit", "handle", "render", "routing") \
                    and _is_app(model, frel, callee.get("obj"), g):
                handed = True
    return handed


def _framework_handler(model, rel, e, fn) -> bool:
    return _is_app(model, rel, e, fn) or _delegates(model, rel, e, fn)


# -- servers ------------------------------------------------------------------

def _is_create(model, rel, c, fn) -> bool:
    callee = c.get("callee") or {}
    if c["k"] != "call" or callee.get("k") not in ("name", "member"):
        return False
    if (callee.get("prop") or callee.get("id")) is None:
        return False
    return any(o.kind == "npm" and o.key in _CREATE_KEYS for o in origins(model, rel, callee, fn))


def _is_options(model, rel, e, fn) -> bool:
    if e.get("k") == "obj":
        return True
    found = origins(model, rel, e, fn)
    return bool(found) and all(o.kind == "obj" for o in found)


def _dotted(e) -> str | None:
    parts = []
    while isinstance(e, dict) and e.get("k") == "member" and e.get("prop"):
        parts.append(e["prop"])
        e = e.get("obj")
    if not isinstance(e, dict) or e.get("k") != "name":
        return None
    return ".".join([e.get("id"), *reversed(parts)])


def _held(model, rel) -> dict:
    """{id of a value: the dotted names (`this.server`) it is assigned to} in `rel`."""
    cache = model.cache.setdefault("js_node_held", {})
    if rel not in cache:
        out = cache[rel] = {}
        for f in model.ir[rel].functions:
            for n in nodes(f.body):
                if n.get("k") in ("assign", "assignx"):
                    value = n.get("value") or {}
                    while value.get("k") == "await":
                        value = value.get("e") or {}
                    if name := _dotted(n.get("target") or {}):
                        out.setdefault(id(value), set()).add(name)
    return cache[rel]


def _refs(model, rel, e, fn, depth=0) -> list:
    """What `e` (written in `fn` of `rel`) may be: the keys a server is looked up by. A call is
    `id(call)`, a name it is held in is (file, dotted name)."""
    out: list = [id(e)]
    if name := _dotted(e):
        out.append((rel, name))
    if e.get("k") not in ("name", "member", "call", "await"):
        return out
    for o in origins(model, rel, e, fn):
        if o.site is not None:
            out.append(id(o.site))
        if o.kind == "method" and o.base is not None and o.base.site is not None:
            out.append(id(o.base.site))  # `createServer().listen(..)` returns the server
        if o.kind == "param" and depth < 1:
            fid, _, name = o.key.rpartition(":")
            target = model.ir[o.file].function(fid) if o.file in model.ir else None
            at = next((i for i, p in enumerate(target.params) if p.name == name), None) if target else None
            for r, g, c in call_sites(model, o.file, fid) if at is not None else []:
                if at < len(c.get("args") or []):
                    out += _refs(model, r, c["args"][at], g, depth + 1)
    return out


def _socket_callee(model, rel, callee, fn) -> bool:
    for o in origins(model, rel, callee, fn):
        while o is not None:
            if o.key.startswith("npm:"):
                package = o.key[4:].rpartition("#")[0]
                if any(package == s or package.startswith(s + "/") for s in _SOCKETS):
                    return True
            o = o.base
    return False


def _candidates(model) -> tuple[list, dict]:
    """(every `request` listener and every call of a socket library, {key of `_refs`: the indices of
    those that may be given that value}), collected once per model."""
    cached = model.cache.get("js_node_candidates")
    if cached is not None:
        return cached
    found: list = []  # (is a listener, file, function, call, listener expression)
    index: dict = {}

    def add(listener, rel, fn, call, expr, targets):
        at = len(found)
        found.append((listener, rel, fn, call, expr))
        for t in targets:
            try:
                keys = _refs(model, rel, t, fn)
            except RecursionError:
                auth.too_deep(model, rel, call.get("line", 0))
                continue
            for key in keys:
                index.setdefault(key, set()).add(at)

    for rel in sorted(model.ir):
        if unrun(model, rel, is_test_file):
            continue
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                callee, args = c.get("callee") or {}, c.get("args") or []
                if not args:
                    continue
                if prop_of(callee) in _LISTEN and len(args) > 1 and args[0].get("v") == "request":
                    add(True, rel, fn, c, args[1], [callee.get("obj") or {}])
                try:
                    socket = _socket_callee(model, rel, callee, fn)
                except RecursionError:
                    auth.too_deep(model, rel, c.get("line", 0))
                    continue
                if not socket:
                    continue
                given = []
                for a in args:
                    given += [p.get("value") or {} for p in a.get("props") or []] if a.get("k") == "obj" else [a]
                if prop_of(callee) in ("attach", "listen"):
                    given = args
                add(False, rel, fn, c, None, given)
    model.cache["js_node_candidates"] = found, index
    return found, index


def _uses_of(model, rel, call) -> tuple[list, bool]:
    """(the `request` listeners [(file, function, expr)] of the server `call` makes, is it given to a
    socket library?)."""
    found, index = _candidates(model)
    hits: set = set(index.get(id(call), ()))
    for name in _held(model, rel).get(id(call), ()):
        hits |= index.get((rel, name), set())
    listeners, listening, sockets = [], set(), []
    for at in sorted(hits):
        listener, r, fn, c, expr = found[at]
        if c is call:
            continue
        if listener:
            listeners.append((r, fn, expr))
            listening.add(id(c))
        else:
            sockets.append(c)
    return listeners, any(id(c) not in listening for c in sockets)


def _servers(model) -> list[_Server]:
    """The servers made here that are not a framework app's to list."""
    cached = model.cache.get("js_node_servers")
    if cached is not None:
        return cached
    out = model.cache["js_node_servers"] = []
    for rel in sorted(model.ir):
        if unrun(model, rel, is_test_file):
            continue
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                try:
                    if not _is_create(model, rel, c, fn):
                        continue
                except RecursionError:  # what is called cannot be told
                    auth.too_deep(model, rel, c.get("line", 0))
                    continue
                try:
                    server = _server(model, rel, fn, c)
                except RecursionError:  # it counts: nothing shows that a framework app answers
                    auth.too_deep(model, rel, c.get("line", 0))
                    args = c.get("args") or []
                    server = _Server(rel, c.get("line", 0), [(rel, fn, args[-1])] if args else [])
                if server is not None:
                    out.append(server)
    return out


def _server(model, rel, fn, c) -> _Server | None:
    """The server `createServer` call `c` makes, None when it is a framework app's to list."""
    args = c.get("args") or []
    handler = args[-1] if args else None
    if handler is not None and (len(args) == 1 or handler.get("k") == "obj") and _is_options(model, rel, handler, fn):
        handler = None
    if handler is not None:
        if _framework_handler(model, rel, handler, fn):
            return None
        return _Server(rel, c.get("line", 0), [(rel, fn, handler)])
    listeners, socket = _uses_of(model, rel, c)
    own = [(r, g, a) for r, g, a in listeners if not _framework_handler(model, r, a, g)]
    return _Server(rel, c.get("line", 0), own) if own or not listeners and not socket else None


# -- the paths a handler compares the URL with ----------------------------------

class _Url:
    """The names of one function that hold the request, its URL, its method or a parsed URL."""

    def __init__(self, model, rel, fn, requests: set, inherited: dict):
        self.model, self.rel, self.fn = model, rel, fn
        self.request = set(requests)
        self.url = set(inherited.get("url", ()))
        self.method = set(inherited.get("method", ()))
        self.parsed = set(inherited.get("parsed", ()))
        for _ in range(_MAX_PASSES):
            for n in nodes(fn.body):
                if n.get("k") == "var" and n.get("init"):
                    self._bind(n.get("name"), n.get("pattern"), n["init"])
                elif n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("k") == "name":
                    self._bind(n["target"].get("id"), None, n.get("value") or {})

    def state(self) -> dict:
        return {"url": self.url, "method": self.method, "parsed": self.parsed}

    def pattern(self, pattern, of: str) -> None:
        for name, path, _ in pattern_names(pattern or {}):
            key = path[-1] if len(path) == 1 else None
            if of == "request" and key in ("url", "method"):
                (self.url if key == "url" else self.method).add(name.get("id"))
            elif of == "parsed" and key == "pathname":
                self.url.add(name.get("id"))

    def _bind(self, name, pattern, value) -> None:
        kind = self.kind(value)
        if name and kind:
            getattr(self, kind).add(name)
        elif pattern and kind in ("request", "parsed"):
            self.pattern(pattern, kind)

    def kind(self, e, depth=0) -> str | None:
        """"request" | "url" (the URL or its path) | "method" | "parsed", or None."""
        while isinstance(e, dict) and (e.get("k") == "await" or e.get("k") == "bin" and e.get("op") in ("||", "??")):
            e = e.get("e") if e["k"] == "await" else e.get("l")
        if not isinstance(e, dict) or depth > _MAX_CHAIN:
            return None
        k = e.get("k")
        if k == "name":
            return next((x for x in ("request", "url", "method", "parsed") if e.get("id") in getattr(self, x)), None)
        if k == "member":
            base = e.get("obj") or {}
            of = self.kind(base, depth + 1)
            if of == "request" and e.get("prop") in ("url", "method"):
                return e["prop"]
            if of == "parsed" and e.get("prop") == "pathname":
                return "url"
            index = e.get("computed") or {}  # `req.url.split('?')[0]`
            if index.get("v") in (0, "0") and base.get("k") == "call" and prop_of(base.get("callee")) == "split" \
                    and self.kind(base["callee"].get("obj"), depth + 1) == "url":
                return "url"
            return None
        if k in ("call", "new"):
            args, callee = e.get("args") or [], e.get("callee") or {}
            if not args or self.kind(args[0], depth + 1) != "url":
                return None
            if k == "new":
                return "parsed" if callee.get("id") == "URL" else None
            parsers = origins(self.model, self.rel, callee, self.fn)
            return "parsed" if any(o.key in _PARSERS or o.key == "npm:parseurl#default" for o in parsers) else None
        return None


def _literal(e) -> str | None:
    if e.get("k") == "str":
        v = e.get("v", "")
    elif e.get("k") == "tpl" and not e.get("tag") and all(isinstance(p, str) for p in e.get("parts") or []):
        v = "".join(e.get("parts") or [])
    else:
        return None
    return v if v.startswith("/") else None


def _methods_of(url: _Url, e) -> set | None:
    """The methods condition `e` requires: a comparison of the method, or an `||` of them."""
    found: set = set()
    todo = [e]
    while todo:
        n = todo.pop()
        if n.get("k") == "bin" and n.get("op") == "||":
            todo += [n.get("l") or {}, n.get("r") or {}]
            continue
        if n.get("k") != "bin" or n.get("op") not in ("===", "=="):
            return None
        pair = [n.get("l") or {}, n.get("r") or {}]
        value = next((x["v"] for x in pair if x.get("k") == "str"), None)
        if value is None or not any(url.kind(x) == "method" for x in pair):
            return None
        found.add(value.upper())
    return found


def _compared(url: _Url, body, found: dict) -> None:
    """Note in `found` ({path: methods, None for all}) what `body` compares the URL with."""

    def add(path, methods):
        if path is None:
            return
        if path not in found:
            found[path] = None if methods is None else set(methods)
        elif methods is None or found[path] is None:
            found[path] = None
        else:
            found[path] |= methods

    # (node, the methods the conditions around it in its `&&` require, may those be narrowed)
    stack = [(body, None, True)]
    while stack:
        node, methods, narrow = stack.pop()
        if isinstance(node, list):
            stack += [(v, methods, narrow) for v in node]
            continue
        if not isinstance(node, dict):
            continue
        k, op = node.get("k"), node.get("op")
        if k == "bin" and op == "&&":
            parts, todo = [], [node]
            while todo:
                n = todo.pop()
                if n.get("k") == "bin" and n.get("op") == "&&":
                    todo += [n.get("r") or {}, n.get("l") or {}]
                else:
                    parts.append(n)
            required = [m for m in (_methods_of(url, p) for p in parts) if m]
            here = set.intersection(*required) if required and narrow else methods
            stack += [(p, here or None, narrow) for p in parts]
            continue
        if k == "bin" and op in ("===", "=="):
            left, right = node.get("l") or {}, node.get("r") or {}
            for a, b in ((left, right), (right, left)):
                if url.kind(a) == "url":
                    add(_literal(b), methods)
        elif k == "switch" and url.kind(node.get("e")) == "url":
            for case in node.get("cases") or []:
                add(_literal(case.get("test") or {}), None)
        elif k == "call":
            callee, args = node.get("callee") or {}, node.get("args") or []
            if prop_of(callee) == "startsWith" and args and url.kind(callee.get("obj")) == "url":
                add(_literal(args[0]), methods)
        if k in ("unary", "cond") or k == "bin" or k == "call":
            narrow_below = narrow and not (k == "unary" and op == "!")
            below = methods if k == "call" else None
        else:
            narrow_below, below = narrow, methods
        stack += [(v, below, narrow_below) for v in node.values() if isinstance(v, (dict, list))]


def _url_paths(model, rel, f) -> dict:
    """{path: methods or None} the handler `f` and the functions it hands the request to compare."""
    found: dict = {}
    if not f.params:
        return found
    first = f.params[0]
    todo, seen = [(rel, f, {first.name} - {None}, first.pattern, {}, 0)], set()
    while todo:
        rel, f, requests, pattern, inherited, depth = todo.pop()
        key = (rel, f.id, frozenset(requests), depth)
        if key in seen:
            continue
        seen.add(key)
        url = _Url(model, rel, f, requests, inherited)
        url.pattern(pattern, "request")
        _compared(url, f.body, found)
        for n in nodes(f.body):
            if n.get("k") == "func":  # a callback sees the names around it
                inner = model.ir[rel].function(n.get("ref"))
                if inner is not None:
                    todo.append((rel, inner, url.request - {p.name for p in inner.params}, None, url.state(), depth))
            if n.get("k") != "call" or depth >= _MAX_DEPTH:
                continue
            at = [(i, a) for i, a in enumerate(n.get("args") or []) if url.kind(a) == "request"]
            if not at:
                continue
            hit = resolve_function(model, rel, n.get("callee") or {}, f)
            if hit is None:
                continue
            grel, g = hit
            for i, _ in at:
                if i < len(g.params):
                    p = g.params[i]
                    todo.append((grel, g, {p.name} - {None}, p.pattern, {}, depth + 1))
    return found


# -- routes -------------------------------------------------------------------

def discover(model) -> tuple[list[Route], NodeContext]:
    """(routes, which they are) of the plain Node servers of the model."""
    routes: list[Route] = []
    for server in _servers(model):
        for rel, fn, expr in server.handlers:
            meta = {"framework": "node", "api_surface": True, "handler_fid": None, "router_unresolved": True}
            source = start = end = None
            extra: list = []
            paths: dict = {}
            name = "<too deeply nested>"
            try:
                name = text_of(expr)
                resolved = resolve_handler(model, rel, expr, fn)
                if resolved is None:
                    meta["handler_unresolved"] = True
                else:
                    source, f = resolved.file, resolved.fn
                    start, end = f.line, f.end_line or f.line
                    meta["handler_fid"] = f.id
                    extra = request_fields(model, source, f)
                    paths = _url_paths(model, source, f)
            except RecursionError:  # the server is listed all the same
                auth.too_deep(model, server.file, server.line)
                if meta["handler_fid"] is None:
                    meta["handler_unresolved"] = True
            for path, methods in [("*", None)] + sorted(paths.items()):
                routes.append(Route(
                    path=path, methods=sorted(methods) if methods else list(_ALL), handler_name=name,
                    file=server.file, line=server.line, raw_snippet=f"createServer({path!r})"[:120],
                    source_file=source, source_start_line=start, source_end_line=end, extra_param_names=list(extra),
                    meta=dict(meta)))
    return routes, NodeContext({id(r) for r in routes})


def resolve(model, route: Route, ctx: NodeContext) -> AuthState:
    """Always `unknown`: what a plain request handler checks is not read."""
    why = "a plain Node request handler; what it checks is not read"
    return auth.record(route, AuthState("unknown", why, [why], [route.file]), [])


def never(model, ctx: NodeContext) -> list:
    return []


# -- packages that are not modelled -------------------------------------------

def _imports_framework(model, rel) -> bool:
    for i in model.ir[rel].imports:
        parts = i.spec.split("/")
        name = "/".join(parts[:2 if i.spec.startswith("@") else 1])
        if name in _FRAMEWORKS:
            return True
    return False


def _unrecognised(model) -> list[tuple[Package | None, str, str, int]]:
    """(package, why, the file and line to report it on) of each package that is not recognised."""
    recognised = {pkg.rel for pkg in model.packages if pkg.deps & _FRAMEWORKS}
    for rel in model.ir:
        pkg = package_of(model, rel)
        if pkg is not None and not unrun(model, rel, is_test_file) and _imports_framework(model, rel):
            recognised.add(pkg.rel)
    found: dict = {}  # package rel or None -> (package, [why], file, line)

    def add(pkg, why, file, line):
        key = None if pkg is None else pkg.rel
        if pkg is not None and pkg.rel in recognised:
            return
        entry = found.get(key)
        if entry is None:
            if pkg is not None:
                file, line = f"{pkg.rel}/package.json" if pkg.rel else "package.json", 1
            entry = found[key] = (pkg, [], file, line)
        if why not in entry[1]:
            entry[1].append(why)

    for pkg in model.packages:
        for name in _UNMODELLED:
            if name in pkg.deps:
                add(pkg, f"it depends on {name}, which the engine does not model", "package.json", 1)
    for server in _servers(model):
        if is_test_code(server.file):  # not the product's: no reason to report its package
            continue
        pkg = package_of(model, server.file)
        add(pkg, f"it makes a server with createServer() ({server.file}:{server.line})", server.file, server.line)
    return [(pkg, "; ".join(why), file, line)
            for pkg, why, file, line in (found[k] for k in sorted(found, key=lambda x: (x is not None, x or "")))]


def unrecognised(model) -> list[tuple[Package | None, str]]:
    return [(pkg, why) for pkg, why, _, _ in _unrecognised(model)]
