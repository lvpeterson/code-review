"""Where request data comes from: the objects a route handler or middleware is given, per framework,
and the decorated parameters of NestJS."""
from __future__ import annotations

import re

from checks.jsengine import taint_values as V
from checks.jsengine.bindings import origins, export_origins
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import iter_calls

# request kind -> property -> shape of what is read
_PROPS = {
    "express": {"query": V.ANY, "body": V.ANY, "params": V.STRMAP, "headers": V.STRMAP, "cookies": V.ANY,
                "signedCookies": V.ANY, "path": V.TEXT, "originalUrl": V.TEXT, "url": V.TEXT, "hostname": V.TEXT,
                "host": V.TEXT, "ip": V.TEXT, "ips": V.STRMAP, "subdomains": V.STRMAP, "files": V.ANY, "file": V.ANY,
                "rawBody": V.ANY, "rawHeaders": V.STRMAP},
    "fastify": {"query": V.ANY, "body": V.ANY, "params": V.STRMAP, "headers": V.STRMAP, "cookies": V.STRMAP,
                "signedCookies": V.STRMAP, "url": V.TEXT, "originalUrl": V.TEXT, "hostname": V.TEXT,
                "host": V.TEXT, "ip": V.TEXT, "ips": V.STRMAP},
    "node": {"url": V.TEXT, "headers": V.STRMAP, "rawHeaders": V.STRMAP},
    "koa": {"query": V.ANY, "params": V.STRMAP, "headers": V.STRMAP, "header": V.STRMAP, "url": V.TEXT,
            "originalUrl": V.TEXT, "path": V.TEXT, "querystring": V.TEXT, "search": V.TEXT, "host": V.TEXT,
            "hostname": V.TEXT, "ip": V.TEXT, "href": V.TEXT},
    "koa.request": {"body": V.ANY, "files": V.ANY, "query": V.ANY, "headers": V.STRMAP, "header": V.STRMAP,
                    "url": V.TEXT, "originalUrl": V.TEXT, "path": V.TEXT, "querystring": V.TEXT, "search": V.TEXT,
                    "host": V.TEXT, "hostname": V.TEXT, "ip": V.TEXT, "href": V.TEXT},
    "hono": {},
    "hono.req": {"url": V.TEXT, "path": V.TEXT},
    "web": {"url": V.TEXT, "nextUrl": V.ANY, "headers": V.ANY, "cookies": V.ANY, "body": V.ANY, "ip": V.TEXT},
}
# request kind -> method that returns request data
_CALLS = {
    "express": {"get": V.TEXT, "header": V.TEXT, "param": V.ANY},
    "koa": {"get": V.TEXT},
    "koa.request": {"get": V.TEXT},
    "hono.req": {"query": V.ANY, "queries": V.ANY, "param": V.STRMAP, "header": V.STRMAP, "json": V.ANY,
                 "parseBody": V.ANY, "formData": V.ANY, "text": V.TEXT, "arrayBuffer": V.ANY, "blob": V.ANY},
    "fastify": {"file": V.ANY, "files": V.ANY, "parts": V.ANY},
    "web": {"json": V.ANY, "formData": V.ANY, "text": V.TEXT, "arrayBuffer": V.ANY, "blob": V.ANY},
}
SYMBOLS = {"express": ("express", ("Request",)), "koa": ("koa", ("Context",)), "hono": ("hono", ("Context",)),
           "fastify": ("fastify", ("Request",)), "web": ("next", ("Request",)), "next": ("next", ("Request",))}
RESPONSES = {"express": ("express", ("Response",)), "fastify": ("fastify", ("Reply",)),
             "next": ("next", ("Response",)), "node": ("http", ("ServerResponse",))}


class Request:
    """A request object. Its `attrs` are what other code (middleware) stored on it."""

    def __init__(self, kind: str, name: str, at: tuple, doubts=frozenset(), attrs=None, wrap=None):
        self.kind, self.name, self.at, self.doubts = kind, name, at, frozenset(doubts)
        self.attrs = attrs  # (property) -> Val or None
        self.wrap = wrap  # applied to every trace read (a change made to the whole object)

    def reads(self, prop: str) -> bool:
        """Is `prop` a part of the request the client writes?"""
        return prop in _PROPS.get("express" if self.kind == "next" else self.kind, {})

    def _read(self, text: str, shape: str, line: int | None = None) -> V.Val:
        file, at_line = self.at
        t = V.Trace(("s", text), (file, line or at_line, text), shape=shape, doubts=self.doubts,
                    steps=((file, line or at_line, f"request data read from `{text}`"),))
        if self.wrap:
            t = self.wrap(t)
        return V.traced(t) if t else V.CONST

    def _child(self, kind: str, name: str) -> "Request":
        return Request(kind, name, self.at, self.doubts, self.attrs, self.wrap)

    def member(self, prop: str) -> V.Val:
        kind = "express" if self.kind == "next" else self.kind
        if kind == "koa" and prop == "request":
            return V.Val(obj=self._child("koa.request", f"{self.name}.request"))
        if kind == "koa" and prop == "req" or kind == "fastify" and prop == "raw" or kind == "hono.req" and prop == "raw":
            return V.Val(obj=self._child("web" if kind == "hono.req" else "node", f"{self.name}.{prop}"))
        if kind == "koa" and prop == "response":
            return V.Val(obj=self._child("koa.response", f"{self.name}.response"),
                         syms=frozenset([("koa", ("Context", "response"))]))
        if kind == "koa" and prop == "res":
            return V.Val(syms=frozenset([RESPONSES["node"]]))
        if kind == "hono" and prop == "req":
            return V.Val(obj=self._child("hono.req", f"{self.name}.req"))
        if kind in ("koa", "koa.request") and prop == "cookies":
            return V.Val(obj=self._child("koa.cookies", f"{self.name}.cookies"))
        shape = _PROPS.get(kind, {}).get(prop)
        stored = self.attrs(prop) if self.attrs else None
        if shape is not None:
            got = self._read(f"{self.name}.{prop}", shape)
            if stored is None:
                return got
            why = f"other code that runs on the request replaces `{self.name}.{prop}`"
            return V.join(V.doubt(got, why), stored)
        why = f"`{self.name}.{prop}` is not one of the parts of the request the client writes"
        return stored if stored is not None else V.unknown(why)

    def call(self, method: str, args: list, line: int) -> V.Val | None:
        """What `request.method(...)` returns; None when it is not a read of the request."""
        kind = "express" if self.kind == "next" else self.kind
        if kind == "koa.cookies" and method == "get":
            return self._read(f"{self.name}.get(...)", V.TEXT, line)
        if kind == "hono.req" and method == "valid":
            doubts = self.doubts | {"the value was checked by a validator, whose limits are not read"}
            return Request(self.kind, self.name, self.at, doubts)._read(f"{self.name}.valid(...)", V.ANY, line)
        shape = _CALLS.get(kind, {}).get(method)
        if shape is None:
            return None
        literal = args[0].lit if args and isinstance(args[0].lit, str) else None
        if literal is not None and shape == V.STRMAP:
            shape = V.TEXT
        arg = f"'{literal}'" if literal is not None else ""
        return self._read(f"{self.name}.{method}({arg})", shape, line)

    def receiver(self, method: str) -> tuple | None:
        """The symbol of `method` called on a Koa or Hono context, which is also the response."""
        if self.kind in ("koa", "koa.response", "hono"):
            spec, path = SYMBOLS["hono" if self.kind == "hono" else "koa"]
            return spec, path + (("response",) if self.kind == "koa.response" else ()) + (method,)
        return None

    def whole(self) -> V.Val:
        return self._read(self.name, V.ANY)

    def mapped(self, fn) -> "Request":
        old = self.wrap
        wrap = fn if old is None else lambda t: (lambda got: fn(got) if got else None)(old(t))
        return Request(self.kind, self.name, self.at, self.doubts, self.attrs, wrap)


def is_response(v: V.Val) -> bool:
    return any(s in v.syms for s in RESPONSES.values())


def source(file: str, line: int, text: str, shape=V.ANY, doubts=(), clean=()) -> V.Val:
    return V.traced(V.Trace(("s", text), (file, line, text), shape=shape, clean=frozenset(clean),
                            doubts=frozenset(doubts),
                            steps=((file, line, f"request data read from `{text}`"),)))


# -- which functions handle requests --------------------------------------------------

_FRAMEWORK_SPECS = {"express": "express", "hono": "hono", "koa": "koa", "koa-router": "koa", "@koa/router": "koa",
                    "fastify": "fastify"}
_REGISTER = {"use", "get", "post", "put", "patch", "delete", "del", "all", "options", "head", "addHook", "route"}
_HOOKS = {"onRequest", "preParsing", "preValidation", "preHandler", "handler", "preSerialization", "wsHandler"}
_CHECKS = ("valid", "schema", "sanitiz", "celebrate", "check", "escape")


def _framework_of(model, rel: str, expr: dict, fn) -> str | None:
    for o in origins(model, rel, expr, fn):
        while o is not None:
            if o.key.startswith("npm:"):
                spec = o.key[4:].rpartition("#")[0]
                if spec in _FRAMEWORK_SPECS:
                    return _FRAMEWORK_SPECS[spec]
            o = o.base
    return None


class Entry:
    """A function that is given a request."""

    def __init__(self, framework: str, kind: str = "", doubts=()):
        self.framework, self.kind = framework, kind
        self.doubts = frozenset(doubts)


def entries(model, routes: list) -> dict:
    """{function id: Entry} of the handlers of the routes and of the middleware of the frameworks."""
    out: dict = {}

    def put(fid, entry):
        old = out.get(fid)
        if old is None or len(entry.doubts) < len(old.doubts):
            out[fid] = entry

    for route in routes:
        fid, rel = route.meta.get("handler_fid"), route.source_file
        if not fid or rel not in model.ir:
            continue
        framework = route.meta.get("framework") or "express"
        doubts = set()
        if route.meta.get("unmounted"):
            doubts.add("the router of this handler is not mounted on any app")
        for name in route.auth_decorators or []:
            if any(word in name.lower() for word in _CHECKS):
                doubts.add(f"`{name}` runs before the handler and may check the request")
        if route.meta.get("schema"):
            doubts.add("the route has a schema, whose limits are not read")
        kind = route.meta.get("kind") or ""
        if kind == "page" and route.handler_name == "getServerSideProps":
            kind = "server_props"
        put(fid, Entry(framework, kind, doubts))
        if framework == "nextjs" and route.meta.get("kind") == "page":
            static = doubts | {"the values a static page is built for may be limited by `getStaticPaths`"}
            for o in export_origins(model, rel, "getStaticProps") or []:
                if o.kind == "func":
                    put(o.key, Entry(framework, "static_props", static))

    for rel in sorted(model.ir):
        for fn in model.ir[rel].functions:
            for call in iter_calls(fn):
                callee = call.get("callee") or {}
                if call["k"] != "call" or callee.get("k") != "member" or callee.get("prop") not in _REGISTER:
                    continue
                args = []
                for a in call.get("args") or []:
                    if a.get("k") == "arr":
                        args += a.get("items") or []
                    elif a.get("k") == "obj":
                        args += [p["value"] for p in a.get("props") or [] if p.get("key") in _HOOKS]
                    else:
                        args.append(a)
                args = [a for a in args if a.get("k") in ("func", "name", "member", "call")]
                if not args:
                    continue
                framework = _framework_of(model, rel, callee["obj"], fn)
                if framework is None:
                    continue
                for a in args:
                    hit = resolve_handler(model, rel, a, fn)
                    if hit is not None and hit.fn.id not in out:
                        put(hit.fn.id, Entry(framework, "middleware"))
    return out


# -- parameters of a handler -----------------------------------------------------------

def handler_params(entry: Entry, rel: str, fn, attrs) -> dict:
    """{parameter index: Val} for a function that is given a request."""
    at = (rel, fn.line)
    kind = entry.framework
    name = lambda i, default: fn.params[i].name or default
    out: dict = {}

    def request(i, rkind, default):
        if i < len(fn.params):
            out[i] = V.Val(obj=Request(rkind, name(i, default), at, entry.doubts, attrs),
                           syms=frozenset([SYMBOLS[rkind]]) if rkind in SYMBOLS else frozenset())

    def response(i, rkind):
        if i < len(fn.params):
            out[i] = V.Val(syms=frozenset([RESPONSES[rkind]]))

    if kind in ("express", "node", "fastify"):
        first = 1 if kind == "express" and len(fn.params) == 4 else 0
        request(first, kind, "req")
        response(first + 1, kind)
    elif kind in ("koa", "hono"):
        request(0, kind, "ctx" if kind == "koa" else "c")
    elif kind == "nextjs":
        if entry.kind == "pages_api":
            request(0, "next", "req")
            response(1, "next")
        elif entry.kind == "server_props":
            if fn.params:
                given = _props(fn.params[0].name or "context", at, entry.doubts, ("params", "query"))
                req = Request("next", f"{fn.params[0].name or 'context'}.req", at, entry.doubts, attrs)
                url = source(rel, fn.line, f"{fn.params[0].name or 'context'}.resolvedUrl", V.TEXT, entry.doubts)
                out[0] = given.with_(fields={**given.fields, "req": V.Val(obj=req), "resolvedUrl": url})
        elif entry.kind == "static_props":
            if fn.params:
                out[0] = _props(fn.params[0].name or "context", at, entry.doubts, ("params",))
        elif entry.kind == "page":
            if fn.params:
                out[0] = _props(fn.params[0].name or "props", at, entry.doubts, ("params", "searchParams"))
        elif entry.kind == "action":
            for i, p in enumerate(fn.params):
                out[i] = source(rel, fn.line, p.name or "the action argument", doubts=entry.doubts)
        else:
            request(0, "web", "request")
            if len(fn.params) > 1:
                out[1] = _props(fn.params[1].name or "context", at, entry.doubts, ("params",))
    return out


def _props(name: str, at: tuple, doubts, keys) -> V.Val:
    fields = {k: source(at[0], at[1], f"{name}.{k}", V.STRMAP if k == "params" else V.ANY, doubts) for k in keys}
    return V.Val(fields=fields, unk=f"`{name}` comes from the framework")


_NEST_SOURCES = {"Body": V.ANY, "Query": V.ANY, "Param": V.STRMAP, "Headers": V.STRMAP, "UploadedFile": V.ANY,
                 "UploadedFiles": V.ANY, "Ip": V.TEXT, "HostParam": V.STRMAP, "Args": V.ANY, "MessageBody": V.ANY}
_NEST_PACKAGES = ("@nestjs/common", "@nestjs/graphql", "@nestjs/websockets")
_NEST_UNRELATED = {"Res", "Response", "Next", "Session", "CurrentUser", "User", "Context", "Info", "Parent",
                   "ConnectedSocket", "Inject"}
_CONVERTING = ("ParseIntPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseFloatPipe", "ParseEnumPipe",
               "ParseDatePipe", "ParseArrayPipe")


def decorated(rel: str, fn, param, decorator_names, checked_type, lines=(), keep_converted=False) -> V.Val | None:
    """The value of a NestJS parameter. `decorator_names(d)` gives (decorator name, package or None),
    `checked_type(name)` says whether the class of that name has validation decorators."""
    for d in param.decorators:
        name, package = decorator_names(d)
        label = f"@{name}() {param.name or 'argument'}"
        line = d.get("line") or fn.line
        if package in _NEST_PACKAGES and name in ("Req", "Request"):
            return V.Val(obj=Request("express", param.name or "req", (rel, line)),
                         syms=frozenset([SYMBOLS["express"]]))
        if package in _NEST_PACKAGES and name in ("Res", "Response"):
            # the frontends give no type for a class they cannot load, so the source is read too
            written = "\n".join(lines[fn.line - 1:fn.end_line or fn.line])
            typed = param.type == "FastifyReply" or re.search(rf"\b{param.name}\??\s*:\s*FastifyReply\b", written)
            kind = "fastify" if typed else "express"
            return V.Val(syms=frozenset([RESPONSES[kind]]))
        if package in _NEST_PACKAGES and name in _NEST_UNRELATED or name in _NEST_UNRELATED and package is None:
            return None
        known = package in _NEST_PACKAGES and name in _NEST_SOURCES
        doubts, clean = set(), set()
        if not known:
            doubts.add(f"what the decorator `{name}` passes is not known")
        args = list(d.get("args") or [])
        key = None
        if args and args[0].get("k") == "str":
            key = args.pop(0)["v"]
        shape = _NEST_SOURCES.get(name, V.ANY)
        if key is not None and shape == V.STRMAP:
            shape = V.TEXT
        for a in args:
            pipe = a.get("callee") if a.get("k") in ("new", "call") else a
            pipe_name = (pipe or {}).get("id") or (pipe or {}).get("prop") or "a pipe"
            if pipe_name in _CONVERTING and pipe_name != "ParseArrayPipe":
                if not keep_converted:
                    clean.add("*")
            else:
                doubts.add(f"`{pipe_name}` may check or change the value")
        type_name = (param.type or "").strip()
        if type_name in ("number", "boolean", "Number", "Boolean") and not clean:
            doubts.add(f"the parameter is declared `{type_name}`; a validation pipe may convert it")
        if checked_type(type_name):
            doubts.add(f"`{type_name}` has validation rules, whose limits are not read")
        return source(rel, line, label, shape, doubts, clean)
    return None
