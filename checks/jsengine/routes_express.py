"""Express route discovery on the JS IR; the machinery is framework-neutral.

`FrameworkSpec` captures what differs between frameworks (what an app/router
origin is, which calls register routes, mounts or middleware, how a prefix-making
call like Hono's `basePath` derives a new identity); `routes_hono` supplies its
own spec and reuses everything here.

An app or router is a value whose origin is a call of `express()` or
`express.Router()` (any import style, any variable name, any file or factory
function). Every call of a verb / `route` / `use` on such a value is recorded as
a `RouterEvent`; routes are then composed by walking mounts from the root app
down. Values whose origin is unknown or not an express router (a supertest
agent named `app`, say) are never routes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Callable

from checks.jsengine import inventory, objuse, once
from checks.jsengine.bindings import CREATIONS, Origin, object_identity, origins
from checks.jsengine.common import call_sites, is_test_file, request_fields, route_gap, text_of, unrun
from checks.jsengine.exprs import is_name, literal_bool, nodes
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.options import UNREADABLE, option_sets
from core.models import Route
from core.paths import join_path_segments

ROUTER_KEYS = ("npm:express#default", "npm:express#Router")
APP_KEY = "npm:express#default"
_PLAIN_PREFIX = re.compile(r"/[A-Za-z0-9_~/-]*")
_CREATORS = {"express", "Router", "Hono"}

VERBS = {
    "get": ["GET"], "post": ["POST"], "put": ["PUT"], "patch": ["PATCH"],
    "delete": ["DELETE"], "options": ["OPTIONS"], "head": ["HEAD"],
    "all": ["GET", "POST", "PUT", "PATCH", "DELETE"],
}
_DYNAMIC = "<dynamic>"
_TEST_NOTE = "route registrations in test files are not listed"
_PATHLESS_NOTE = "routes on a router used more than once are listed without their full path"


@dataclass
class RouterEvent:
    router: str
    order: tuple[str, int, int]
    kind: str  # use | route | mount
    path: str | None
    args: list[dict]
    file: str
    line: int
    fn_file: str
    fn: FunctionIR
    verb: str = ""  # route events: the HTTP verb method name (`all`, `get`, ...)
    methods: list[str] | None = None  # route events: explicit methods (Hono `on`), else VERBS[verb]
    children: list[str] = field(default_factory=list)  # mount events: child router identities
    meta: dict = field(default_factory=dict)  # path_regex, path_dynamic, router_ambiguous
    site: dict | None = field(default=None, compare=False, repr=False)  # the registering call expr
    koa: bool = False  # the event belongs to a framework whose middleware takes a context and `next`
    own: str = ""  # the prefix the router gives its own routes and what is mounted on it
    inventory: str = ""  # route events: it serves documentation or GraphQL (see `inventory`)
    stands_for: bool = False  # ... and was made from the `use` call that mounts that
    # route events: served at every path under this mount prefix that ends in the path of the event
    ends: str | None = None


@dataclass(frozen=True)
class FrameworkSpec:
    framework: str
    is_router: Callable  # (Origin) -> bool: an app or router instance
    is_app: Callable  # (Origin) -> bool: a root app (routes under other roots are unmounted)
    route_shape: Callable  # (prop, args) -> None | (methods|None, method flags, path expr, handlers)
    api_surface: Callable  # (FunctionIR) -> bool
    event_props: frozenset  # calls on a router that may become events
    use_mounts: bool = True  # `use(path, router)` is a mount (Express); else `use` is only middleware
    mount_prop: str | None = None  # method that is always a mount: `route(prefix, sub)` (Hono)
    derive_prop: str | None = None  # method returning a new identity with a prefix (Hono `basePath`)
    passthrough: frozenset = frozenset()  # methods that return their receiver (Hono chaining)
    route_chain: bool = False  # `<r>.route(p).get(a)` chains (Express)
    mount_via: frozenset = frozenset()  # methods whose result mounts their receiver (`router.routes()`)
    mount_fns: frozenset = frozenset()  # npm symbols `f(prefix?, target)`
    compose_fns: frozenset = frozenset()  # npm symbols taking an array that runs in sequence
    own_prefix: Callable | None = None  # (ctx, Origin) -> [(text, flags)]
    route_args: Callable | None = None  # (ctx, rel, fn, prop, args) -> the arguments route_shape reads


def _express_shape(prop, args):
    if prop not in VERBS or len(args) < 2:
        return None  # app.get('setting') is a settings getter
    return None, {}, args[0], args[1:]


def _express_is_router(o) -> bool:
    return o.kind == "call" and o.key in ROUTER_KEYS


CREATIONS.append(_express_is_router)


# -- expression helpers ---------------------------------------------------------

def _path_one(e) -> tuple[str, dict]:
    k = e.get("k")
    if k == "str":
        return e.get("v", ""), {}
    if k == "tpl" and not e.get("tag") and all(isinstance(p, str) for p in e.get("parts") or []):
        return "".join(e.get("parts") or []), {}
    if k == "regex":
        return str(e.get("v")), {"path_regex": True}
    return _DYNAMIC, {"path_dynamic": True}


def _is_path_like(e) -> bool:
    k = e.get("k")
    return k in ("str", "regex", "arr") or (k == "tpl" and not e.get("tag"))


def _paths(e) -> list[tuple[str, dict]]:
    if e.get("k") == "arr":
        items = [_path_one(i) for i in e.get("items") or []]
        return items or [(_DYNAMIC, {"path_dynamic": True})]
    return [_path_one(e)]


# -- receivers ------------------------------------------------------------------

@dataclass
class _Ctx:
    """Per-discover state."""

    model: object
    spec: FrameworkSpec


def _param_args(ctx, o):
    """[(rel, fn, argument expr)] passed for parameter `o` at each call site of its function."""
    fid, _, name = o.key.rpartition(":")
    target = ctx.model.ir.get(o.file)
    f = target.function(fid) if target else None
    if f is None:
        return []
    idx = next((i for i, p in enumerate(f.params) if p.name == name), None)
    if idx is None:
        return []
    out = []
    for rel, fn, c in call_sites(ctx.model, o.file, fid):
        args = c.get("args") or []
        if idx < len(args):
            out.append((rel, fn, args[idx]))
    return out


def _derive(o: Origin, base: Origin) -> Origin:
    """The `method` origin `o` re-based on a resolved router origin."""
    return Origin("method", o.key, o.file, o.line, base, o.arg, o.site)


def _classify(ctx, found, follow_params=True):
    """(router origins, unresolved param origins, other origins present) for a list of
    origins. A param is resolved through the call sites of its function (one level:
    `follow_params` is off for the arguments found there); a method that returns its
    receiver passes through, one that derives a new identity re-bases on the receiver."""
    spec = ctx.spec
    routers, empty, other = [], [], False
    for o in found:
        if spec.is_router(o):
            routers.append(o)
        elif o.kind == "param":
            if not follow_params:
                continue
            got = _param_routers(ctx, o)
            if got:
                routers += got
            else:
                empty.append(o)
        elif o.kind == "method" and o.base is not None and o.key in spec.passthrough:
            r, e, m = _classify(ctx, [o.base], follow_params)
            routers, empty, other = routers + r, empty + e, other or m
        elif o.kind == "method" and o.base is not None and o.key == spec.derive_prop:
            r, e, m = _classify(ctx, [o.base], follow_params)
            routers += [_derive(o, x) for x in r]
            empty += [_derive(o, x) for x in e]
            other = other or m
        else:
            other = True
    return list(dict.fromkeys(routers)), empty, other


def _param_routers(ctx, o):
    """Routers passed for parameter `o` at every call site of its function (one level)."""
    out = []
    for rel, fn, a in _param_args(ctx, o):
        out += _classify(ctx, origins(ctx.model, rel, a, fn), follow_params=False)[0]
    return out


def _router_origins(ctx, file, expr, fn):
    """(router origins, receiver had other origins too, unresolved param origins).
    A param receiver is resolved through the call sites of its function."""
    routers, empty, other = _classify(ctx, origins(ctx.model, file, expr, fn))
    unresolved = [] if routers else empty
    return routers, other or (bool(routers) and bool(empty)), unresolved


def _one_of_several(ctx, file, expr, fn) -> bool:
    """May the receiver, in one evaluation, be a router other than the one an event is recorded
    on? The routers a parameter is given by different calls are not such a case: each call has its
    own."""
    found = origins(ctx.model, file, expr, fn)
    if len(found) == 1 and found[0].kind == "param":
        given = [_classify(ctx, origins(ctx.model, rel, a, sfn), follow_params=False)
                 for rel, sfn, a in _param_args(ctx, found[0])]
    else:
        given = [_classify(ctx, found)]
    return any(len(routers) > 1 or routers and (empty or other) for routers, empty, other in given)


def _chain_base(expr):
    """For `<r>.route(p).get(a).put(b)` receivers: (router expr, path expr) or None."""
    cur = expr
    while cur.get("k") == "call":
        callee = cur.get("callee") or {}
        if callee.get("k") != "member":
            return None
        prop = callee.get("prop")
        if prop == "route":
            args = cur.get("args") or []
            return (callee["obj"], args[0]) if args else None
        if prop not in VERBS:
            return None
        cur = callee["obj"]
    return None



# -- event collection -----------------------------------------------------------

def _post_order(fn: FunctionIR) -> dict[int, int]:
    """id(call/new expr) -> position in a per-function post-order walk (callee
    before arguments before the call itself), so a chain reads in source order."""
    pos: dict[int, int] = {}

    stack = [(fn.body, False)]  # not recursion: source can nest deeper than the recursion limit
    while stack:
        n, inside_done = stack.pop()
        if inside_done:
            pos[id(n)] = len(pos)
            continue
        if isinstance(n, dict):
            if n.get("k") in ("call", "new"):
                stack.append((n, True))
            inner = n.values()
        else:
            inner = n
        stack.extend((v, False) for v in reversed(list(inner)) if isinstance(v, (dict, list)))
    return pos


def _collect_events(model, spec):
    ctx = _Ctx(model, spec)
    events: dict[str, list[RouterEvent]] = {}
    app_ids: set[str] = set()
    skipped = model.cache.setdefault("js_test_routes", set())
    for rel in sorted(model.ir):
        # a test file that no scanned file loads is not part of the app
        unloaded = unrun(model, rel, is_test_file)
        counter = 0
        for fn in model.ir[rel].functions:
            pos = _post_order(fn)
            base = counter
            counter += len(pos)
            for c in iter_calls(fn):
                if c["k"] != "call":
                    continue
                callee = c.get("callee") or {}
                if callee.get("k") != "member":
                    continue
                prop = callee.get("prop")
                if prop not in spec.event_props:
                    continue
                order = (rel, c.get("line", 0), base + pos.get(id(c), 0))
                made = _events_for_call(ctx, rel, fn, c, prop, order)
                for ev, is_app in made + _inventory_events(ctx, rel, fn, c, prop, order, made):
                    if unloaded:
                        if ev.kind == "route":
                            skipped.add((rel, order))
                        continue
                    events.setdefault(ev.router, []).append(ev)
                    if is_app:
                        app_ids.add(ev.router)
    if skipped:  # one note per scan, whatever the number of frameworks
        model.notes[:] = [n for n in model.notes if not n.endswith(_TEST_NOTE)]
        model.notes.append(f"{len(skipped)} {_TEST_NOTE}")
    for lst in events.values():
        lst.sort(key=lambda e: e.order)
    return events, app_ids


_NODE_MODULES = frozenset((
    "assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns "
    "domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring "
    "readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads "
    "zlib").split())
# packages that read settings or build paths: nothing they give is taken for middleware
_VALUE_PACKAGES = frozenset(("config nconf dotenv convict env-var envalid env-schema "
                             "url-join urljoin join-path path-join").split())
# a member or export of a package with one of these names is a string method or reads a setting
_VALUE_NAMES = frozenset((
    "at charAt concat join match normalize padEnd padStart repeat replace replaceAll slice split substr "
    "substring toLowerCase toString toUpperCase trim trimEnd trimStart valueOf format "
    "get has getString getNumber getBoolean getValue getOrThrow").split())
_MW = object()  # marker: this alternative's first argument is middleware, not a prefix
_DYN_ALT = (_DYNAMIC, {"path_dynamic": True})


def _is_value_read(key: str) -> bool:
    """Is what `npm:<specifier>#<export>` names, or what calling it gives, a path or a setting?"""
    spec, _, export = key[4:].rpartition("#")
    if spec.startswith("node:"):
        return True
    parts = spec.split("/")
    package = "/".join(parts[:2 if spec.startswith("@") else 1])
    return (package in _NODE_MODULES or package in _VALUE_PACKAGES
            or export.rsplit(".", 1)[-1] in _VALUE_NAMES)


def _is_middleware_origin(ctx, o) -> bool:
    """Is `o` shown to be something `use` runs: a function, a router, or what a package gives?"""
    if o.kind in ("func", "class") or ctx.spec.is_router(o):
        return True
    if o.kind == "method" and o.base is not None and ctx.spec.mount_via:
        # `router.routes()`, `router.allowedMethods()`, `jwt(..).unless(..)`
        return (ctx.spec.is_router(o.base) and o.key in ctx.spec.mount_via | {"allowedMethods"}
                or o.key == "unless" and o.base.key.startswith("npm:"))
    return o.kind in ("npm", "call", "new") and o.key.startswith("npm:") and not _is_value_read(o.key)


def _shown_middleware(ctx, found) -> bool:
    """Is every value that may stand there middleware?"""
    return bool(found) and all(_is_middleware_origin(ctx, o) for o in found)


def _prefix_alts(ctx, rel, fn, e):
    """Alternatives for a non-literal first argument of several: a list of (text, flags) prefixes
    or _MW (this call passes middleware); None when it is shown to be middleware. Whatever is not
    shown to be is a path with an unknown value."""
    found = origins(ctx.model, rel, e, fn)
    if _shown_middleware(ctx, found):
        return None
    if len(found) != 1 or found[0].kind != "param":
        return [_DYN_ALT]
    alts = []
    sites = _param_args(ctx, found[0])
    if not sites:
        alts.append(_DYN_ALT)
    for srel, sfn, a in sites:
        if a.get("k") in ("str", "tpl") and _path_one(a)[1] == {}:
            alts.append(_path_one(a))
        elif _shown_middleware(ctx, origins(ctx.model, srel, a, sfn)):
            alts.append(_MW)
        else:
            alts.append(_DYN_ALT)
    uniq = []
    for x in alts:
        if x not in uniq:
            uniq.append(x)
    return uniq


def _prefix_texts(ctx, rel, fn, e):
    """[(text, flags)] for a prefix argument that is always a path (basePath)."""
    if _is_path_like(e):
        return _paths(e)
    return [x for x in _prefix_alts(ctx, rel, fn, e) or [] if x is not _MW] or [_DYN_ALT]


def _handler_shaped(ctx, rel, fn, e) -> bool:
    """Could `e` be a request handler (used where the receiver is an unresolved param)?"""
    if e.get("k") == "func":
        return True
    if e.get("k") not in ("name", "member", "call", "cond", "bin", "await"):
        return False
    return any(o.kind in ("func", "npm", "param", "unknown", "method", "prop")
               for o in origins(ctx.model, rel, e, fn))


def _on_its_line(ctx, origin) -> str:
    """`object_identity`, with a column added for a second router made on one line."""
    key = object_identity(origin)
    if origin.kind == "method" and origin.base is not None:
        key = _on_its_line(ctx, origin.base) + key[len(object_identity(origin.base)):]
    col = (origin.site or {}).get("col")
    first = ctx.model.cache.setdefault("js_identity_columns", {}).setdefault(key, col)
    return key if col == first else f"{key}@{col}"


def _identity(ctx, origin) -> str:
    """The identity of the router, noting those that may be more than one object."""
    key = _on_its_line(ctx, origin)
    ctx.model.cache.setdefault("js_router_origins", {})[key] = origin
    if once.shared(ctx.model, origin):
        ctx.model.cache.setdefault("js_shared_routers", {})[key] = origin
    return key


def _same_for_every_call(ctx, events) -> bool:
    """Is what a factory's router is given by `events` the same whatever the factory is called with?
    No when a prefix or a mounted router comes from a parameter. (A middleware that is a parameter
    proves nothing anyway.)"""
    for ev in events:
        if ev.kind == "route":
            continue
        args = (ev.site or {}).get("args") or []
        if ev.path is not None and args and not _is_path_like(args[0]):
            return False
        for a in args:
            items = a.get("items") or [] if a.get("k") == "arr" else [a]
            for x in items:
                if (x.get("k") in ("name", "member")
                        and any(o.kind == "param" for o in origins(ctx.model, ev.file, x, ev.fn))
                        and _router_origins(ctx, ev.file, x, ev.fn)[0]):
                    return False
    return True


def _maker(ctx, rel, fn, line, order, site=None):
    def make(origin, ambiguous, kind, path, flags, ev_args, verb="", children=None,
             unresolved=False, methods=None):
        meta = dict(flags)
        if ambiguous:
            meta["router_ambiguous"] = True
        if unresolved:
            meta["router_unresolved"] = True
        ev = RouterEvent(_identity(ctx, origin), order, kind, path, ev_args, rel, line, rel, fn,
                         verb=verb, methods=methods, children=children or [], meta=meta, site=site,
                         koa=bool(ctx.spec.mount_via))
        return ev, ctx.spec.is_app(origin)
    return make


def _events_for_call(ctx, rel, fn, c, prop, order):
    make = _maker(ctx, rel, fn, c.get("line", 0), order, c)
    spec = ctx.spec
    if prop == spec.derive_prop:
        return _derive_events(ctx, rel, fn, c, prop, make)
    if prop == "use" and (spec.mount_via or spec.mount_fns or spec.compose_fns):
        return _composed_use_events(ctx, rel, fn, c, make, order)
    if prop == "prefix" and spec.own_prefix is not None:
        return _prefix_events(ctx, rel, fn, c, make)
    if prop == "use" or prop == spec.mount_prop:
        return _use_events(ctx, rel, fn, c, prop, make)
    return _route_events(ctx, rel, fn, c, prop, make)


def _derive_events(ctx, rel, fn, c, prop, make):
    """`<r>.basePath(p)`: a new identity whose prefix `p` is relative to its receiver,
    recorded as a mount of the new identity on the receiver."""
    args = c.get("args") or []
    if not args:
        return []
    routers, mixed, unres = _router_origins(ctx, rel, c["callee"]["obj"], fn)
    unresolved = not routers
    arg = args[0].get("v", "") if args[0].get("k") == "str" else ""
    out = []
    for origin in routers or unres:
        child = Origin("method", prop, rel, c.get("line", 0), origin, str(arg), c)
        for text, flags in _prefix_texts(ctx, rel, fn, args[0]):
            out.append(make(origin, mixed, "mount", text, flags, [], children=[_identity(ctx, child)],
                            unresolved=unresolved))
    return out


def _middleware_list(ctx, rel, fn, args) -> bool:
    """`use([a, b])`: the only argument is a list with no path in it, and no router to mount."""
    items = args[0].get("items") or [] if len(args) == 1 and args[0].get("k") == "arr" else []
    if not items or any(i.get("k") in ("str", "tpl", "regex") for i in items):
        return False
    return not any(_router_origins(ctx, rel, i, fn)[0] for i in items)


def _use_events(ctx, rel, fn, c, prop, make):
    """`use` calls (middleware, or a mount when the spec lets `use` mount) and the
    spec's always-a-mount method."""
    spec = ctx.spec
    args = c.get("args") or []
    must_mount = prop == spec.mount_prop
    if must_mount and len(args) < 2:
        return []
    routers, mixed, unres = _router_origins(ctx, rel, c["callee"]["obj"], fn)
    if not routers and not unres:
        return []
    alts = [(None, {}, args)]
    if args and _is_path_like(args[0]) and not _middleware_list(ctx, rel, fn, args):
        alts = [(t, f, args[1:]) for t, f in _paths(args[0])]
    one_of_several = bool(routers) and _one_of_several(ctx, rel, c["callee"]["obj"], fn)
    child_ids, child_mixed = [], False
    if args and (spec.use_mounts or must_mount):
        kids, child_mixed, _ = _router_origins(ctx, rel, args[-1], fn)
        child_ids = [_identity(ctx, o) for o in kids]
    if len(args) >= 2 and not _is_path_like(args[0]):
        # `use(<non-literal>, mw...)`: unless the first argument is shown to be middleware it is a
        # prefix whose value the engine cannot read (never silently middleware: that would claim
        # the whole router). A mount method's first argument is always a prefix.
        if must_mount:
            alts = [(t, f, args[1:]) for t, f in _prefix_texts(ctx, rel, fn, args[0])]
        else:
            pa = _prefix_alts(ctx, rel, fn, args[0])
            if pa:
                alts = [(None, {}, args) if x is _MW else (x[0], x[1], args[1:]) for x in pa]
    if not routers:  # unresolved param receiver: only a router-valued mount has registration shape
        if not child_ids:
            return []
        routers, unresolved = unres, True
    else:
        unresolved = False
    out = []
    for origin in routers:
        for text, flags, rest in alts:
            if child_ids and rest:
                fl = dict(flags)
                if child_mixed:
                    fl["router_ambiguous"] = True
                out.append(make(origin, mixed, "mount", text if text is not None else "/", fl,
                                rest, children=child_ids, unresolved=unresolved))
            elif must_mount:  # a mount of something that is not a known router
                out.append(make(origin, mixed, "mount", text if text is not None else "/",
                                {**flags, "child_unresolved": True}, rest, unresolved=unresolved))
            else:
                fl = {**flags, "one_of_several": True} if one_of_several else flags
                out.append(make(origin, mixed, "use", text, fl, rest))
    return out


def _prefix_events(ctx, rel, fn, c, make):
    """`router.prefix(p)`: recorded for `own_prefix`."""
    args = c.get("args") or []
    routers, mixed, unres = _router_origins(ctx, rel, c["callee"]["obj"], fn)
    several = bool(routers) and _one_of_several(ctx, rel, c["callee"]["obj"], fn)
    out = []
    for origin in routers or unres:
        text, flags = _path_one(args[0]) if args else (_DYNAMIC, {"path_dynamic": True})
        if several:
            flags = {**flags, "one_of_several": True}
        out.append(make(origin, mixed, "prefix", text, flags, [], unresolved=not routers))
    return out


# -- `use` where a mount is what a call returns (Koa) --------------------------

def _package_call(o, keys) -> bool:
    return o.kind == "call" and o.key in keys


def _mount_prefix(e) -> tuple[str, dict]:
    """The prefix argument of a mount function; a trailing slash changes what it matches."""
    text, flags = _path_one(e)
    if flags or not text.startswith("/") or text != "/" and text.endswith("/"):
        return _DYNAMIC, {"path_dynamic": True}
    return text, {}


def _literal_items(model, rel, e):
    """The items of the array a compose function is given: written in the call, or held in a variable
    that nothing else refers to. None otherwise."""
    if e.get("k") == "name":
        found = objuse.private(model, rel, e)
        if found is None or len(found[1]) != 1:
            return None
        e = found[0]
    if e.get("k") != "arr":
        return None
    items = e.get("items") or []
    return None if any(i.get("k") == "spread" for i in items) else items


def _expand(ctx, rel, fn, e, depth=0):
    """What the middleware expression `e` of a `use` does, in the order it runs:
    ("mount", [child origins], [(prefix text, flags)], mixed) or ("mw", expr, [(prefix, flags)])."""
    spec = ctx.spec
    found = origins(ctx.model, rel, e, fn)
    if depth < 4 and found:
        via = [o for o in found if o.kind == "method" and o.key in spec.mount_via and o.base is not None]
        kids = []
        for o in via:
            kids += _classify(ctx, [o.base])[0]
        if kids:
            return [("mount", list(dict.fromkeys(kids)), [], len(via) != len(found) or len(kids) > 1)]
        if len(found) == 1 and found[0].file == rel and found[0].site is not None:
            args = found[0].site.get("args") or []
            if _package_call(found[0], spec.mount_fns) and args:
                prefix = _mount_prefix(args[0]) if len(args) > 1 else ("/", {})
                target = args[1] if len(args) > 1 else args[0]
                inner = _expand(ctx, rel, fn, target, depth + 1)
                apps = [o for o in _router_origins(ctx, rel, target, fn)[0] if spec.is_app(o)]
                if apps:  # a mount function takes an app as well as middleware
                    inner = [("mount", apps, [], False)]
                return [(x[0], x[1], [prefix] + x[2], *x[3:]) if x[0] == "mw" else
                        ("mount", x[1], [prefix] + x[2], x[3]) for x in inner]
            if _package_call(found[0], spec.compose_fns) and args:
                items = _literal_items(ctx.model, rel, args[0])
                if items is not None:
                    parts = [x for i in items for x in _expand(ctx, rel, fn, i, depth + 1)]
                    if any(x[0] == "mount" for x in parts):
                        return parts
    return [("mw", e, [])]


def _composed_use_events(ctx, rel, fn, c, make, order):
    """One event for each thing a `use` call runs, so that middleware before a router in one call
    covers it and middleware after does not."""
    spec = ctx.spec
    args = c.get("args") or []
    routers, mixed, unres = _router_origins(ctx, rel, c["callee"]["obj"], fn)
    if not args or not routers and not unres:
        return []
    alts = [(None, {}, args)]
    if _is_path_like(args[0]) and not _middleware_list(ctx, rel, fn, args):
        alts = [(t, f, args[1:]) for t, f in _paths(args[0])]
    elif len(args) >= 2 and args[0].get("k") != "spread":
        pa = _prefix_alts(ctx, rel, fn, args[0])
        if pa:
            alts = [(None, {}, args) if x is _MW else (x[0], x[1], args[1:]) for x in pa]
    one_of_several = bool(routers) and _one_of_several(ctx, rel, c["callee"]["obj"], fn)
    out = []
    for origin in routers or unres:
        app = spec.is_app(origin)
        for text, flags, rest in alts:
            if app:  # `app.use` takes one middleware; further arguments are ignored
                rest = args[:1]
                if text is not None:
                    text, flags = _DYNAMIC, {"path_dynamic": True}
            items = [x for a in rest for i in ((a.get("items") or []) if a.get("k") == "arr" else [a])
                     for x in _expand(ctx, rel, fn, i)]
            for n, item in enumerate(items):
                made = _use_item(ctx, origin, mixed, not routers, text, flags, item, one_of_several, make)
                if made is not None:
                    ev = made[0]
                    ev.order = order + (n, len(out))
                    out.append(made)
    return out


def _use_item(ctx, origin, mixed, unresolved, text, flags, item, one_of_several, make):
    kind, what, prefixes = item[0], item[1], item[2]
    fl = dict(flags)
    joined = text
    if prefixes:
        for _, f in prefixes:
            fl.update(f)
        joined = join_path_segments(*[t for t in [text, *[p for p, _ in prefixes]] if t])
        if fl.get("path_dynamic"):
            joined = _DYNAMIC
    if kind == "mw":
        if unresolved:
            return None  # an unresolved receiver: only a mounted router has registration shape
        if prefixes:
            fl["mounted_at"] = joined
            # inside a router it compares the whole request path, not the path below the router
            if not ctx.spec.is_app(origin) and any(t != "/" for t, _ in prefixes):
                fl["path_dynamic"] = True
        if one_of_several:
            fl["one_of_several"] = True
        return make(origin, mixed, "use", joined, fl, [what])
    if item[3]:
        fl["router_ambiguous"] = True
    if prefixes:
        fl["by_mount_fn"] = True
    elif not ctx.spec.is_app(origin):
        fl["copies"] = True  # a router takes a copy of what the child has now
    ev, is_app = make(origin, mixed, "mount", joined if joined is not None else "/", fl, [],
                      children=[_identity(ctx, k) for k in what], unresolved=unresolved)
    ev.args = [{"k": "null", "line": ev.line}]  # the mounted router is not middleware of the mount
    return ev, is_app


def _route_events(ctx, rel, fn, c, prop, make):
    """Verb calls: direct on a router, or on a `route()` chain."""
    spec = ctx.spec
    args = c.get("args") or []
    obj = c["callee"]["obj"]
    methods, mflags = None, {}
    routers, mixed, unres = _router_origins(ctx, rel, obj, fn)
    if routers or unres:
        if spec.route_args is not None:
            args = spec.route_args(ctx, rel, fn, prop, args)
        shape = spec.route_shape(prop, args)
        if shape is None:
            return []
        methods, mflags, path_expr, handlers = shape
        if not handlers or not (routers or _is_path_like(path_expr)):
            return []
        paths = _paths(path_expr)
        if not routers and not _handler_shaped(ctx, rel, fn, handlers[-1]):
            return []
    else:
        chain = _chain_base(obj) if spec.route_chain and prop in VERBS and args else None
        if chain is None:
            return []
        routers, mixed, unres = _router_origins(ctx, rel, chain[0], fn)
        if not routers and not unres:
            return []
        paths, handlers = _paths(chain[1]), args
        if not routers and not _handler_shaped(ctx, rel, fn, handlers[-1]):
            return []
    unresolved = not routers
    out = []
    for origin in routers or unres:
        for text, flags in paths:
            out.append(make(origin, mixed, "route", text, {**flags, **mflags}, handlers, verb=prop,
                            unresolved=unresolved, methods=methods))
    return out


# -- documentation and GraphQL mounts -------------------------------------------

def _flat(args):
    for a in args:
        yield from a.get("items") or [] if a.get("k") == "arr" else [a]


def _inventory_in(ctx, rel, fn, args):
    """(the arguments up to the first that serves documentation or GraphQL, that one, its kind)."""
    before = []
    for a in _flat(args):
        kind = inventory.of(ctx.model, rel, a, fn)
        if kind:
            return before, a, kind
        before.append(a)
    return None


def _own_middleware(ctx, rel, fn, before):
    """What stands before the mount and before its files are served: a check behind them does not
    keep the files, which hold the document, from anyone."""
    out = []
    for a in before:
        if inventory.serves(ctx.model, rel, a, fn):
            break
        out.append(a)
    return out


def _inventory_events(ctx, rel, fn, c, prop, order, made):
    """A route event for each `use` that mounts documentation or GraphQL, beside the `use` itself:
    its own middleware is what stands before it in the call. A verb route that does so is only
    marked."""
    out = []
    for ev, is_app in made:
        found = _inventory_in(ctx, rel, fn, ev.args)
        if found is None:
            continue
        before, served, kind = found
        if ev.kind == "route":
            ev.inventory = kind
        elif prop == "use":
            mw = _own_middleware(ctx, rel, fn, before)
            page = replace(ev, kind="route", args=[*mw, served], verb="use", children=[], meta=dict(ev.meta),
                           methods=inventory.METHODS[kind], inventory=kind, stands_for=True)
            _page_path(ctx, rel, fn, served, page)
            out.append((page, is_app))
    if not made:
        out += _file_events(ctx, rel, fn, c, prop, order)
    if made or prop != "use":
        return out
    # a function that is given an app nothing is seen to call: no `use` is recorded there
    args = c.get("args") or []
    found = _inventory_in(ctx, rel, fn, args)
    if found is None:
        return out
    routers, mixed, unres = _router_origins(ctx, rel, c["callee"]["obj"], fn)
    if routers or not unres:
        return out
    before, served, kind = found
    paths = [(None, {})]
    if before and _is_path_like(args[0]):
        paths, before = _paths(args[0]), before[1:]
    make = _maker(ctx, rel, fn, c.get("line", 0), order, c)
    mw = _own_middleware(ctx, rel, fn, before)
    for origin in unres:
        for path, flags in paths:
            ev, is_app = make(origin, mixed, "route", path, flags, [*mw, served], verb="use", unresolved=True,
                              methods=inventory.METHODS[kind])
            ev.inventory, ev.stands_for = kind, True
            _page_path(ctx, rel, fn, served, ev)
            out.append((ev, is_app))
    return out


def _file_events(ctx, rel, fn, c, prop, order):
    """A "files" event for a call that serves the files of a documentation page where no other event
    is recorded: chained on a `use`, or on a receiver nothing is seen to hand over. Only auth reads
    it."""
    args = c.get("args") or []
    if not any(inventory.holds_files(ctx.model, rel, a, fn) for a in args):
        return []
    base = c["callee"]["obj"]
    routers, mixed, unres = _router_origins(ctx, rel, base, fn)
    # `app.use(a).use(files)`: the receiver of the first call of the chain
    while not routers and not unres and base.get("k") == "call" and (base.get("callee") or {}).get("k") == "member":
        base = base["callee"]["obj"]
        routers, mixed, unres = _router_origins(ctx, rel, base, fn)
    if not routers and not unres:
        return []
    paths = [(None, {})]
    if _is_path_like(args[0]):
        paths, args = _paths(args[0]), args[1:]
    make = _maker(ctx, rel, fn, c.get("line", 0), order, c)
    return [(make(origin, mixed, "files", path, flags, args, verb=prop, unresolved=not routers)[0], False)
            for origin in routers or unres for path, flags in paths]


def _page_path(ctx, rel, fn, served, ev) -> None:
    """koa2-swagger-ui, given to `use` without a path, serves its page where the request path ends in
    its `routePrefix` (`/docs` unless said otherwise; `false`: every path). Note that on `ev`."""
    calls = [o for o in origins(ctx.model, rel, served, fn) if o.kind == "call" and o.key == inventory.KOA_SWAGGER]
    if not calls:
        return
    if served.get("k") == "call":
        file, call, at = rel, served, fn
    else:
        file, call = calls[0].file, calls[0].site or {}
        at = ctx.model.ir[file].function(ctx.model.ir[file].top)
    args = call.get("args") or []
    sets = option_sets(ctx.model, file, args[0], at) if args else [{}]
    found = set()
    for options in sets or [None]:
        if options is None or UNREADABLE in options:
            found.add(_DYNAMIC)
            continue
        value = options.get("routePrefix")
        if value is None:
            found.add("/docs")
        elif literal_bool(value) is False:
            found.add(False)
        elif value.get("k") == "str" and _PLAIN_PREFIX.fullmatch(value.get("v", "")):
            found.add(value["v"])
        else:
            found.add(_DYNAMIC)
    if found == {False}:
        return
    prefix = found.pop() if len(found) == 1 else _DYNAMIC
    mount = ev.path or ""
    if prefix == _DYNAMIC or prefix is False:
        ev.meta = {**ev.meta, "path_dynamic": True}
        prefix = _DYNAMIC
    else:
        ev.ends = mount
    under = mount.rstrip("/")
    if under and "mounted_at" not in ev.meta and (prefix == under or prefix.startswith(under + "/")):
        ev.path = prefix  # a router's `use` leaves the request path as it is
    else:
        ev.path = join_path_segments(mount or "/", prefix)


# -- composition ----------------------------------------------------------------

def _chains(router, parents, shared, own, seen=()):
    """[(prefix entries [(text, flags)], root identity)] from root down. Where a router may be more
    than one object, its mounts are not followed: it is the root. `own` is {router: its own prefix
    entries}."""
    ups = parents.get(router)
    mine = own.get(router, [])
    if not ups or router in seen or router in shared:
        return [(list(mine), router)]
    out = []
    for parent, ev in ups:
        for pre, root in _chains(parent, parents, shared, own, seen + (router,)):
            out.append((pre + [(ev.path or "/", ev.meta)] + mine, root))
    return out


def _own_prefixes(ctx, events) -> dict:
    """{router identity: the prefix entries of the router itself}, noted on its events."""
    out: dict = {}
    if ctx.spec.own_prefix is None:
        return out
    for key, evs in events.items():
        origin = ctx.model.cache.get("js_router_origins", {}).get(key)
        if origin is None:
            continue
        got = ctx.spec.own_prefix(ctx, origin, [e for e in evs if e.kind == "prefix"])
        if got:
            out[key] = got
            for e in evs:
                e.own = got[0][0]
    return out


def _api_surface(f: FunctionIR) -> bool:
    if len(f.params) < 2 or not f.params[1].name:
        return False
    res = f.params[1].name
    surface = False
    for c in iter_calls(f):
        callee = c.get("callee") or {}
        if c["k"] != "call" or callee.get("k") != "member":
            continue
        base = callee["obj"]
        while base.get("k") == "call" and (base.get("callee") or {}).get("k") == "member":
            base = base["callee"]["obj"]
        if base.get("k") != "name" or base.get("id") != res:
            continue
        prop = callee.get("prop")
        if prop == "render":
            return False
        if prop in ("json", "jsonp"):
            surface = True
        elif prop == "send":
            a = c.get("args") or []
            if a and a[0].get("k") in ("obj", "arr"):
                surface = True
    return surface


def _build_route(model, spec, ev: RouterEvent, sub_path, prefixes, flags, unmounted):
    handler = ev.args[-1]
    # for what the report shows only: auth never reads it, so a wrapper protects nothing
    resolved = resolve_handler(model, ev.fn_file, handler, ev.fn)
    meta = {"framework": spec.framework, "api_surface": False, "handler_fid": None, "router": ev.router}
    meta.update({k: True for k, v in {**ev.meta, **flags}.items() if v})
    for _, pf in prefixes:
        meta.update({k: True for k, v in pf.items() if v})
    if unmounted:
        meta["unmounted"] = True
    source_file = start = end = None
    extra: list[str] = []
    if resolved is not None:
        source_file, f = resolved.file, resolved.fn
        start, end = f.line, f.end_line or f.line
        meta["handler_fid"] = f.id
        meta["api_surface"] = spec.api_surface(f)
        extra = request_fields(model, source_file, f)
    else:
        meta["handler_unresolved"] = True
    if ev.inventory:
        meta["inventory"] = ev.inventory
        if ev.stands_for:
            meta["api_surface"] = True
    mw = []
    for a in ev.args[:-1]:
        mw += [text_of(i) for i in a["items"]] if a.get("k") == "arr" else [text_of(a)]
    path = join_path_segments(*[p for p, _ in prefixes], sub_path or "/")
    verb_label = ev.verb if ev.verb else "route"
    return Route(
        path=path, methods=list(ev.methods or VERBS[ev.verb]), handler_name=text_of(handler), file=ev.file,
        line=ev.line, auth_decorators=mw, raw_snippet=f"{verb_label}({sub_path!r}, ...)"[:120],
        source_file=source_file, source_start_line=start, source_end_line=end,
        extra_param_names=extra, meta=meta,
    )


EXPRESS = FrameworkSpec(
    framework="express", is_router=_express_is_router, is_app=lambda o: o.key == APP_KEY,
    route_shape=_express_shape, api_surface=_api_surface,
    event_props=frozenset({"use", *VERBS}), route_chain=True,
)


def discover(model) -> tuple[list[Route], dict[str, list[RouterEvent]]]:
    """(routes, every router's events in source order)."""
    return discover_routes(model, EXPRESS)


def discover_routes(model, spec: FrameworkSpec) -> tuple[list[Route], dict[str, list[RouterEvent]]]:
    """(routes, every router's events in source order) for the framework `spec`."""
    events, app_ids = _collect_events(model, spec)
    unresolved_ids = {ev.router for evs in events.values() for ev in evs
                      if ev.meta.get("router_unresolved")}
    parents: dict[str, list] = {}
    for evs in events.values():
        for ev in evs:
            if ev.kind == "mount":
                for child in ev.children:
                    parents.setdefault(child, []).append((ev.router, ev))
    route_events = sorted((e for evs in events.values() for e in evs if e.kind == "route"),
                          key=lambda e: e.order)
    found = model.cache.get("js_shared_routers", {})
    ctx = _Ctx(model, spec)
    shared = set(found) - once.own_copies(model, found, events, lambda evs: _same_for_every_call(ctx, evs))
    own = _own_prefixes(ctx, events)
    pathless = model.cache.setdefault("js_pathless_routes", set())
    routes: list[Route] = []
    listed: set = set()
    for ev in route_events:
        for prefixes, root in _chains(ev.router, parents, shared, own):
            if root in shared:  # listed once, whatever the number of mounts
                path = join_path_segments(*[p for p, _ in prefixes], ev.path or "/")
                if (id(ev), path) not in listed:
                    listed.add((id(ev), path))
                    r = _build_route(model, spec, ev, ev.path, prefixes, {}, False)
                    r.meta["router_shared"] = True
                    routes.append(r)
                    pathless.add((id(ev), path))
                continue
            unverified = root in unresolved_ids and root != ev.router
            unmounted = root not in app_ids and root not in unresolved_ids
            r = _build_route(model, spec, ev, ev.path, prefixes, {}, unmounted)
            if unverified:
                r.meta["prefix_unverified"] = True
            routes.append(r)
    if pathless:  # one note per scan
        model.notes[:] = [n for n in model.notes if not n.endswith(_PATHLESS_NOTE)]
        model.notes.append(f"{len(pathless)} {_PATHLESS_NOTE}")
    _note_unread_routers(ctx, events)
    _picked_methods(ctx)
    return routes, events


def _may_create(call, imported: set) -> bool:
    """A cheap look before resolving a call: is it `X.Router()`, `require('x')()`, or a call into
    something the file imports?"""
    root = call.get("callee") or {}
    if root.get("prop") in _CREATORS or root.get("id") in _CREATORS:
        return True
    while root.get("k") == "member":
        root = root.get("obj") or {}
    if root.get("k") == "call":
        return is_name(root.get("callee"), "require")
    return root.get("k") == "name" and root.get("id") in imported


def _created(ctx) -> dict[str, tuple[str, int]]:
    """identity -> (file, line) of every app and router the scanned code creates, however it is kept."""
    out: dict[str, tuple[str, int]] = {}
    for rel in sorted(ctx.model.ir):
        f = ctx.model.ir[rel]
        if not f.functions or unrun(ctx.model, rel, is_test_file):
            continue
        sites = [(fn, c) for fn in f.functions for c in iter_calls(fn)]
        sites += [(f.functions[0], n) for cls in f.classes for x in cls.fields for n in nodes(x.get("init"))
                  if n.get("k") in ("call", "new")]
        imported = {n.get("local") for i in f.imports if not i.spec.startswith(".") for n in i.names}
        for fn, c in sites:
            if not _may_create(c, imported):
                continue
            for o in origins(ctx.model, rel, c, fn):
                if o.site is c and ctx.spec.is_router(o):
                    out.setdefault(_on_its_line(ctx, o), (rel, o.line))
    return out


_ROUTER_NAME = re.compile(r"(app|router|server)$", re.I)
_METHOD_NAME = re.compile(r"(method|verb)$", re.I)


def _method_key(e: dict) -> bool:
    """Is a computed key named as an HTTP method (`r.method`, `verb.toLowerCase()`)?"""
    if e.get("k") == "call" and (e.get("callee") or {}).get("k") == "member":
        return _method_key(e["callee"].get("obj") or {})
    return bool(_METHOD_NAME.search(e.get("prop") or e.get("id") or ""))


def _picked_methods(ctx) -> None:
    """A gap for each `app[method](path, handler)` whose method is not known: the route is not listed.
    An object that cannot be traced counts when its name and the key's say what they are."""
    for rel, f in ctx.model.ir.items():
        if unrun(ctx.model, rel):
            continue
        for fn in f.functions:
            for c in iter_calls(fn):
                target = c.get("callee") or {}
                if target.get("k") == "member" and target.get("prop") in ("call", "apply", "bind"):
                    first = (c.get("args") or [{}])[0]
                    target = first if is_name(target.get("obj") or {}, "Reflect") else target.get("obj") or {}
                key = target.get("computed")
                if target.get("k") != "member" or target.get("prop") is not None or not key:
                    continue
                obj = target.get("obj") or {}
                found = origins(ctx.model, rel, obj, fn)
                named = _ROUTER_NAME.search(obj.get("id") or obj.get("prop") or "") and _method_key(key)
                if any(ctx.spec.is_router(o) for o in found) \
                        or named and all(o.kind in ("unknown", "param") for o in found):
                    route_gap(ctx.model, rel, c.get("line", 0),
                              "a route may be added here with a method that is picked at run time; it is not listed")


def _note_unread_routers(ctx, events) -> None:
    """One note for the routers on which no route and no mount was found: kept in a way the engine does
    not follow (an array, a computed name...), handed to a library, or not used."""
    read = {ev.router.split(">")[0] for evs in events.values() for ev in evs if ev.kind in ("route", "mount")
            and not ev.stands_for}
    unread = sorted(at for key, at in _created(ctx).items() if key not in read)
    if not unread:
        return
    for file, line in unread:
        route_gap(ctx.model, file, line, "no routes were found on the router created here; "
                                         "any routes registered on it are not listed")
    file, line = unread[0]
    many = "s" if len(unread) > 1 else ""
    note = (f"no routes were found on {len(unread)} router{many} that the code creates (for example {file}:{line}); "
            "any routes registered there were not checked")
    if note not in ctx.model.notes:
        ctx.model.notes.append(note)
