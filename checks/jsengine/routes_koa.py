"""Koa route discovery on the JS IR (`koa`, `@koa/router`, `koa-router`, `koa-mount`, `koa-compose`).

The receiver, prefix and handler rules are the ones `routes_express` implements; this module supplies
the Koa spec and what differs in the published router code:

* `parent.use(child.routes())` on a router COPIES the child's layers at that moment. A route the child
  gets afterwards is listed, flagged `added_after_mount`; a `child.prefix()` afterwards is flagged
  `prefix_after_mount`. `app.use(router.routes())` and `koa-mount` read the router live.
* `prefix()` changes routes registered before and after it; more than one is not read.
* `app.use` takes one middleware. Only an app is an entry point.
* A router's `sensitive`, `exclusive` and `host` options decide what its middleware covers (see auth.py).

`allowedMethods()` is not authentication. Routes of `koa-route` and `router.redirect()` are not listed,
and a note says so.
"""
from __future__ import annotations

from checks.jsengine import auth
from checks.jsengine.bindings import CREATIONS, origins, resolve_value
from checks.jsengine.common import unrun
from checks.jsengine.exprs import is_name, literal_bool
from checks.jsengine.ir import iter_calls
from checks.jsengine.options import UNREADABLE, option_sets, walk_parents
from checks.jsengine.routes_express import (
    VERBS, FrameworkSpec, RouterEvent, _DYNAMIC, _path_one, _shown_middleware, discover_routes,
)
from core.models import Route

APP_KEY = "npm:koa#default"
ROUTER_KEYS = ("npm:@koa/router#default", "npm:@koa/router#Router", "npm:koa-router#default")

_METHODS = {**VERBS, "del": ["DELETE"]}
_PATH_KINDS = ("str", "regex", "tpl")


def _is_app(o) -> bool:
    return o.kind == "new" and o.key == APP_KEY


def _is_router(o) -> bool:
    return _is_app(o) or o.kind in ("new", "call") and o.key in ROUTER_KEYS


CREATIONS.append(_is_router)


def _register_methods(e):
    items = e.get("items") or [] if e.get("k") == "arr" else [e]
    if items and all(i.get("k") == "str" for i in items):
        return [i["v"].upper() for i in items], {}
    return list(VERBS["all"]), {"method_dynamic": True}


def _named_args(ctx, rel, fn, prop, args):
    """`get(name, path, handler)`: with three or more arguments and a string first, the second says
    what the first is. Shown to be middleware: the first is the path. A string or RegExp: the first is
    the name. Anything else: the path is not known."""
    if prop not in _METHODS or len(args) < 3 or args[0].get("k") not in ("str", "tpl"):
        return args
    second = args[1]
    if second.get("k") in _PATH_KINDS:
        return args[1:]
    if second.get("k") == "arr":
        items = second.get("items") or []
        if any(i.get("k") in _PATH_KINDS for i in items):
            return args[1:]
        if all(_shown_middleware(ctx, origins(ctx.model, rel, i, fn)) for i in items):
            return args
    elif _shown_middleware(ctx, origins(ctx.model, rel, second, fn)):
        return args
    found = resolve_value(ctx.model, rel, second, fn)
    if found is not None and found[0].get("k") in _PATH_KINDS:
        return [found[0], *args[2:]]
    return [{"k": "unknown", "line": second.get("line", 0), "text": "path"}, *args[2:]]


def _route_shape(prop, args):
    if prop == "register":
        if len(args) < 3:
            return None
        methods, flags = _register_methods(args[1])
        mw = args[2]
        handlers = mw.get("items") or [] if mw.get("k") == "arr" else [mw]
        return (methods, flags, args[0], handlers) if handlers else None
    if prop not in _METHODS or len(args) < 2:
        return None
    return list(_METHODS[prop]), {}, args[0], args[1:]


def _api_surface(f) -> bool:
    if not f.params or not f.params[0].name:
        return True
    ctx = f.params[0].name
    for c in iter_calls(f):
        callee = c.get("callee") or {}
        if callee.get("k") == "member" and callee.get("prop") == "render" and is_name(callee.get("obj"), ctx):
            return False
    return True


def _options(model, origin) -> list | None:
    """The option maps a router is made with; None when they cannot be read."""
    args = (origin.site or {}).get("args") or []
    if not args:
        return [{}]
    top = model.ir[origin.file].function(model.ir[origin.file].top)
    sets = option_sets(model, origin.file, args[0], top)
    return None if not sets or any(s is None or UNREADABLE in s for s in sets) else sets


def _certain_call(model, origin, ev) -> bool:
    """Does the `prefix()` call of event `ev` surely run, and on the router `origin`?"""
    if ev.site is None or not auth._unconditional(ev.fn, ev.site) or any(
            ev.meta.get(k) for k in ("path_dynamic", "one_of_several", "router_ambiguous", "router_unresolved")):
        return False
    if ev.fn.id == model.ir[ev.fn_file].top:
        return True
    if ev.fn_file == origin.file and any(c is origin.site for c in iter_calls(ev.fn)):
        return not auth._may_be_skipped(ev.fn, ev.site, awaited=True)  # in the function that makes it
    return auth._abs_pos(model, ev) is not None and not auth._may_be_skipped(
        ev.fn, ev.site, auth._awaited(model, ev.fn_file, ev.fn))


def _own_prefix(ctx, origin, calls):
    """[(text, flags)] for the prefix of the router `origin`: the constructor's and `prefix()`'s."""
    if _is_app(origin):
        return []
    sets = _options(ctx.model, origin)
    found = [s["prefix"] for s in sets or [] if "prefix" in s]
    changed = _options_written(ctx.model)
    written = "prefix" in changed or "replaced" in changed and bool(found or calls)
    if sets is not None and not found and not calls and not written:
        return []
    dynamic = [(_DYNAMIC, {"path_dynamic": True})]
    if (sets is None or written or len(calls) + bool(found) > 1 or len({id(e) for e in found}) > 1
            or found and len(found) != len(sets)):
        return dynamic
    if calls:
        ev = calls[0]
        return [(ev.path, {})] if _certain_call(ctx.model, origin, ev) else dynamic
    text, flags = _path_one(found[0])
    return dynamic if flags else [(text, {})]


KOA = FrameworkSpec(
    framework="koa", is_router=_is_router, is_app=_is_app,
    route_shape=_route_shape, route_args=_named_args, api_surface=_api_surface,
    event_props=frozenset({"use", "register", "prefix", *_METHODS}),
    passthrough=frozenset({"use", "prefix", "redirect", "param", *_METHODS}),
    mount_via=frozenset({"routes", "middleware"}), mount_fns=frozenset({"npm:koa-mount#default"}),
    compose_fns=frozenset({"npm:koa-compose#default"}), own_prefix=_own_prefix,
)


_OPTIONS = frozenset({"exclusive", "sensitive", "prefix"})


def _may_be_router(model, rel, fn, e) -> bool:
    if e.get("k") == "name" and e.get("id") == "this":
        return False
    return any(o.kind in ("param", "unknown") or not _is_app(o) and _is_router(o)
               for o in origins(model, rel, e, fn))


def _options_taken(model, rel, fn, n) -> bool:
    """`const { opts } = router`, or a router that options are merged into."""
    def router(e):
        return any(not _is_app(o) and _is_router(o) for o in origins(model, rel, e, fn))

    if n.get("k") == "var" and n.get("pattern") and n.get("init"):
        props = n["pattern"].get("props") or [] if n["pattern"].get("k") == "obj" else []
        return any(p.get("key") == "opts" for p in props) and router(n["init"])
    args = n.get("args") or []
    if n.get("k") != "call" or not args or not auth._assigner(n):
        return False
    keys = {key for key, _ in auth._keys_given(auth._assigner(n), args[1:])}
    return bool(keys & (_OPTIONS | {None, "opts"})) and router(args[0])


def _options_written(model) -> set:
    """The router options that may be changed after a router is made. Coarse: an `opts` of a router
    that is written, aliased or handed on may change any of them."""
    if "jskoa_options_written" in model.cache:
        return model.cache["jskoa_options_written"]
    out: set = set()
    for rel, f in model.ir.items():
        for fn in f.functions:
            refs = list(walk_parents(fn.body))
            written = {id(t) for n, _, _ in refs if n.get("k") in ("assign", "assignx")
                       for t in auth._targets(n.get("target"))}
            for n, parent, grand in refs:
                if _options_taken(model, rel, fn, n):
                    out |= {"exclusive", "sensitive", "replaced"}
                if n.get("k") != "member" or n.get("prop") not in _OPTIONS | {"opts"}:
                    continue
                if n["prop"] == "opts":
                    keys = {None} if id(n) in written else auth._other_use(n, parent, grand, written)
                else:
                    keys = {n["prop"]} if id(n) in written and n["prop"] != "prefix" else set()
                if keys and _may_be_router(model, rel, fn, n.get("obj") or {}):
                    # "replaced" may change a prefix that is there; only a write of `prefix` makes one
                    out |= {"exclusive", "sensitive", "replaced"} if None in keys else keys
    model.cache["jskoa_options_written"] = out
    return out


def _router_options(model, events) -> None:
    """Note on each router's events what its options say about its middleware."""
    found = model.cache.get("js_router_origins", {})
    changed = _options_written(model)
    for key, evs in events.items():
        origin = found.get(key)
        if origin is None or _is_app(origin):
            continue
        sets = _options(model, origin)

        def may(name):  # set to anything but a literal `false`
            return name.replace("cased", "sensitive") in changed or sets is None or any(name in s and literal_bool(s[name]) is not False for s in sets)

        surely_cased = "sensitive" not in changed and sets is not None and all(literal_bool(s.get("sensitive") or {}) is True for s in sets)
        for e in evs:
            for name, on in (("exclusive", may("exclusive")), ("cased", e.kind == "use" and may("sensitive")),
                             ("strict_case", surely_cased)):
                if on:
                    e.meta[name] = True


def _late(model, ev, mount) -> bool:
    """May `ev` take effect after the copy that `mount` takes?"""
    return auth._order(model, ev, mount) == "after" or auth.same_line(model, ev, mount)


def _flag_copies(model, routes, events) -> None:
    """Flag the routes that a router's copy of its child does not have: registered, mounted or
    prefixed after the copy was taken."""
    parents = auth._parents(events)
    for r in routes:
        ev = auth._find_route_event(r, events)
        if ev is None:
            continue
        for chain in auth._chains(ev.router, parents):
            for i, mount in enumerate(chain):
                if not mount.meta.get("copies"):
                    continue
                below = chain[i + 1:] + [ev]
                if any(_late(model, x, mount) for x in below):
                    r.meta["added_after_mount"] = True
                if any(e.kind == "prefix" and _late(model, e, mount)
                       for x in below for e in events.get(x.router, [])):
                    r.meta["prefix_after_mount"] = True


def _note(model, note: str) -> None:
    if note not in model.notes:
        model.notes.append(note)


def _note_unlisted(model) -> None:
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        uses_koa_route = any(i.spec == "koa-route" for i in model.ir[rel].imports)
        if uses_koa_route:
            _note(model, f"routes of the koa-route package are not listed (for example in {rel})")
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                callee = c.get("callee") or {}
                if (callee.get("k") == "member" and callee.get("prop") == "redirect" and len(c.get("args") or []) > 1
                        and any(o.key in ROUTER_KEYS and _is_router(o)
                                for o in origins(model, rel, callee["obj"], fn))):
                    _note(model, f"routes made with router.redirect() are not listed (for example {rel}:{c.get('line', 0)})")


def discover(model) -> tuple[list[Route], dict[str, list[RouterEvent]]]:
    """(routes, every app's and router's events in source order)."""
    routes, events = discover_routes(model, KOA)
    _router_options(model, events)
    _flag_copies(model, routes, events)
    _note_unlisted(model)
    return routes, events
