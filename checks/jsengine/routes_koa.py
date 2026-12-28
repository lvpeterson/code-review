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
from checks.jsengine.bindings import origins
from checks.jsengine.common import unrun
from checks.jsengine.exprs import is_name, literal_bool, nodes
from checks.jsengine.ir import iter_calls
from checks.jsengine.options import UNREADABLE, option_sets
from checks.jsengine.routes_express import (
    VERBS, FrameworkSpec, RouterEvent, _DYNAMIC, _path_one, discover_routes,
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


def _register_methods(e):
    items = e.get("items") or [] if e.get("k") == "arr" else [e]
    if items and all(i.get("k") == "str" for i in items):
        return [i["v"].upper() for i in items], {}
    return list(VERBS["all"]), {"method_dynamic": True}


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
    # `get('name', '/path', handler)`: a string or regex in second place makes the first one the name
    named = len(args) >= 3 and args[0].get("k") in ("str", "tpl") and args[1].get("k") in _PATH_KINDS
    skip = 1 if named else 0
    return list(_METHODS[prop]), {}, args[skip], args[skip + 1:]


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


def _own_prefix(ctx, origin, calls):
    """[(text, flags)] for the prefix of the router `origin`: the constructor's and `prefix()`'s."""
    if _is_app(origin):
        return []
    sets = _options(ctx.model, origin)
    found = [s["prefix"] for s in sets or [] if "prefix" in s]
    if sets is not None and not found and not calls:
        return []
    dynamic = [(_DYNAMIC, {"path_dynamic": True})]
    if sets is None or len(calls) + bool(found) > 1 or len({id(e) for e in found}) > 1:
        return dynamic
    if calls:
        ev = calls[0]
        if ev.site is None or not auth._unconditional(ev.fn, ev.site) or ev.meta.get("path_dynamic"):
            return dynamic
        return [(ev.path, {})]
    text, flags = _path_one(found[0])
    return dynamic if flags else [(text, {})]


KOA = FrameworkSpec(
    framework="koa", is_router=_is_router, is_app=_is_app,
    route_shape=_route_shape, api_surface=_api_surface,
    event_props=frozenset({"use", "register", "prefix", *_METHODS}),
    passthrough=frozenset({"use", "prefix", "redirect", "param", *_METHODS}),
    mount_via=frozenset({"routes", "middleware"}), mount_fns=frozenset({"npm:koa-mount#default"}),
    compose_fns=frozenset({"npm:koa-compose#default"}), own_prefix=_own_prefix,
)


def _options_written(model) -> set:
    """The names written to some `<router>.opts` after it was made."""
    out = set()
    for f in model.ir.values():
        for fn in f.functions:
            for n in nodes(fn.body):
                target = (n.get("target") or {}) if n.get("k") in ("assign", "assignx") else {}
                base = target.get("obj") or {}
                if base.get("k") == "member" and base.get("prop") == "opts":
                    out.add(target.get("prop"))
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
                if any(auth._order(model, x, mount) == "after" for x in below):
                    r.meta["added_after_mount"] = True
                if any(e.kind == "prefix" and auth._order(model, e, mount) == "after"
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
