"""Hono route discovery on the JS IR.

An app is a value whose origin is `new Hono()` (any import style, variable name,
file or factory function). `basePath(p)` derives a new identity whose prefix `p`
is relative to its receiver; `route(prefix, sub)` mounts `sub`; `use([path,]
...mw)` is middleware, never a mount. The receiver, prefix and handler rules are
the ones `routes_express` implements; this module only supplies the Hono spec.

Every Hono instance can be an entry point (`export default app`), so no route is
ever marked `unmounted`. A `route()` whose sub-app cannot be resolved is kept as
a mount event with no children and `child_unresolved` in its meta.
"""
from __future__ import annotations

from checks.jsengine.bindings import CREATIONS
from checks.jsengine.common import unrun
from checks.jsengine.ir import iter_calls
from checks.jsengine.routes_express import (
    VERBS, FrameworkSpec, RouterEvent, discover_routes,
)
from core.models import Route

_OPENAPI = "@hono/zod-openapi"  # its `OpenAPIHono` is a `Hono`
HONO_KEYS = ("npm:hono#Hono", "npm:hono/tiny#Hono", "npm:hono/quick#Hono", f"npm:{_OPENAPI}#OpenAPIHono")

_ALL_METHODS = VERBS["all"]


def _is_router(o) -> bool:
    return o.kind == "new" and o.key in HONO_KEYS


CREATIONS.append(_is_router)


def _methods(e):
    """(methods, flags) for the first argument of `on`."""
    items = e.get("items") or [] if e.get("k") == "arr" else [e]
    if items and all(i.get("k") == "str" for i in items):
        return [i["v"].upper() for i in items], {}
    return list(_ALL_METHODS), {"method_dynamic": True}


def _route_shape(prop, args):
    if prop == "on":
        if len(args) < 3:
            return None
        methods, flags = _methods(args[0])
        return methods, flags, args[1], args[2:]
    if prop in VERBS and len(args) >= 2:
        return None, {}, args[0], args[1:]
    return None


HONO = FrameworkSpec(
    framework="hono", is_router=_is_router, is_app=lambda o: True,
    route_shape=_route_shape, api_surface=lambda f: True,
    event_props=frozenset({"use", "route", "on", "basePath", *VERBS}),
    use_mounts=False, mount_prop="route", derive_prop="basePath",
    # `openapi`, `doc` and `doc31` of `OpenAPIHono` return the app too
    passthrough=frozenset({"use", "route", "on", "openapi", "doc", "doc31", *VERBS}),
)


def discover(model) -> tuple[list[Route], dict[str, list[RouterEvent]]]:
    """(routes, every app's events in source order)."""
    _note_openapi(model)
    return discover_routes(model, HONO)


def _note_openapi(model) -> None:
    """One note for the routes added with `.openapi(route, handler)`: the path is in `route`, which is
    not read."""
    if not any(i.spec == _OPENAPI for f in model.ir.values() for i in f.imports):
        return
    found = []
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                args = c.get("args") or []
                # a schema's `.openapi(name, ..)` and `.openapi({..})` are no routes
                if (c.get("callee") or {}).get("prop") == "openapi" and len(args) > 1 \
                        and args[0].get("k") not in ("str", "tpl", "obj"):
                    found.append((rel, c.get("line", 0)))
                if (c.get("callee") or {}).get("prop") in ("doc", "doc31") and len(args) > 1 \
                        and args[0].get("k") == "str" and args[0]["v"].startswith("/") \
                        and any(i.spec == _OPENAPI for i in model.ir[rel].imports):
                    note = f"{rel}:{c.get('line', 0)} serves the API document at {args[0]['v']}; it is not listed or checked"
                    if note not in model.notes:
                        model.notes.append(note)
    if found:
        rel, line = min(found)
        routes = "1 route added with .openapi(..) is" if len(found) == 1 \
            else f"{len(found)} routes added with .openapi(..) are"
        note = f"{routes} not read (for example {rel}:{line}); their paths are not followed and they were not checked"
        if note not in model.notes:
            model.notes.append(note)
