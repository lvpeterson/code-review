"""Express route discovery on the JS IR.

An app or router is a value whose origin is a call of `express()` or
`express.Router()` (any import style, any variable name, any file or factory
function). Every call of a verb / `route` / `use` on such a value is recorded as
a `RouterEvent`; routes are then composed by walking mounts from the root app
down. Values whose origin is unknown or not an express router (a supertest
agent named `app`, say) are never routes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from checks.jsengine.bindings import object_identity, origins, resolve_function
from checks.jsengine.ir import FunctionIR, iter_calls
from core.bodyscan import extract_request_field_names
from core.models import Route
from core.paths import join_path_segments

ROUTER_KEYS = ("npm:express#default", "npm:express#Router")
APP_KEY = "npm:express#default"

_VERBS = {
    "get": ["GET"], "post": ["POST"], "put": ["PUT"], "patch": ["PATCH"],
    "delete": ["DELETE"], "options": ["OPTIONS"], "head": ["HEAD"],
    "all": ["GET", "POST", "PUT", "PATCH", "DELETE"],
}
_DYNAMIC = "<dynamic>"
_LINE_SPLIT = re.compile(r"\r\n|\r|\n")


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
    children: list[str] = field(default_factory=list)  # mount events: child router identities
    meta: dict = field(default_factory=dict)  # path_regex, path_dynamic, router_ambiguous


# -- expression helpers ---------------------------------------------------------

def _text(e) -> str:
    if not isinstance(e, dict):
        return "?"
    k = e.get("k")
    if k == "name":
        return e.get("id", "?")
    if k == "member":
        if e.get("prop") is not None:
            return f"{_text(e['obj'])}.{e['prop']}"
        return f"{_text(e['obj'])}[...]"
    if k == "call":
        return f"{_text(e['callee'])}(...)"
    if k == "func":
        return "<inline handler>"
    if k == "str":
        return repr(e.get("v", ""))
    if k == "unknown":
        return e.get("text", "?")
    return str(k)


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

class _Ctx:
    """Per-discover state: lazily built index of first-party call sites."""

    def __init__(self, model):
        self.model = model
        self._sites = None

    def call_sites(self, frel, fid):
        if self._sites is None:
            self._sites = {}
            for rel in sorted(self.model.ir):
                for fn in self.model.ir[rel].functions:
                    for c in iter_calls(fn):
                        callee = c.get("callee") or {}
                        if c["k"] != "call" or callee.get("k") not in ("name", "member"):
                            continue
                        hit = resolve_function(self.model, rel, callee, fn)
                        if hit:
                            self._sites.setdefault((hit[0], hit[1].id), []).append((rel, fn, c))
        return self._sites.get((frel, fid), [])


def _is_router(o) -> bool:
    return o.kind == "call" and o.key in ROUTER_KEYS


def _param_routers(ctx, o):
    """Routers passed for parameter `o` at every call site of its function (one level)."""
    fid, _, name = o.key.rpartition(":")
    target = ctx.model.ir.get(o.file)
    f = target.function(fid) if target else None
    if f is None:
        return []
    idx = next((i for i, p in enumerate(f.params) if p.name == name), None)
    if idx is None:
        return []
    out = []
    for rel, fn, c in ctx.call_sites(o.file, fid):
        args = c.get("args") or []
        if idx < len(args):
            out += [r for r in origins(ctx.model, rel, args[idx], fn) if _is_router(r)]
    return out


def _router_origins(ctx, file, expr, fn):
    """(router origins, receiver had other origins too, unresolved param origins).
    A param receiver is resolved through the call sites of its function."""
    found = origins(ctx.model, file, expr, fn)
    routers = [o for o in found if _is_router(o)]
    params = [o for o in found if o.kind == "param"]
    via, empty_params = [], []
    for o in params:
        got = _param_routers(ctx, o)
        via += got
        if not got:
            empty_params.append(o)
    routers = list(dict.fromkeys(routers + via))
    unresolved = [] if routers else empty_params
    mixed = any(not _is_router(o) and o.kind != "param" for o in found) or (bool(routers) and bool(empty_params))
    return routers, mixed, unresolved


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
        if prop not in _VERBS:
            return None
        cur = callee["obj"]
    return None


# -- event collection -----------------------------------------------------------

def _post_order(fn: FunctionIR) -> dict[int, int]:
    """id(call/new expr) -> position in a per-function post-order walk (callee
    before arguments before the call itself), so a chain reads in source order."""
    pos: dict[int, int] = {}

    def walk(n):
        if isinstance(n, dict):
            for v in n.values():
                if isinstance(v, (dict, list)):
                    walk(v)
            if n.get("k") in ("call", "new"):
                pos[id(n)] = len(pos)
        elif isinstance(n, list):
            for v in n:
                walk(v)

    walk(fn.body)
    return pos


def _collect_events(model):
    ctx = _Ctx(model)
    events: dict[str, list[RouterEvent]] = {}
    app_ids: set[str] = set()
    for rel in sorted(model.ir):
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
                if prop != "use" and prop not in _VERBS:
                    continue
                order = (rel, c.get("line", 0), base + pos.get(id(c), 0))
                for ev, is_app in _events_for_call(ctx, rel, fn, c, prop, order):
                    events.setdefault(ev.router, []).append(ev)
                    if is_app:
                        app_ids.add(ev.router)
    for lst in events.values():
        lst.sort(key=lambda e: e.order)
    return events, app_ids


def _prefix_is_dynamic(ctx, rel, fn, e) -> bool:
    """A non-literal first argument of a router mount that is neither a function
    nor a router nor a package export: it can only be a prefix."""
    if e.get("k") not in ("name", "member", "call"):
        return False
    for o in origins(ctx.model, rel, e, fn):
        if o.kind in ("func", "npm", "param", "class", "new") or _is_router(o):
            return False
        if o.kind == "call" and o.key.startswith("npm:"):
            return False
    return True


def _events_for_call(ctx, rel, fn, c, prop, order):
    callee, args = c["callee"], c.get("args") or []
    obj = callee["obj"]
    line = c.get("line", 0)
    out = []

    def make(origin, ambiguous, kind, path, flags, ev_args, verb="", children=None, unresolved=False):
        meta = dict(flags)
        if ambiguous:
            meta["router_ambiguous"] = True
        if unresolved:
            meta["router_unresolved"] = True
        ev = RouterEvent(object_identity(origin), order, kind, path, ev_args, rel, line, rel, fn,
                         verb=verb, children=children or [], meta=meta)
        return ev, origin.key == APP_KEY

    if prop == "use":
        routers, mixed, unres = _router_origins(ctx, rel, obj, fn)
        if not routers and not unres:
            return []
        prefixes = [(None, {})]
        rest = args
        if args and _is_path_like(args[0]):
            prefixes, rest = _paths(args[0]), args[1:]
        child_ids, child_mixed = [], False
        if rest:
            kids, child_mixed, _ = _router_origins(ctx, rel, rest[-1], fn)
            child_ids = [object_identity(o) for o in kids]
            if (child_ids and len(args) >= 2 and not _is_path_like(args[0]) and rest is args
                    and _prefix_is_dynamic(ctx, rel, fn, args[0])):
                prefixes, rest = [(_DYNAMIC, {"path_dynamic": True})], args[1:]
        if not routers:  # unresolved param receiver: only a router-valued mount has registration shape
            if not child_ids:
                return []
            routers, unresolved = unres, True
        else:
            unresolved = False
        for origin in routers:
            for text, flags in prefixes:
                if child_ids:
                    fl = dict(flags)
                    if child_mixed:
                        fl["router_ambiguous"] = True
                    out.append(make(origin, mixed, "mount", text if text is not None else "/", fl,
                                    rest, children=child_ids, unresolved=unresolved))
                else:
                    out.append(make(origin, mixed, "use", text, flags, rest))
        return out

    # verb call: direct on a router, or on a route() chain
    if len(args) == 0:
        return []
    routers, mixed, unres = _router_origins(ctx, rel, obj, fn)
    if routers or unres:
        if len(args) < 2 or not (routers or _is_path_like(args[0])):
            return []  # app.get('setting') is a settings getter
        paths, handlers = _paths(args[0]), args[1:]
    else:
        chain = _chain_base(obj)
        if chain is None:
            return []
        routers, mixed, unres = _router_origins(ctx, rel, chain[0], fn)
        if not routers and not unres:
            return []
        paths, handlers = _paths(chain[1]), args
    unresolved = not routers
    for origin in routers or unres:
        for text, flags in paths:
            out.append(make(origin, mixed, "route", text, flags, handlers, verb=prop,
                            unresolved=unresolved))
    return out


# -- composition ----------------------------------------------------------------

def _chains(router, parents, seen=()):
    """[(prefix entries [(text, flags)], root identity)] from root down."""
    ups = parents.get(router)
    if not ups or router in seen:
        return [([], router)]
    out = []
    for parent, ev in ups:
        for pre, root in _chains(parent, parents, seen + (router,)):
            out.append((pre + [(ev.path or "/", ev.meta)], root))
    return out


def _read_lines(model, rel, cache):
    if rel not in cache:
        try:
            raw = (model.root / rel).read_bytes()
        except OSError:
            raw = b""
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
        cache[rel] = _LINE_SPLIT.split(text)
    return cache[rel]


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


def _build_route(model, ev: RouterEvent, sub_path, prefixes, flags, unmounted, cache):
    handler = ev.args[-1]
    resolved = resolve_function(model, ev.fn_file, handler, ev.fn)
    meta = {"framework": "express", "api_surface": False, "handler_fid": None, "router": ev.router}
    meta.update({k: True for k, v in {**ev.meta, **flags}.items() if v})
    for _, pf in prefixes:
        meta.update({k: True for k, v in pf.items() if v})
    if unmounted:
        meta["unmounted"] = True
    source_file = start = end = None
    extra: list[str] = []
    if resolved is not None:
        source_file, f = resolved
        start, end = f.line, f.end_line or f.line
        meta["handler_fid"] = f.id
        meta["api_surface"] = _api_surface(f)
        lines = _read_lines(model, source_file, cache)
        extra = extract_request_field_names("\n".join(lines[start - 1:end]))
    else:
        meta["handler_unresolved"] = True
    mw = []
    for a in ev.args[:-1]:
        mw += [_text(i) for i in a["items"]] if a.get("k") == "arr" else [_text(a)]
    path = join_path_segments(*[p for p, _ in prefixes], sub_path or "/")
    verb_label = ev.verb if ev.verb else "route"
    return Route(
        path=path, methods=list(_VERBS[ev.verb]), handler_name=_text(handler), file=ev.file,
        line=ev.line, auth_decorators=mw, raw_snippet=f"{verb_label}({sub_path!r}, ...)"[:120],
        source_file=source_file, source_start_line=start, source_end_line=end,
        extra_param_names=extra, meta=meta,
    )


def discover(model) -> tuple[list[Route], dict[str, list[RouterEvent]]]:
    """(routes, every router's events in source order)."""
    events, app_ids = _collect_events(model)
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
    routes: list[Route] = []
    cache: dict = {}
    for ev in route_events:
        for prefixes, root in _chains(ev.router, parents):
            unverified = root in unresolved_ids and root != ev.router
            unmounted = root not in app_ids and root not in unresolved_ids
            r = _build_route(model, ev, ev.path, prefixes, {}, unmounted, cache)
            if unverified:
                r.meta["prefix_unverified"] = True
            routes.append(r)
    return routes, events
