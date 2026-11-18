"""Three-state auth for discovered routes: protected | unprotected | unknown.

The invariant: a route is `protected` only when the engine can prove a
protective middleware runs before its handler. Anything it cannot resolve
(an unknown package, a middleware reached through a parameter, a router that is
not provably mounted, registration order across files, a path it cannot match)
is `unknown`, which the rules report as REVIEW -- never silence, never
"protected".

`classify` sorts one middleware expression into protective | not_auth |
never_denies | unknown; `resolve` walks the mount chain from the root app down
to the route and combines the middleware that provably precedes it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from checks.jsengine.auth_tables import AUTH_NAME_HINT, table_class
from checks.jsengine.bindings import origins
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.routes_express import RouterEvent, _text
from core.models import Route
from core.paths import join_path_segments

MwClass = Literal["protective", "not_auth", "never_denies", "unknown"]

_DENY_STATUS = {401, 403}
_DENY_NAMES = {"UNAUTHORIZED", "FORBIDDEN"}
_THROW_NAME = re.compile(r"(?i)unauthori[sz]ed|forbidden|httpexception|auth")
_THROW_MSG = re.compile(r"(?i)unauthori[sz]ed|forbidden")
_LOGIN = re.compile(r"(?i)login|signin")
_STATUS_CALLS = {"status", "sendStatus", "writeHead"}
_BODY_CALLS = {"json", "text", "body", "html", "newResponse"}
_GLOBALS = {"console", "JSON", "Math", "Object", "Array", "String", "Number", "Promise", "Date",
            "Buffer", "process", "Boolean", "Error", "Symbol", "Reflect"}
_MAX_DEPTH = 3
_MAX_NESTED = 40


@dataclass
class _Cls:
    cls: MwClass
    reason: str
    never: list = field(default_factory=list)  # [(file, line, name, fid)] never_denies functions


def _combine(items: list[_Cls]) -> _Cls:
    if not items:
        return _Cls("not_auth", "no middleware")
    never = [n for i in items for n in i.never]
    classes = {i.cls for i in items}
    reason = "; ".join(dict.fromkeys(i.reason for i in items))
    if len(items) == 1:
        return items[0]
    if classes == {"protective"}:
        return _Cls("protective", reason, never)
    if classes == {"not_auth"}:
        return _Cls("not_auth", reason, never)
    if "unknown" in classes or "protective" in classes:
        return _Cls("unknown", reason, never)  # alternatives disagree: nothing is proven
    return _Cls("never_denies", reason, never)


# -- expression helpers ---------------------------------------------------------

def _root(e) -> str | None:
    while isinstance(e, dict):
        k = e.get("k")
        if k == "member":
            e = e.get("obj")
        elif k == "call":
            e = e.get("callee")
        elif k in ("await", "unary"):
            e = e.get("e")
        elif k == "name":
            return e.get("id")
        else:
            return None
    return None


def _is_deny_status(e) -> bool:
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k == "num":
        return e.get("v") in _DENY_STATUS
    if k == "member":
        return str(e.get("prop", "")).upper() in _DENY_NAMES
    if k == "name":
        return str(e.get("id", "")).upper() in _DENY_NAMES
    return False


def _nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(n)


def _callee_name(e) -> str:
    c = e.get("callee") or {}
    if c.get("k") == "name":
        return c.get("id", "")
    if c.get("k") == "member":
        return str(c.get("prop") or "")
    return ""


def _strings(e):
    for n in _nodes(e):
        if n.get("k") == "str":
            yield n.get("v", "")
        elif n.get("k") == "tpl":
            yield from (p for p in n.get("parts") or [] if isinstance(p, str))


def _deny_hit(n: dict, nexts: set[str]) -> str | None:
    """A description when node `n` is a way to deny the request, else None."""
    k = n.get("k")
    args = n.get("args") or []
    if k == "call":
        callee = n.get("callee") or {}
        prop = callee.get("prop") if callee.get("k") == "member" else None
        if prop in _STATUS_CALLS and args and _is_deny_status(args[0]):
            return f"{prop}(401/403)"
        if prop in _BODY_CALLS and len(args) >= 2 and _is_deny_status(args[1]):
            return f"{prop}(..., 401/403)"
        if prop == "redirect" and any(_LOGIN.search(s) for a in args for s in _strings(a)):
            return "redirect to a login page"
        if callee.get("k") == "name" and callee.get("id") in nexts and args:
            a = args[0]
            if not (a.get("k") == "str" and a.get("v") in ("route", "router")):
                return "next(error)"
    elif k == "new":
        if _callee_name(n) == "Response":
            for a in args:
                for pr in (a.get("props") or []) if a.get("k") == "obj" else []:
                    if pr.get("key") == "status" and _is_deny_status(pr.get("value")):
                        return "Response with status 401/403"
    elif k == "throw":
        e = n.get("e") or {}
        if e.get("k") in ("new", "call"):
            eargs = e.get("args") or []
            if (_THROW_NAME.search(_callee_name(e)) or any(_is_deny_status(a) for a in eargs)
                    or any(_THROW_MSG.search(s) for a in eargs for s in _strings(a))):
                return f"throw {_callee_name(e)}"
    elif k == "assign":
        t = n.get("target") or {}
        if t.get("k") == "member" and t.get("prop") == "statusCode" and _is_deny_status(n.get("value")):
            return "statusCode = 401/403"
    return None


# -- classification -------------------------------------------------------------

def _memo(model, name: str) -> dict:
    return model.cache.setdefault(name, {})


def _pkg(key: str) -> str:
    return key[4:].rpartition("#")[0]


def _nested_functions(model, rel, f: FunctionIR) -> list[FunctionIR]:
    """`f` plus the function literals lexically inside it (callbacks)."""
    out, seen, todo = [f], {f.id}, [f]
    file_ir = model.ir[rel]
    while todo and len(out) < _MAX_NESTED:
        cur = todo.pop()
        for n in _nodes(cur.body):
            if n.get("k") == "func" and n.get("ref") not in seen:
                g = file_ir.function(n.get("ref"))
                if g is not None:
                    seen.add(g.id)
                    out.append(g)
                    todo.append(g)
    return out


def _analyze_fn(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    memo = _memo(model, "jsauth_fn")
    key = (rel, f.id)
    if key in memo:
        return memo[key]
    memo[key] = _Cls("unknown", "recursive middleware")  # cycle guard
    memo[key] = res = _analyze_fn_body(model, rel, f, depth)
    return res


def _analyze_fn_body(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    name = f.name or "<anonymous>"
    where = f"{name} ({rel}:{f.line})"
    names = [p.name for p in f.params if p.name]
    nexts = {p.name for p in f.params if p.name == "next"}
    if len(f.params) == 3 and f.params[2].name:
        nexts.add(f.params[2].name)
    if len(f.params) == 4:
        return _Cls("not_auth", f"{where} is an error-handling middleware (4 parameters); "
                                f"it only runs after an error, so it cannot protect a route")
    reqs = set(names) - nexts
    funcs = _nested_functions(model, rel, f)

    hits = []
    for g in funcs:
        for n in _nodes(g.body):
            d = _deny_hit(n, nexts)
            if d:
                hits.append((n.get("line", 0), d))
    delegated = None
    unknown_call = None
    for g in funcs:
        for c in iter_calls(g):
            if c["k"] != "call":
                continue
            callee = c.get("callee") or {}
            root = _root(callee)
            if root in reqs or root in nexts or root in _GLOBALS:
                continue
            found = origins(model, rel, callee, g)
            passes_request = any(_root(a) in reqs for a in c.get("args") or [])
            for o in found:
                if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
                    tc = table_class(o.key)
                    if tc == "protective" and delegated is None:
                        delegated = f"delegates to {_text(callee)} ({o.key})"
                    elif tc is None and passes_request and unknown_call is None:
                        unknown_call = (f"calls {_text(callee)} with the request "
                                        f"(package {_pkg(o.key)} is not in the auth tables)")
                elif o.kind == "func" and depth < _MAX_DEPTH:
                    t = model.ir.get(o.file)
                    h = t.function(o.key) if t else None
                    if h is None or h.id == f.id and o.file == rel:
                        continue
                    sub = _analyze_fn(model, o.file, h, depth + 1)
                    if sub.cls == "protective" and delegated is None:
                        delegated = f"delegates to {_text(callee)}: {sub.reason}"
                    elif sub.cls == "unknown" and passes_request and unknown_call is None:
                        unknown_call = f"calls {_text(callee)}: {sub.reason}"
                elif o.kind in ("unknown", "method", "param") and passes_request and unknown_call is None:
                    unknown_call = f"calls {_text(callee)} with the request ({o.kind}: {o.key})"
    if delegated:
        return _Cls("protective", f"{where} {delegated}")
    if hits:
        line, what = min(hits)
        return _Cls("protective", f"{where} denies requests ({what}, line {line})")
    if unknown_call:
        return _Cls("unknown", f"{where} has no deny path and {unknown_call}")
    base = rel.rsplit("/", 1)[-1]
    if (f.name and AUTH_NAME_HINT.search(f.name)) or AUTH_NAME_HINT.search(base):
        return _Cls("never_denies", f"{where} looks like auth middleware but has no deny path",
                    [(rel, f.line, name, f.id)])
    return _Cls("not_auth", f"{where} has no deny path and no auth-like name")


def _classify_origin(model, o, depth: int) -> _Cls:
    if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
        tc = table_class(o.key)
        if tc == "protective":
            return _Cls("protective", f"{o.key} is a known auth middleware")
        if tc == "not_auth":
            return _Cls("not_auth", f"{o.key} is known not to authenticate")
        return _Cls("unknown", f"middleware from package {_pkg(o.key)} ({o.key}) is not in the auth tables")
    if o.kind == "func":
        t = model.ir.get(o.file)
        f = t.function(o.key) if t else None
        if f is None:
            return _Cls("unknown", f"function {o.key} not found in {o.file}")
        return _analyze_fn(model, o.file, f, depth)
    if o.kind == "method":
        return _Cls("unknown", f"middleware is the result of calling .{o.key}() on a library "
                               f"instance or parameter; its origin cannot be proven")
    if o.kind == "param":
        return _Cls("unknown", f"middleware is the parameter {o.key.rpartition(':')[2]}; "
                               f"its value depends on the caller")
    if o.kind == "unknown":
        return _Cls("unknown", f"middleware origin unresolved ({o.key})")
    return _Cls("unknown", f"a {o.kind} value is used as middleware")


def _classify(model, file: str, expr: dict, fn: FunctionIR) -> _Cls:
    memo = _memo(model, "jsauth_expr")
    key = (file, id(expr))
    if key in memo:
        return memo[key]
    k = expr.get("k")
    if k == "arr":
        res = _combine([_classify(model, file, i, fn) for i in expr.get("items") or []])
    elif k == "spread":
        res = _Cls("unknown", "spread middleware list")
    else:
        res = _combine([_classify_origin(model, o, 0) for o in origins(model, file, expr, fn)]
                       or [_Cls("unknown", "middleware has no resolvable origin")])
    memo[key] = res
    return res


def classify(model, file: str, expr: dict, fn: FunctionIR) -> tuple[MwClass, str]:
    """(class, reason) of the middleware expression `expr` written in `fn` of `file`."""
    r = _classify(model, file, expr, fn)
    return r.cls, r.reason


def classify_full(model, file: str, expr: dict, fn: FunctionIR) -> _Cls:
    """`classify` plus the never_denies functions involved (for JS-AUTHZ-002)."""
    return _classify(model, file, expr, fn)


# -- path matching --------------------------------------------------------------

def _segs(p: str | None) -> list[str]:
    return [s for s in (p or "").split("/") if s]


_SPECIAL = re.compile(r"[*?+()\[\]{}]")


def _match_express(P: list[str], S: list[str]) -> str:
    if len(S) < len(P):
        return "no"
    out = "yes"
    for p, s in zip(P, S):
        if p.startswith(":"):
            continue
        if _SPECIAL.search(p):
            out = "maybe"
        elif p.lower() != s.lower():
            return "no"
    return out


def _match_hono(P: list[str], S: list[str]) -> str:
    out = "yes"
    for i, p in enumerate(P):
        if p == "*" and i == len(P) - 1:
            if len(S) > i:
                return out
            return "maybe" if len(S) == i else "no"  # `/a/*` may also match `/a`
        if i >= len(S):
            return "no"
        if p == "*":
            continue
        if p.startswith(":"):
            if "{" in p:
                out = "maybe"
            continue
        if p != S[i]:
            return "no"
    return out if len(S) == len(P) else "no"


def _match(framework: str, ev: RouterEvent, path: str, dynamic: bool) -> str:
    """Does `use` event `ev` cover `path`? "yes" | "no" | "maybe"."""
    if ev.path is None:
        return "yes"
    P = _segs(ev.path)
    if not P or P == ["*"]:
        return "yes"
    if ev.meta.get("path_dynamic") or ev.meta.get("path_regex") or dynamic:
        return "maybe"
    S = _segs(path)
    return _match_hono(P, S) if framework == "hono" else _match_express(P, S)


# -- resolution -----------------------------------------------------------------

@dataclass
class AuthState:
    state: Literal["protected", "unprotected", "unknown"]
    source: str
    reasons: list[str] = field(default_factory=list)


def _mw_exprs(args: list[dict]) -> list[dict]:
    out = []
    for a in args:
        out += a.get("items") or [] if a.get("k") == "arr" else [a]
    return out


def _find_route_event(route: Route, events: dict[str, list[RouterEvent]]) -> RouterEvent | None:
    for ev in events.get(route.meta.get("router", ""), []):
        if (ev.kind == "route" and ev.file == route.file and ev.line == route.line
                and ev.args and _text(ev.args[-1]) == route.handler_name
                and f"{ev.verb if ev.verb else 'route'}({ev.path!r}, ...)"[:120] == route.raw_snippet):
            return ev
    return None


def _parents(events: dict[str, list[RouterEvent]]) -> dict:
    cached = _CHAINS.get(id(events))
    if cached is not None and cached[0] is events:
        return cached[1]
    parents: dict[str, list] = {}
    for evs in events.values():
        for ev in evs:
            if ev.kind == "mount":
                for child in ev.children:
                    parents.setdefault(child, []).append((ev.router, ev))
    _CHAINS.clear()
    _CHAINS[id(events)] = (events, parents)
    return parents


_CHAINS: dict = {}


def _chains(router: str, parents: dict, seen=()) -> list[list[RouterEvent]]:
    """Mount events from the root down to `router`, one list per way of reaching it."""
    ups = parents.get(router)
    if not ups or router in seen:
        return [[]]
    return [pre + [ev] for parent, ev in ups for pre in _chains(parent, parents, seen + (router,))]


class _Walk:
    """Findings of one chain walk."""

    def __init__(self):
        self.protective: list[tuple[str, str]] = []  # (middleware text, description)
        self.unknown: list[str] = []
        self.reasons: list[str] = []
        self.route_level: list[str] = []  # route's own protective middleware


def _consider(model, w: _Walk, ev: RouterEvent, exprs, label: str, *, route_level=False):
    for e in exprs:
        c = _classify(model, ev.file, e, ev.fn)
        text = _text(e)
        w.reasons.append(f"{label}: {text} is {c.cls} ({c.reason})")
        if c.cls == "protective":
            w.protective.append((text, f"{text} ({label})"))
            if route_level:
                w.route_level.append(text)
        elif c.cls == "unknown":
            w.unknown.append(f"{label}: {text}: {c.reason}")


def _walk_chain(model, route: Route, ev: RouterEvent, chain: list[RouterEvent],
                events: dict[str, list[RouterEvent]]) -> _Walk:
    framework = route.meta.get("framework", "express")
    dynamic = bool(route.meta.get("path_dynamic") or route.meta.get("path_regex"))
    w = _Walk()
    levels = [(m.router, m, join_path_segments(*[(x.path or "/") for x in chain[i:]], ev.path or "/"))
              for i, m in enumerate(chain)]
    levels.append((ev.router, ev, ev.path or "/"))
    for router, anchor, remaining in levels:
        for u in events.get(router, []):
            if u.kind != "use":
                continue
            m = _match(framework, u, remaining, dynamic)
            where = f"use({u.path!r}) at {u.file}:{u.line}" if u.path is not None else f"use at {u.file}:{u.line}"
            if m == "no":
                for e in _mw_exprs(u.args):
                    w.reasons.append(f"{where}: {_text(e)} does not cover {remaining}")
                continue
            same_file = u.file == anchor.file
            for e in _mw_exprs(u.args):
                c = _classify(model, u.file, e, u.fn)
                text = _text(e)
                if same_file and u.order > anchor.order:
                    w.reasons.append(f"{where}: {text} is {c.cls} but registered after the "
                                     f"route/mount at line {anchor.line}, so it does not apply")
                    continue
                w.reasons.append(f"{where}: {text} is {c.cls} ({c.reason})")
                if c.cls == "protective":
                    if not same_file:
                        w.unknown.append(f"auth registered in {u.file} but call order versus "
                                         f"{anchor.file} is unknown")
                    elif m == "maybe":
                        w.unknown.append(f"{text} at {u.file}:{u.line}: the engine cannot tell whether "
                                         f"{u.path!r} covers {remaining}")
                    else:
                        w.protective.append((text, f"{text} via {where}"))
                elif c.cls == "unknown":
                    w.unknown.append(f"{where}: {text}: {c.reason}")
        if anchor.kind == "mount":
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"mount middleware at {anchor.file}:{anchor.line}")
        else:
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"route middleware at {anchor.file}:{anchor.line}", route_level=True)
    return w


def _caps(route: Route) -> list[str]:
    m = route.meta
    out = []
    if m.get("unmounted"):
        out.append("router is not mounted anywhere the engine can see")
    if m.get("router_unresolved"):
        out.append("the router the route is registered on could not be resolved")
    if m.get("prefix_unverified"):
        out.append("the mount prefix could not be verified (the root app is unresolved)")
    if m.get("router_ambiguous"):
        out.append("the receiver may be a router or something else")
    return out


def resolve(model, route: Route, events: dict[str, list[RouterEvent]]) -> AuthState:
    """Resolve `route`'s auth state; stores `route.meta["auth"]` and `route.auth_decorators`."""
    state = _resolve(model, route, events)
    route.meta["auth"] = {"state": state.state, "source": state.source, "reasons": state.reasons}
    return state


def _resolve(model, route: Route, events) -> AuthState:
    ev = _find_route_event(route, events)
    if ev is None:
        route.auth_decorators = []
        return AuthState("unknown", "route registration not found",
                         ["the route's registration event could not be located"])
    chains = _chains(ev.router, _parents(events))
    exact = [c for c in chains
             if join_path_segments(*[(x.path or "/") for x in c], ev.path or "/") == route.path]
    walks = [_walk_chain(model, route, ev, c, events) for c in exact or chains]
    reasons = list(dict.fromkeys(r for w in walks for r in w.reasons))
    unknown = list(dict.fromkeys(u for w in walks for u in w.unknown))
    caps = _caps(route)
    reasons += [c for c in caps if c not in reasons]
    texts = list(dict.fromkeys(t for w in walks for t, _ in w.protective))

    if caps:
        # Not provably reached through the mounts the engine saw: protected only by
        # the route's own middleware, otherwise at best unknown.
        if all(w.route_level for w in walks):
            route.auth_decorators = texts
            return AuthState("protected", walks[0].route_level[0], reasons)
        route.auth_decorators = []
        return AuthState("unknown", caps[0], reasons + [u for u in unknown if u not in reasons])
    if all(w.protective for w in walks):
        route.auth_decorators = texts
        return AuthState("protected", walks[0].protective[0][1], reasons)
    route.auth_decorators = []
    if unknown or any(w.protective for w in walks):
        why = unknown[0] if unknown else "protected on some mount paths but not all"
        return AuthState("unknown", why, reasons + [u for u in unknown if u not in reasons])
    return AuthState("unprotected", "no authentication middleware found", reasons)
