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
from checks.jsengine.bindings import origins, resolve_objects, resolve_value
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.mw_scan import GLOBALS as _GLOBALS
from checks.jsengine.mw_scan import MAX_DEPTH as _MAX_DEPTH
from checks.jsengine.mw_scan import Scan, literal_bool as _literal_bool, nodes as _nodes, root as _root
from checks.jsengine.routes_express import RouterEvent, _text
from core.models import Route
from core.paths import join_path_segments

MwClass = Literal["protective", "not_auth", "never_denies", "unknown"]


@dataclass
class _Cls:
    cls: MwClass
    reason: str
    never: list = field(default_factory=list)  # [(file, line, name, fid)] never_denies functions
    files: list = field(default_factory=list)  # files whose code decided the class


def _combine(items: list[_Cls]) -> _Cls:
    if not items:
        return _Cls("not_auth", "no middleware")
    never = [n for i in items for n in i.never]
    files = list(dict.fromkeys(f for i in items for f in i.files))
    classes = {i.cls for i in items}
    reason = "; ".join(dict.fromkeys(i.reason for i in items))
    if len(items) == 1:
        return items[0]
    if classes == {"protective"}:
        return _Cls("protective", reason, never, files)
    if classes == {"not_auth"}:
        return _Cls("not_auth", reason, never, files)
    if "unknown" in classes or "protective" in classes:
        return _Cls("unknown", reason, never, files)  # alternatives disagree: nothing is proven
    return _Cls("never_denies", reason, never, files)


def _sequence(items: list[_Cls]) -> _Cls:
    """Middleware that run one after another: a protective one stops every request that
    fails it, whatever follows; otherwise anything unproven keeps the result unproven."""
    if not items:
        return _Cls("not_auth", "no middleware")
    if len(items) == 1:
        return items[0]
    never = [n for i in items for n in i.never]
    files = list(dict.fromkeys(f for i in items for f in i.files))
    reason = "; ".join(dict.fromkeys(i.reason for i in items))
    classes = {i.cls for i in items}
    for cls in ("protective", "unknown", "never_denies"):
        if cls in classes:
            return _Cls(cls, reason, never, files)
    return _Cls("not_auth", reason, never, files)


# -- expression helpers ---------------------------------------------------------

# -- classification -------------------------------------------------------------

def _memo(model, name: str) -> dict:
    return model.cache.setdefault(name, {})


def _pkg(key: str) -> str:
    return key[4:].rpartition("#")[0]


_STRICT_OPTION_PKGS = {"express-jwt", "koa-jwt"}
_WEAK_KEYS = {"credentialsRequired": False, "passthrough": True}
_PASSPORT_PKGS = {"passport", "koa-passport"}
_UNREADABLE = "__unreadable__"


def _top_fn(model, file: str):
    f = model.ir.get(file)
    return f.function(f.top) if f else None


def _walk_parents(node, parent=None, grand=None):
    """(node, parent, grandparent) for every dict under `node`; lists are transparent."""
    if isinstance(node, dict):
        yield node, parent, grand
        for v in node.values():
            if isinstance(v, (dict, list)):
                yield from _walk_parents(v, node, parent)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_parents(v, parent, grand)


def _plain_use(model, file, g: FunctionIR, n, parent, grand) -> bool:
    """Is this reference to a variable only a member read, a spread source, or a direct
    argument of a library call?"""
    if not isinstance(parent, dict):
        return False
    if parent.get("k") == "member" and parent.get("obj") is n:
        g_k = grand.get("k") if isinstance(grand, dict) else None
        if g_k == "call" and grand.get("callee") is parent:
            return False  # a method call on it may change it
        if g_k in ("assign", "assignx") and grand.get("target") is parent:
            return False
        return not (g_k == "unary" and grand.get("op") in ("++", "--", "delete"))
    if "k" not in parent and parent.get("spread") and parent.get("value") is n:
        return True
    if parent.get("k") == "spread" and isinstance(grand, dict) and grand.get("k") == "arr":
        return True
    if parent.get("k") == "call" and any(a is n for a in parent.get("args") or []):
        found = origins(model, file, parent.get("callee") or {}, g)
        return bool(found) and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:")
                                   for o in found)
    return False


def _plain_value(model, file: str, name: dict) -> bool:
    """A first-party variable is readable only when every reference to it in its file is a
    plain use (see `_plain_use`); with its single definition (checked where the value is
    resolved) that means nothing can have changed it. Anything else is unreadable, which
    callers treat as weak. Changes made to an exported object from another file are not
    seen: a documented limit."""
    sym = name.get("sym")
    f = model.ir.get(file)
    if not sym or sym.startswith("npm:") or f is None:
        return True
    for g in f.functions:
        for n, parent, grand in _walk_parents(g.body):
            if n.get("k") == "name" and n.get("sym") == sym:
                if not _plain_use(model, file, g, n, parent, grand):
                    return False
    return True


def _option_sets(model, file, expr, fn, depth=0):
    """Possible key -> value-expr maps of an options expression, spreads followed and the
    last definition of a key winning; None for a map that could not be read in full. A
    variable that is not plainly used yields the marker key `__unreadable__`."""
    if expr.get("k") == "name" and not _plain_value(model, file, expr):
        return [{_UNREADABLE: expr}]
    out = []
    for _, lit in resolve_objects(model, file, expr, fn):
        if lit is None or lit.get("k") != "obj":
            out.append(None)
            continue
        cur: list = [{}]
        for pr in lit.get("props") or []:
            if pr.get("spread"):
                subs = _option_sets(model, file, pr.get("value") or {}, fn, depth + 1) \
                    if depth < _MAX_DEPTH else [None]
                cur = [None if c is None or sub is None else {**c, **sub} for c in cur for sub in subs]
            elif pr.get("key") is None:
                cur = [None for _ in cur]  # computed key: anything may be set
            else:
                cur = [None if c is None else {**c, pr["key"]: pr.get("value")} for c in cur]
        out += cur
    return out


def _strategies(model, file, expr, fn, depth=0) -> list[str] | None:
    """The strategy names of a passport.authenticate argument; None when not all literal."""
    if depth > 3 or (expr.get("k") == "name" and not _plain_value(model, file, expr)):
        return None
    r = resolve_value(model, file, expr, fn)
    if r is None:
        return None
    e, f2, fn2 = r
    if e.get("k") == "str":
        return [e.get("v", "")]
    if e.get("k") == "arr":
        names: list[str] = []
        for it in e.get("items") or []:
            sub = _strategies(model, f2, it, fn2, depth + 1)
            if sub is None:
                return None
            names += sub
        return names
    return None


def _weak_auth(model, origin) -> str | None:
    """Why a call of a table-listed auth middleware does not always deny, else None."""
    site = origin.site
    if not site or site.get("k") != "call":
        return None
    pkg = _pkg(origin.key) if origin.key.startswith("npm:") else ""
    strict = pkg in _STRICT_OPTION_PKGS
    fn = _top_fn(model, origin.file)
    args = site.get("args") or []
    if fn is None:
        if strict and args:
            return "options could not be read"
    else:
        for a in args:
            if a.get("k") == "func":
                continue
            for opts in _option_sets(model, origin.file, a.get("e") if a.get("k") == "spread" else a, fn):
                if opts is None:
                    if strict:
                        return "options could not be read"
                    continue
                if _UNREADABLE in opts:
                    return "an options variable is changed after it is defined or handed to other code"
                for key, bad in _WEAK_KEYS.items():
                    if key not in opts:
                        continue
                    v = _literal_bool(opts[key])
                    if v is bad:
                        return f"{key} is {str(bad).lower()}, so requests without credentials pass"
                    if v is None and strict:
                        return "options could not be read"
    callee = site.get("callee") or {}
    if callee.get("k") == "member" and callee.get("prop") == "authenticate":
        if any(a.get("k") == "func" for a in args):
            return "passport.authenticate with a callback: the callback decides whether to deny"
        if pkg in _PASSPORT_PKGS and fn is not None:
            strategies = _strategies(model, origin.file, args[0], fn) if args else None
            if strategies is None:
                return "the passport strategy could not be read"
            if "anonymous" in strategies:
                return "the anonymous strategy lets requests without credentials pass"
    return None


def _analyze_fn(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    memo = _memo(model, "jsauth_fn")
    key = (rel, f.id)
    if key in memo:
        return memo[key]
    memo[key] = _Cls("unknown", "recursive middleware", files=[rel])  # cycle guard
    memo[key] = res = _analyze_fn_body(model, rel, f, depth)
    return res


def _first_party(model, o, f, rel):
    t = model.ir.get(o.file)
    h = t.function(o.key) if t else None
    if h is None or (h.id == f.id and o.file == rel):
        return None
    return h


def _unprovable(f: FunctionIR) -> str | None:
    """Why the own-body denies of `f` cannot be proven: it reads `arguments`, or a rest or
    destructured parameter sits where `next` would be."""
    body = list(_nodes(f.body))
    if any(n.get("k") == "name" and n.get("id") == "arguments" for n in body):
        return "it reads `arguments`"
    if len(f.params) > 2 and f.params[2].name is None:
        return "its third parameter is destructured"
    for p in f.params[1:3]:
        if p.name and any(
                (n.get("k") == "member" and n.get("computed") is not None
                 and (n.get("obj") or {}).get("id") == p.name)
                or (n.get("k") == "spread" and (n.get("e") or {}).get("id") == p.name) for n in body):
            return f"the parameter {p.name} is indexed or spread (a rest parameter?)"
    return None


def _next_only_in(model, rel: str, scan: Scan, f: FunctionIR, c: dict) -> bool:
    """Is every reference to `next` in `f` an argument of call `c`, inside a function literal
    passed directly to it, or the deny form `next(<error>)`?"""
    allowed = {id(a) for a in c.get("args") or [] if a.get("k") == "name" and a.get("id") in scan.passes}
    for a in c.get("args") or []:
        g = model.ir[rel].function(a.get("ref")) if a.get("k") == "func" else None
        if g is not None:
            allowed |= {id(n) for n, _ in scan.all_refs(g)}
    return all(id(n) in allowed or id(n) in scan.deny_ids for n, _ in scan.all_refs(f))


def _analyze_fn_body(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    name = f.name or "<anonymous>"
    where = f"{name} ({rel}:{f.line})"
    base = rel.rsplit("/", 1)[-1]
    hinted = bool((f.name and AUTH_NAME_HINT.search(f.name)) or AUTH_NAME_HINT.search(base))
    names = [p.name for p in f.params if p.name]
    nexts = {p.name for p in f.params if p.name == "next"}
    if len(f.params) == 3 and f.params[2].name:
        nexts.add(f.params[2].name)
    if len(f.params) == 2 and f.params[1].name and any(
            n.get("k") == "call" and (n.get("callee") or {}).get("k") == "name"
            and n["callee"].get("id") == f.params[1].name and not n.get("args") for n in _nodes(f.body)):
        nexts.add(f.params[1].name)  # (c, next) of Hono and (ctx, next) of Koa under another name
    if len(f.params) == 4:
        return _Cls("not_auth", f"{where} is an error-handling middleware (4 parameters); "
                                f"it only runs after an error, so it cannot protect a route",
                    files=[rel])
    reqs = set(names) - nexts
    files = [rel]

    scan = Scan(nexts, (model, rel, f), deny_next=hinted)
    scan.block(f.body)
    hits = list(scan.hits)

    # Delegation: a table auth factory invoked with the request, or a protective first-party
    # function, counts only as an unconditional body-level statement while every other use
    # of `next` is an argument of it. Any other use of such a call makes the class unknown.
    uncond = {id(c) for c, ok, _ in scan.body_calls if ok}
    event = {id(c): i for c, _, i in scan.body_calls}
    delegated = weak = unproven = None
    deleg_events: list[int] = []
    nested = [model.ir[rel].function(n.get("ref")) for n in _nodes(f.body) if n.get("k") == "func"]
    for g in [f] + [x for x in nested if x is not None]:
        for c in iter_calls(g):
            if c["k"] != "call" or not any(_root(a) in reqs for a in c.get("args") or []):
                continue
            if g is f and id(c) not in scan.seen_calls:
                continue  # dead code
            callee = c.get("callee") or {}
            for o in origins(model, rel, callee, g):
                target = None
                if o.kind == "call" and o.key.startswith("npm:") and table_class(o.key) == "protective":
                    w = _weak_auth(model, o)
                    if w is not None:
                        weak = weak or f"calls {_text(callee)}: {w}"
                        for a in (o.site or {}).get("args") or []:  # a callback of the auth call may deny
                            cbf = model.ir[rel].function(a.get("ref")) if a.get("k") == "func" else None
                            if cbf is not None:
                                cb = Scan()
                                cb.block(cbf.body)
                                hits += cb.hits + cb.weak_hits
                        continue
                    target = f"delegates to {_text(callee)} ({o.key})"
                elif o.kind == "func" and depth < _MAX_DEPTH and g is f:
                    h = _first_party(model, o, f, rel)
                    if h is None:
                        continue
                    sub = _analyze_fn(model, o.file, h, depth + 1)
                    files += sub.files
                    if sub.cls == "protective":
                        target = f"delegates to {_text(callee)}: {sub.reason}"
                if target is None:
                    continue
                if g is f and id(c) in uncond and _next_only_in(model, rel, scan, f, c):
                    delegated = delegated or target
                    deleg_events.append(event[id(c)])
                else:
                    unproven = unproven or (f"{_text(callee)} is not an unconditional statement, or `next` "
                                            f"is used elsewhere in the function")

    unknown_call = None
    for g in [f] + [x for x in nested if x is not None]:
        for c in iter_calls(g):
            if c["k"] != "call" or unknown_call:
                continue
            callee = c.get("callee") or {}
            root = _root(callee)
            if root in reqs or root in nexts or root in _GLOBALS:
                continue
            if not any(_root(a) in reqs for a in c.get("args") or []):
                continue
            for o in origins(model, rel, callee, g):
                if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
                    if table_class(o.key) is None:
                        unknown_call = (f"calls {_text(callee)} with the request "
                                        f"(package {_pkg(o.key)} is not in the auth tables)")
                elif o.kind == "func" and depth < _MAX_DEPTH:
                    h = _first_party(model, o, f, rel)
                    if h is None:
                        continue
                    sub = _analyze_fn(model, o.file, h, depth + 1)
                    files += sub.files
                    if sub.cls == "unknown":
                        unknown_call = f"calls {_text(callee)}: {sub.reason}"
                elif o.kind in ("unknown", "method", "param"):
                    unknown_call = f"calls {_text(callee)} with the request ({o.kind}: {o.key})"
    files = list(dict.fromkeys(files))

    why = _unprovable(f)
    if why:
        return _Cls("unknown", f"{where} cannot be analysed: {why}", files=files)
    events = scan.denies + deleg_events
    if scan.leaks and events and min(i for i, _ in scan.leaks) < max(events):
        line = min(scan.leaks)[1]
        return _Cls("unknown", f"{where} lets some requests through without the check (line {line})",
                    files=files)
    if delegated and not weak:
        return _Cls("protective", f"{where} {delegated}", files=files)
    if (hits or scan.weak_hits) and not hinted:
        line, what = min(hits or scan.weak_hits)
        return _Cls("unknown", f"{where} denies with {what} (line {line}) but is not named like "
                               f"auth; verify it enforces authentication", files=files)
    if hits:
        line, what = min(hits)
        return _Cls("protective", f"{where} denies requests ({what}, line {line})", files=files)
    if scan.weak_hits:
        line, what = min(scan.weak_hits)
        return _Cls("unknown", f"{where} denies only for some requests ({what}, line {line})", files=files)
    if scan.muted_hits:
        line, what = min(scan.muted_hits)
        return _Cls("unknown", f"{where} only denies after or alongside passing the request on "
                               f"({what}, line {line})", files=files)
    if unproven:
        return _Cls("unknown", f"{where}: {unproven}", files=files)
    if weak:
        return _Cls("unknown", f"{where} {weak}", files=files)
    if unknown_call:
        return _Cls("unknown", f"{where} has no deny path and {unknown_call}", files=files)
    if hinted:
        return _Cls("never_denies", f"{where} looks like auth middleware but has no deny path",
                    [(rel, f.line, name, f.id)], files)
    return _Cls("not_auth", f"{where} has no deny path and no auth-like name", files=files)


def _classify_origin(model, o, depth: int) -> _Cls:
    if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
        tc = table_class(o.key)
        if tc == "protective":
            w = _weak_auth(model, o)
            if w:
                return _Cls("unknown", f"{o.key}: {w}")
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
        res = _sequence([_classify(model, file, i, fn) for i in expr.get("items") or []])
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
    files: list[str] = field(default_factory=list)  # every file whose code was considered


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
        self.files: list[str] = []


def _consider(model, w: _Walk, ev: RouterEvent, exprs, label: str, *, route_level=False):
    for e in exprs:
        c = _classify(model, ev.file, e, ev.fn)
        text = _text(e)
        w.files += [ev.file, *c.files]
        w.reasons.append(f"{label}: {text} is {c.cls} ({c.reason})")
        if c.cls == "protective":
            w.protective.append((text, f"{text} ({label})"))
            if route_level:
                w.route_level.append(text)
        elif c.cls == "unknown":
            w.unknown.append(f"{label}: {text}: {c.reason}")


def _unconditional(fn: FunctionIR, c: dict) -> bool:
    """Is call `c` a top-level expression statement of `fn` (reached through its
    receiver chain only), i.e. not inside an if/loop/try/callback or an operand?"""
    for st in fn.body:
        if st.get("k") != "expr":
            continue
        e = st.get("e")
        while isinstance(e, dict):
            if e is c:
                return True
            k = e.get("k")
            if k == "await":
                e = e.get("e")
            elif k == "call":
                cal = e.get("callee") or {}
                e = cal.get("obj") if cal.get("k") == "member" else None
            elif k == "member":
                e = e.get("obj")
            else:
                break
    return False


def _abs_pos(model, ev: RouterEvent):
    """Where `ev` takes effect in source order: its own position when it sits in the module
    body, else the position of the single unconditional top-level call of its function;
    None when that cannot be established."""
    from checks.jsengine.routes_express import _Ctx

    if ev.fn.id == model.ir[ev.fn_file].top:
        return ev.order
    ctx = model.cache.get("jsauth_ctx")
    if ctx is None:
        ctx = model.cache["jsauth_ctx"] = _Ctx(model, None)
    sites = ctx.call_sites(ev.fn_file, ev.fn.id)
    if len(sites) != 1:
        return None
    rel, sfn, c = sites[0]
    if sfn.id != model.ir[rel].top or not _unconditional(sfn, c):
        return None
    return (rel, c.get("line", 0), 0)


def _order(model, u: RouterEvent, anchor: RouterEvent) -> str:
    """Does `use` event `u` run before `anchor`? "before" | "after" | "cross_file" | "unprovable"."""
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        if u.order > anchor.order:
            return "after"
    else:
        pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
        if pu is not None and pa is not None and pu[0] == pa[0] and pu > pa:
            return "after"
    if u.site is None or not _unconditional(u.fn, u.site):
        return "unprovable"  # conditional, in a callback or loop: it may not run
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return "before"
    pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
    if pu is None or pa is None:
        return "unprovable"
    if pu[0] != pa[0]:
        return "cross_file"
    return "before"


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
            order = _order(model, u, anchor)
            w.files.append(u.file)
            for e in _mw_exprs(u.args):
                c = _classify(model, u.file, e, u.fn)
                text = _text(e)
                w.files += c.files
                if order == "after":
                    w.reasons.append(f"{where}: {text} is {c.cls} but registered after the "
                                     f"route/mount at line {anchor.line}, so it does not apply")
                    continue
                w.reasons.append(f"{where}: {text} is {c.cls} ({c.reason})")
                if c.cls == "protective":
                    if order == "cross_file":
                        w.unknown.append(f"auth registered in {u.file} but call order versus "
                                         f"{anchor.file} is unknown")
                    elif order == "unprovable":
                        w.unknown.append(f"auth {text} registered at {u.file}:{u.line} but whether it "
                                         f"runs before {anchor.file}:{anchor.line} cannot be proven "
                                         f"(conditional, callback or unresolved call site)")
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
    files = list(dict.fromkeys([route.file] + [f for w in walks for f in w.files]))

    if caps:
        # Not provably reached through the mounts the engine saw: protected only by
        # the route's own middleware, otherwise at best unknown.
        if all(w.route_level for w in walks):
            route.auth_decorators = texts
            return AuthState("protected", walks[0].route_level[0], reasons, files)
        route.auth_decorators = []
        return AuthState("unknown", caps[0], reasons + [u for u in unknown if u not in reasons], files)
    if all(w.protective for w in walks):
        route.auth_decorators = texts
        return AuthState("protected", walks[0].protective[0][1], reasons, files)
    route.auth_decorators = []
    if unknown or any(w.protective for w in walks):
        why = unknown[0] if unknown else "protected on some mount paths but not all"
        return AuthState("unknown", why, reasons + [u for u in unknown if u not in reasons], files)
    return AuthState("unprotected", "no authentication middleware found", reasons, files)
