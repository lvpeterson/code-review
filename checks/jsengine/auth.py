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

from checks.jsengine import assumptions, casing, classes, flow, objuse, table_options, unless, writes
from checks.jsengine.auth_tables import AUTH_NAME_HINT, STATE_READERS, key_in, table_class
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import callee_name as _callee_name
from checks.jsengine.exprs import hidden_writes, is_test_file as _is_test_file, proving
from checks.jsengine.exprs import nodes as _nodes
from checks.jsengine.exprs import prop_of as _prop_of
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.common import call_sites, is_generator, load_kind, text_of as _text
from checks.jsengine.passport_reg import registrations
from checks.jsengine.options import MAX_DEPTH as _MAX_DEPTH
from checks.jsengine.options import plain_value as _plain_value
from checks.jsengine.routes_express import RouterEvent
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


_PASSPORT_PKGS = {"passport", "koa-passport"}


def _top_fn(model, file: str):
    f = model.ir.get(file)
    return f.function(f.top) if f else None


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


def _weak_strategy(model, strategies: list[str]) -> str | None:
    """Why a passport.authenticate over these strategy names may let a request through, else None.
    Only a name whose every registration is a strategy that checks the credential itself qualifies
    (see passport_reg)."""
    reg = registrations(model)
    for name in strategies:
        if name == "anonymous":
            return "the anonymous strategy lets requests without credentials pass"
        if name == "session":
            return "the session strategy passes requests without a session on to the route"
        if reg.bad_all:
            return "the project has a passport registration that cannot be followed, so any strategy may let requests through"
        if name in reg.bad:
            return f"the passport strategy {name!r} is not accepted: {reg.bad[name]}"
        if name not in reg.ok:
            return (f"no registration of the passport strategy {name!r} with a library that checks the credential "
                    f"itself was found, and a verify callback is not analysed")
    return None


def _weak_auth(model, origin) -> str | None:
    """Why a call of a table-listed auth middleware does not always deny, else None."""
    site = origin.site
    if not site or site.get("k") != "call":
        return None
    pkg = _pkg(origin.key) if origin.key.startswith("npm:") else ""
    if key_in(STATE_READERS, origin.key):
        if not assumptions.server_state_trusted():
            return assumptions.STATE_REASON
        if writes.unread_writes(model):
            return "server state may be written in a file the engine does not analyse, or in a test file"
    fn = _top_fn(model, origin.file)
    args = site.get("args") or []
    if fn is None:
        if args:
            return "options could not be read"
    else:
        why = table_options.refusal(model, origin, fn)
        if why:
            return why
    callee = site.get("callee") or {}
    direct = _prop_of(callee) == "authenticate"
    if pkg in _PASSPORT_PKGS and origin.key.endswith("authenticate") and not direct:
        return "passport.authenticate is called through another name, so its strategy is not read"
    if direct:
        if any(a.get("k") == "func" for a in args):
            return "passport.authenticate with a callback: the callback decides whether to deny"
        if pkg in _PASSPORT_PKGS and fn is not None:
            strategies = _strategies(model, origin.file, args[0], fn) if args else None
            if strategies is None:
                return "the passport strategy could not be read"
            return _weak_strategy(model, strategies)
    return None


_DENY_STATUS = {401, 403}
_DENY_NAMES = {"UNAUTHORIZED", "FORBIDDEN"}
_THROW_NAME = re.compile(r"(?i)unauthori[sz]ed|forbidden|httpexception|auth")
_THROW_MSG = re.compile(r"(?i)unauthori[sz]ed|forbidden")
_LOGIN = re.compile(r"(?i)login|signin")
_STATUS_CALLS = {"status", "sendStatus", "writeHead"}
_BODY_CALLS = {"json", "text", "body", "html", "newResponse"}
_GLOBALS = {"console", "JSON", "Math", "Object", "Array", "String", "Number", "Promise", "Date",
            "Buffer", "process", "Boolean", "Error", "Symbol", "Reflect"}


def _root(e) -> str | None:
    """The leftmost identifier of a member, call, await or unary chain."""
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


def _strings(e):
    for n in _nodes(e):
        if n.get("k") == "str":
            yield n.get("v", "")
        elif n.get("k") == "tpl":
            yield from (p for p in n.get("parts") or [] if isinstance(p, str))


def _deny_hit(n: dict) -> str | None:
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
        if t.get("k") == "member" and _prop_of(t) == "statusCode" and _is_deny_status(n.get("value")):
            return "statusCode = 401/403"
    return None


def _error_next(n, nexts, catch_params) -> bool:
    """`next(<error construction | catch parameter>)`: a deny form of an auth-named function."""
    c = n.get("callee") or {}
    args = n.get("args") or []
    if n.get("k") != "call" or c.get("k") != "name" or c.get("id") not in nexts or len(args) != 1:
        return False
    a = args[0]
    name = _callee_name(a) if a.get("k") == "call" else ""
    return (a.get("k") == "new" or name.endswith("Error") or name in ("createError", "createHttpError")
            or (a.get("k") == "call" and _root(a.get("callee")) == "httpErrors")
            or (a.get("k") == "name" and a.get("id") in catch_params))


def _first_deny(model, rel, f: FunctionIR, nexts, hinted: bool):
    """(line, description) of the first deny form anywhere in the function, nested functions included."""
    found = list(flow.tree(model.ir[rel], f))
    catch = {n["param"] for n in found if n.get("k") == "try" and n.get("param")}
    hits = []
    for n in found:
        d = _deny_hit(n) or ("next(error)" if hinted and _error_next(n, nexts, catch) else None)
        if d:
            hits.append((n.get("line", 0), d))
    return min(hits) if hits else None


def _next_names(f: FunctionIR) -> set[str]:
    """The parameters that are `next`: the one called next, the third of three, and the second of
    two when it is called with no arguments (Hono and Koa)."""
    nexts = {p.name for p in f.params if p.name == "next"}
    if len(f.params) == 3 and f.params[2].name:
        nexts.add(f.params[2].name)
    if len(f.params) == 2 and f.params[1].name and any(
            n.get("k") == "call" and (n.get("callee") or {}).get("k") == "name"
            and n["callee"].get("id") == f.params[1].name and not n.get("args") for n in _nodes(f.body)):
        nexts.add(f.params[1].name)
    return nexts


def _analyze_fn(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    memo = _memo(model, "jsauth_fn")
    key = (rel, f.id, hidden_writes(model))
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


def _delegate_hook(model, rel, f, depth, style):
    """For flow.py: the argument positions of a call that receive `next` of a protective
    middleware invoked with the request (`passport.authenticate('jwt')(req, res, next)`, a table
    factory's result, or a first-party function that is itself protective)."""

    def hook(call, g):
        found = origins(model, rel, call.get("callee") or {}, g)
        positions = None
        for o in found:
            if o.kind == "call" and o.key.startswith("npm:") and table_class(o.key) == "protective":
                if _weak_auth(model, o) is not None:
                    return ()
                here = (1,) if style == "context" else (2,)
            elif o.kind == "func" and depth < _MAX_DEPTH:
                h = _first_party(model, o, f, rel)
                if h is None or _analyze_fn(model, o.file, h, depth + 1).cls != "protective":
                    return ()
                here = tuple(i for i, p in enumerate(h.params) if p.name in _next_names(h))
            else:
                return ()
            positions = here if positions is None else tuple(i for i in positions if i in here)
        # the request is the callee's first parameter
        return flow.Delegation(positions, 0) if positions else ()

    return hook


def _refusals(res, out: _Cls) -> _Cls:
    """A result that would have been different with a switch of assumptions.py on is `unknown`."""
    if not res.refused or out.cls == "protective":
        return out
    why = "; ".join(sorted(res.refused))
    return _Cls("unknown", f"{out.reason}; {why}", files=out.files)


def _analyze_fn_body(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    name = f.name or "<anonymous>"
    where = f"{name} ({rel}:{f.line})"
    base = rel.rsplit("/", 1)[-1]
    hinted = bool((f.name and AUTH_NAME_HINT.search(f.name)) or AUTH_NAME_HINT.search(base))
    names = [p.name for p in f.params if p.name]
    nexts = _next_names(f)
    if hidden_writes(model, rel):
        return _Cls("unknown", f"{where}: {rel} is nested too deeply to read in full, so the function or what "
                               f"it uses may be changed", files=[rel])
    if len(f.params) == 4:
        return _Cls("not_auth", f"{where} is an error-handling middleware (4 parameters); "
                                f"it only runs after an error, so it cannot protect a route",
                    files=[rel])
    reqs = set(names) - nexts
    style = "context" if len(f.params) == 2 else "express"
    env = flow.Env(style=style, req=frozenset(names[:1]),
                   res=frozenset(names[1:2]) if style == "express" else frozenset(),
                   delegate=_delegate_hook(model, rel, f, depth, style))
    res = flow.run(model, rel, f, sinks=frozenset(nexts), env=env)
    return _refusals(res, _verdict(model, rel, f, depth, style, res, where, hinted, reqs, nexts))


def _verdict(model, rel, f, depth, style, res, where, hinted, reqs, nexts) -> _Cls:
    name = f.name or "<anonymous>"
    files = list(res.files)

    if res.sinks and not res.unproven:
        why = ", ".join(dict.fromkeys(res.proofs))
        return _Cls("protective", f"{where}: every next() call requires {why} (line {min(res.sink_lines)})",
                    files=files)

    nested = [model.ir[rel].function(n.get("ref")) for n in _nodes(f.body) if n.get("k") == "func"]
    scopes = [f] + [x for x in nested if x is not None]
    weak = None
    for g in scopes:
        for c in iter_calls(g):
            if c["k"] != "call" or not any(_root(a) in reqs for a in c.get("args") or []):
                continue
            callee = c.get("callee") or {}
            for o in origins(model, rel, callee, g):
                if o.kind == "call" and o.key.startswith("npm:") and table_class(o.key) == "protective":
                    w = _weak_auth(model, o)
                    weak = weak or (f"calls {_text(callee)}: {w}" if w else None)

    cannot = [why for _, why in res.unproven if "cannot be tracked" in why]
    if cannot:
        return _Cls("unknown", f"{where} cannot be analysed: {cannot[0]}", files=files)
    deny = _first_deny(model, rel, f, nexts, hinted)
    if deny or weak or (res.delegations and res.unproven):
        if res.unproven:
            reason = res.unproven[0][1]
        elif weak:
            reason = weak
        else:
            reason = (f"denies with {deny[1]} (line {deny[0]}) but never passes the request on, so it "
                      f"proves nothing about the routes behind it")
        return _Cls("unknown", f"{where}: {reason}", files=files)

    unknown_call = None
    for g in scopes:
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
                elif o.kind in ("unknown", "method", "param", "prop"):
                    unknown_call = f"calls {_text(callee)} with the request ({o.kind}: {o.key})"
    files = list(dict.fromkeys(files))
    if unknown_call:
        return _Cls("unknown", f"{where} has no deny path and {unknown_call}", files=files)
    if hinted:
        return _Cls("never_denies", f"{where} looks like auth middleware but has no deny path",
                    [(rel, f.line, name, f.id)], files)
    return _Cls("not_auth", f"{where} has no deny path and no auth-like name", files=files)


_ROUTING = {"use", "all", "get", "post", "put", "patch", "delete", "options", "head"}


def _middleware_argument(model, rel, g, n, anc) -> bool:
    """Is `n` an argument (or an item of a list argument) of a routing call on an express app or router?"""
    i = len(anc) - 1
    while i >= 0 and anc[i].get("k") == "arr":
        n, i = anc[i], i - 1
    call = anc[i] if i >= 0 else {}
    callee = call.get("callee") or {}
    if call.get("k") != "call" or not any(a is n for a in call.get("args") or []) or _prop_of(callee) not in _ROUTING:
        return False
    found = origins(model, rel, callee["obj"], g)
    return bool(found) and all(o.kind == "call" and o.key.startswith("npm:express#") for o in found)


def _unless_method(model, o) -> bool:
    """Is the `.unless` of this call still the one express-jwt put there? Only when it is called on the
    middleware call itself, or on a variable holding it whose every reference is a `.unless(..)` call or
    a middleware argument."""
    receiver = ((o.site or {}).get("callee") or {}).get("obj") or {}
    if receiver is o.base.site:
        return True
    found = objuse.private(model, o.file, receiver)
    if found is None or found[0] is not o.base.site:
        return False
    for g, n, anc in found[1]:
        parent, grand = (anc[-1] if anc else {}), (anc[-2] if len(anc) > 1 else {})
        called = (_prop_of(parent) == "unless" and parent.get("obj") is n
                  and grand.get("k") == "call" and grand.get("callee") is parent)
        if not called and not _middleware_argument(model, o.file, g, n, anc):
            return False
    return True


def _classify_unless(model, o, depth: int, path: str | None) -> _Cls:
    """A table middleware called through `.unless`: protective for the routes it is not skipped for."""
    base = _classify_origin(model, o.base, depth, path)
    if base.cls != "protective":
        return base
    if not _unless_method(model, o):
        return _Cls("unknown", f"{o.base.key}: .unless may have been replaced; the middleware is aliased, changed "
                               f"or handed to other code")
    listed = unless.listed_paths(model, o, _top_fn(model, o.file))
    if listed is None:
        return _Cls("unknown", f"{o.base.key}: only .unless with literal strings in `path` is read")
    covered = "maybe" if path is None else unless.covers(listed, path)
    if covered == "maybe":
        return _Cls("unknown", f"{o.base.key}: .unless may skip it for requests to {path or 'this route'}")
    if covered == "no":
        return _Cls("not_auth", f"{o.base.key}: .unless lists {path}, so it does not run for this route")
    return _Cls("protective", f"{base.reason}; .unless does not list {path}")


def _classify_origin(model, o, depth: int, path: str | None = None) -> _Cls:
    if (o.kind == "method" and o.key == "unless" and o.base is not None and o.base.kind == "call"
            and table_class(o.base.key) == "protective"):
        return _classify_unless(model, o, depth, path)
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
    if o.kind == "prop":
        return _Cls("unknown", f"middleware is the property {o.key} of a library instance ({o.base.key}); "
                               f"what it does cannot be proven")
    if o.kind == "param":
        return _Cls("unknown", f"middleware is the parameter {o.key.rpartition(':')[2]}; "
                               f"its value depends on the caller")
    if o.kind == "unknown":
        return _Cls("unknown", f"middleware origin unresolved ({o.key})")
    return _Cls("unknown", f"a {o.kind} value is used as middleware")


def _classify(model, file: str, expr: dict, fn: FunctionIR, path: str | None = None) -> _Cls:
    """`path` is the full path of the route being resolved, when it is known."""
    memo = _memo(model, "jsauth_expr")
    key = (file, id(expr), path, hidden_writes(model))
    if key in memo:
        return memo[key]
    k = expr.get("k")
    if k == "arr":
        res = _sequence([_classify(model, file, i, fn, path) for i in expr.get("items") or []])
    elif k == "spread":
        res = _Cls("unknown", "spread middleware list")
    else:
        res = _combine([_classify_origin(model, o, 0, path) for o in origins(model, file, expr, fn)]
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


def _match_express(P: list[str], S: list[str], cased: bool = False) -> str:
    """`cased`: the project may route case-sensitively, so a difference in case alone proves nothing."""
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
        elif cased and p != s:
            out = "maybe"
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


def _match(framework: str, ev: RouterEvent, path: str, dynamic: bool, cased: bool = False) -> str:
    """Does `use` event `ev` cover `path`? "yes" | "no" | "maybe"."""
    if ev.path is None:
        return "yes"
    P = _segs(ev.path)
    if not P or P == ["*"]:
        return "yes"
    if ev.meta.get("path_dynamic") or ev.meta.get("path_regex") or dynamic:
        return "maybe"
    S = _segs(path)
    return _match_hono(P, S) if framework == "hono" else _match_express(P, S, cased)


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


def _doubtful(model, file: str, route: Route) -> str | None:
    """Why what a test file registers cannot protect a route of another file."""
    if file != route.file and _is_test_file(file) and load_kind(model, file) == "doubt":
        return f"it is not certain that the app loads the test file {file}"
    return None


def _consider(model, w: _Walk, ev: RouterEvent, exprs_, label: str, path, route: Route, *, route_level=False):
    for e in exprs_:
        c = _classify(model, ev.file, e, ev.fn, path)
        text = _text(e)
        w.files += [ev.file, *c.files]
        w.reasons.append(f"{label}: {text} is {c.cls} ({c.reason})")
        doubt = _doubtful(model, ev.file, route)
        if c.cls == "protective" and doubt:
            w.unknown.append(f"{label}: {text}: {doubt}")
        elif c.cls == "protective":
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


def _may_be_skipped(fn: FunctionIR, c: dict) -> bool:
    """May `fn` return or throw before it reaches the top-level statement of call `c`? In a method,
    an `await` before it also lets the caller go on without it."""
    leaves = ("return", "throw", "await") if fn.class_ else ("return", "throw")
    for st in fn.body:
        if st.get("k") == "expr" and any(n is c for n in _nodes(st)):
            return False
        if any(n.get("k") in leaves for n in _nodes(st)):
            return True
    return False


def _abs_pos(model, ev: RouterEvent):
    """Where `ev` takes effect in source order: its own position when it sits in the module
    body, else the position of the single unconditional top-level call of its function;
    None when that cannot be established."""
    if ev.fn.id == model.ir[ev.fn_file].top:
        return ev.order
    if is_generator(ev.fn) or not classes.calls_complete(model, ev.fn_file, ev.fn):
        return None  # it may run when, or where, the calls that can be counted do not say
    sites = call_sites(model, ev.fn_file, ev.fn.id)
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
    if u.site is None or hidden_writes(model, u.fn_file) or not _unconditional(u.fn, u.site):
        return "unprovable"  # conditional, in a callback or loop: it may not run
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return "before"
    if u.fn.id != model.ir[u.fn_file].top and _may_be_skipped(u.fn, u.site):
        return "unprovable"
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
    # what `.unless` compares: the whole path of the route, only when all of it is known
    known = not (dynamic or _caps(route))
    full = join_path_segments(*[(x.path or "/") for x in chain], ev.path or "/") if known else None
    levels = [(m.router, m, join_path_segments(*[(x.path or "/") for x in chain[i:]], ev.path or "/"))
              for i, m in enumerate(chain)]
    levels.append((ev.router, ev, ev.path or "/"))
    for router, anchor, remaining in levels:
        for u in events.get(router, []):
            if u.kind != "use":
                continue
            m = _match(framework, u, remaining, dynamic, casing.case_sensitive(model))
            where = f"use({u.path!r}) at {u.file}:{u.line}" if u.path is not None else f"use at {u.file}:{u.line}"
            if m == "no":
                for e in _mw_exprs(u.args):
                    w.reasons.append(f"{where}: {_text(e)} does not cover {remaining}")
                continue
            order = _order(model, u, anchor)
            w.files.append(u.file)
            for e in _mw_exprs(u.args):
                c = _classify(model, u.file, e, u.fn, full)
                text = _text(e)
                w.files += c.files
                if order == "after":
                    w.reasons.append(f"{where}: {text} is {c.cls} but registered after the "
                                     f"route/mount at line {anchor.line}, so it does not apply")
                    continue
                w.reasons.append(f"{where}: {text} is {c.cls} ({c.reason})")
                if c.cls == "protective":
                    if u.meta.get("one_of_several"):
                        w.unknown.append(f"{where}: {text}: the receiver may be another router than "
                                         f"this one")
                    elif _doubtful(model, u.file, route):
                        w.unknown.append(f"{where}: {text}: {_doubtful(model, u.file, route)}")
                    elif order == "cross_file":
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
                      f"mount middleware at {anchor.file}:{anchor.line}", full, route)
        else:
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"route middleware at {anchor.file}:{anchor.line}", full, route, route_level=True)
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


def too_deep(model, file: str, line: int) -> str:
    """Note that the code at `file:line` could not be evaluated, and say so."""
    note = f"{file}:{line}: code nested too deeply to evaluate; its authentication is unknown"
    if note not in model.notes:
        model.notes.append(note)
    return note


def record(route: Route, state: AuthState, texts: list[str]) -> AuthState:
    """Store a resolution on its route: `meta["auth"]` and, in `auth_decorators`, `texts`."""
    route.auth_decorators = texts
    route.meta["auth"] = {"state": state.state, "source": state.source, "reasons": state.reasons}
    return state


def resolve(model, route: Route, events: dict[str, list[RouterEvent]]) -> AuthState:
    """Resolve `route`'s auth state and record it on the route."""
    try:
        with proving(model):
            state, texts = _resolve(model, route, events)
    except RecursionError:  # evaluating deeply nested code: no verdict, and the other routes go on
        why = too_deep(model, route.file, route.line)
        state, texts = AuthState("unknown", why, [why], [route.file]), []
    return record(route, state, texts)


def _resolve(model, route: Route, events) -> tuple[AuthState, list[str]]:
    ev = _find_route_event(route, events)
    if ev is None:
        return AuthState("unknown", "route registration not found",
                         ["the route's registration event could not be located"]), []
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

    if route.meta.get("router_shared"):
        why = "the router may be created more than once, so what it is given cannot be told apart"
        return AuthState("unknown", why, reasons + [why], files), []

    if caps:
        # Not provably reached through the mounts the engine saw: protected only by
        # the route's own middleware, otherwise at best unknown.
        if all(w.route_level for w in walks):
            return AuthState("protected", walks[0].route_level[0], reasons, files), texts
        return AuthState("unknown", caps[0], reasons + [u for u in unknown if u not in reasons], files), []
    if all(w.protective for w in walks):
        return AuthState("protected", walks[0].protective[0][1], reasons, files), texts
    if unknown or any(w.protective for w in walks):
        why = unknown[0] if unknown else "protected on some mount paths but not all"
        return AuthState("unknown", why, reasons + [u for u in unknown if u not in reasons], files), []
    return AuthState("unprotected", "no authentication middleware found", reasons, files), []
