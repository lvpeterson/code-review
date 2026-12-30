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

import bisect
import re
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Literal

from checks.jsengine import (assumptions, casing, classes, credential_writes, flow, inventory, objuse, table_options,
                             unless, writes)
from checks.jsengine.auth_tables import AUTH_NAME_HINT, STATE_READERS, key_in, table_class
from checks.jsengine.bindings import origins, resolve_function, resolve_value
from checks.jsengine.exprs import callee_name as _callee_name
from checks.jsengine.exprs import hidden_writes, is_test_file as _is_test_file, proving
from checks.jsengine.exprs import nodes as _nodes
from checks.jsengine.exprs import prop_of as _prop_of
from checks.jsengine.ir import FunctionIR, ParamIR, iter_calls
from checks.jsengine.common import call_sites, is_generator, load_kind, text_of as _text, unrun
from checks.jsengine.passport_reg import registrations
from checks.jsengine.options import MAX_DEPTH as _MAX_DEPTH
from checks.jsengine.options import plain_value as _plain_value
from checks.jsengine.options import walk_parents
from checks.jsengine.routes_express import (EXPRESS, RouterEvent, _Ctx, _identity, _literal_items, _param_args,
                                            _post_order, _router_origins)
from core.models import Route
from core.paths import join_path_segments

MwClass = Literal["protective", "not_auth", "never_denies", "unknown"]


@dataclass
class _Cls:
    cls: MwClass
    reason: str
    never: list = field(default_factory=list)  # [(file, line, name, fid)] never_denies functions
    files: list = field(default_factory=list)  # files whose code decided the class
    falsy: bool = False  # a guard that may refuse by what it returns, not only by throwing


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

@contextmanager
def _dialect(model, koa: bool):
    """Judge middleware as Koa's (a context and `next`, `ctx.throw`, `koa-compose`) while inside."""
    before = model.cache.get("jsauth_koa", False)
    model.cache["jsauth_koa"] = koa
    try:
        yield
    finally:
        model.cache["jsauth_koa"] = before


def _is_koa(model) -> bool:
    return model.cache.get("jsauth_koa", False)


def _state_holder(e) -> bool:
    return isinstance(e, dict) and (e.get("k") == "name" and e.get("id") == "state"
                                    or e.get("k") == "member" and e.get("prop") == "state")


def _may_hold_secret(e) -> bool:
    """May an object written as or into `ctx.state` carry a `secret`?"""
    if not isinstance(e, dict) or e.get("k") != "obj":
        return True
    return any(p.get("spread") or p.get("key") in (None, "secret") for p in e.get("props") or [])


# calls that change their first argument
_ASSIGNERS = {"assign", "assignIn", "merge", "mergeWith", "extend", "defaults", "defaultsDeep",
              "defineProperty", "defineProperties", "set", "setWith", "update", "updateWith", "setPrototypeOf"}
_PATH_WRITERS = {"defineProperty", "set", "setWith", "update", "updateWith"}  # (target, key, value)
# keys of a context that the proof of a denial relies on; None is a key that is not known
_DENIAL_KEYS = {None, "__proto__", "throw", "assert", "status", "response"}
_SECRET_KEYS = {None, "__proto__", "secret"}


def _targets(t):
    """The member expressions that an assignment to the target or pattern `t` writes."""
    if not isinstance(t, dict):
        return
    k = t.get("k")
    if k == "member":
        yield t
    elif k == "obj":
        for p in t.get("props") or []:
            yield from _targets(p.get("value"))
    elif k == "arr":
        for i in t.get("items") or []:
            yield from _targets(i)
    elif k == "spread":
        yield from _targets(t.get("e"))
    elif k == "assignx":
        yield from _targets(t.get("target"))


def _assigner(call) -> str | None:
    callee = call.get("callee") or {}
    name = callee.get("prop") if callee.get("k") == "member" else callee.get("id")
    return name if name in _ASSIGNERS else None


def _keys_given(name: str, args: list) -> list:
    """[(key, value)] that the call `name(target, ...args)` writes; key None when not known."""
    if name in _PATH_WRITERS:
        if not args or args[0].get("k") != "str":
            return [(None, None)]
        head, _, rest = args[0].get("v", "").partition(".")
        if rest:  # a path: `state.secret`
            return [(head, {"k": "obj", "props": [{"key": rest.split(".")[0]}]})]
        return [(head, args[1] if len(args) > 1 else None)]
    if name == "setPrototypeOf":
        return [(None, None)]
    out = []
    for a in args:
        if a.get("k") != "obj":
            return [(None, None)]
        for p in a.get("props") or []:
            out.append((None if p.get("spread") else p.get("key"), p.get("value")))
    return out


def _other_use(n, parent, grand, written, reading=frozenset()) -> set:
    """For a reference `n` to an object that must not change: the keys that may be written through
    it, empty when it is only read. None stands for any key: aliased or handed on."""
    if not isinstance(parent, dict):
        return {None}
    k = parent.get("k")
    if k == "member" and parent.get("obj") is n:
        return {parent.get("prop")} if id(parent) in written else set()
    if k == "var" and parent.get("pattern") or k in ("unary", "expr", "loop"):
        return set()
    if k in ("assign", "assignx"):
        if parent.get("target") is n or (parent.get("target") or {}).get("k") in ("obj", "arr"):
            return set()  # a replacement is judged where it is made; a pattern only reads
        return {None}
    if (k == "bin" and (parent.get("op") in ("==", "===", "!=", "!==", "in", "instanceof")
                        or parent.get("op") == "&&" and parent.get("l") is n)
            or k == "if" and parent.get("cond") is n or k == "cond" and parent.get("test") is n
            or k == "spread" or k is None and parent.get("spread")):
        return set()  # a test or a copy
    if k == "call" and id(parent) in reading and any(a is n for a in parent.get("args") or []):
        return set()
    if k == "call" and _assigner(parent):
        args = parent.get("args") or []
        if args and args[0] is n:
            return {key for key, _ in _keys_given(_assigner(parent), args[1:])}
        if args and args[0].get("k") == "obj":
            return set()  # copied into a new object
    return {None}


def _replaced_globals(model) -> set:
    """Which of `console` and `JSON` the project may replace or change: a name used in any way but
    reading a member of it, or a member of it written."""
    if "jsauth_replaced_globals" not in model.cache:
        out = model.cache["jsauth_replaced_globals"] = set()
        for f in model.ir.values():
            out |= {n.get("local") for i in f.imports for n in i.names} & {"console", "JSON"}
            for fn in f.functions:
                out |= {p.name for p in fn.params} & {"console", "JSON"}
                for n, parent, _ in walk_parents(fn.body):
                    if n.get("k") == "var" and n.get("name") in ("console", "JSON"):
                        out.add(n["name"])
                    if n.get("k") == "name" and n.get("id") in ("console", "JSON") and not (
                            (parent or {}).get("k") == "member" and parent.get("obj") is n):
                        out.add(n["id"])
                    elif n.get("k") in ("assign", "assignx"):
                        for t in _targets(n.get("target")):
                            out |= {x for x in ("console", "JSON")
                                    if x in (t.get("prop"), (t.get("obj") or {}).get("id"),
                                             (t.get("obj") or {}).get("prop"))}
    return model.cache["jsauth_replaced_globals"]


def _reading_calls(model, fn) -> set:
    """The ids of the calls of `fn` that only read what they are given: the global `console.*`, and
    `JSON.stringify` without a replacer function."""
    out = set()
    for n in _nodes(fn.body):
        callee = n.get("callee") or {}
        base = callee.get("obj") or {}
        if n.get("k") != "call" or base.get("k") != "name" or base.get("sym") \
                or base.get("id") in _replaced_globals(model):
            continue
        if base.get("id") == "console" or base.get("id") == "JSON" and callee.get("prop") == "stringify" \
                and all(a.get("k") in ("null", "num", "str") for a in (n.get("args") or [])[1:]):
            out.add(id(n))
    return out


def _context_names(f) -> tuple[set, set]:
    """(names that are surely taken for a context, names that may be one) in the file `f`."""
    sure = {"ctx", "context"}
    maybe = set()
    for fn in f.functions:
        first = fn.params[0].name if fn.params else None
        if first:
            maybe.add(first)
            if _next_names(fn):
                sure.add(first)
    for fn in f.functions:
        for n in _nodes(fn.body):
            if n.get("k") == "var" and n.get("name") and (n.get("init") or {}).get("k") == "name":
                for names in (sure, maybe):
                    if n["init"].get("id") in names:
                        names.add(n["name"])
    return sure, maybe | sure


def _passed_contexts(model, names: dict) -> None:
    """Add to `names` ({file: (surely, maybe)}) the parameters of first-party functions that are
    given a context, however they are named."""
    for _ in range(3):  # a context handed on again
        added = False
        for rel, f in model.ir.items():
            for fn in f.functions:
                for c in iter_calls(fn):
                    at = [i for i, a in enumerate(c.get("args") or [])
                          if a.get("k") == "name" and a.get("id") in names[rel][0]]
                    hit = resolve_function(model, rel, c.get("callee") or {}, fn) if at else None
                    for i in at if hit else []:
                        name = hit[1].params[i].name if i < len(hit[1].params) else None
                        if name and name not in names[hit[0]][0]:
                            names[hit[0]][0].add(name)
                            names[hit[0]][1].add(name)
                            added = True
        if not added:
            return


def _is_context(e, names, fn) -> bool:
    k = e.get("k")
    if k == "name":
        return e.get("id") in names or e.get("id") == "this" and is_generator(fn)
    return k == "member" and e.get("prop") in ("ctx", "context")


def _is_app_context(model, rel, fn, e) -> bool:
    """Is `e` the `context` of a Koa app, the prototype of every `ctx`?"""
    if e.get("k") != "member" or e.get("prop") != "context":
        return False
    base = e.get("obj") or {}
    if base.get("k") == "member":
        return base.get("prop") == "app"
    if base.get("k") != "name" or base.get("id") == "this":
        return False
    return any(o.kind in ("param", "unknown") or o.kind == "new" and o.key == "npm:koa#default"
               for o in origins(model, rel, base, fn))


def _state_bindings(f, fn, loose):
    """(name, its node in the pattern) for what a pattern binds to the `state` of a context; the name
    is "" when it is bound in another way."""
    patterns = [p.pattern for p in fn.params[:1] if p.pattern]
    patterns += [n["pattern"] for n in _nodes(fn.body) if n.get("k") == "var" and n.get("pattern")
                 and n.get("init") and _is_context(n["init"], loose, fn)]
    for pattern in patterns:
        for p in pattern.get("props") or [] if pattern.get("k") == "obj" else []:
            value = p.get("value") or {}
            if p.get("spread"):
                if fn.params and fn.params[0].pattern is not pattern:
                    yield "", None
            elif p.get("key") == "state" and value.get("k") != "obj":
                if value.get("k") == "assignx":  # with a default
                    value = value.get("target") or {}
                if value.get("k") != "obj":
                    yield value.get("id", "") if value.get("k") == "name" else "", value


def _file_context_writes(model, rel, f, names) -> set:
    out: set = set()
    sure, loose = names
    if any(i.spec.startswith("koa/lib/context") or i.spec == "koa/lib/application" for i in f.imports):
        out.add("deny")
    if any(fn.class_ and fn.name == "createContext" for fn in f.functions):
        out.add("deny")

    def state_use(keys):
        if keys & _SECRET_KEYS:
            out.add("secret")

    for fn in f.functions:
        refs = list(walk_parents(fn.body))
        written = {id(t) for n, _, _ in refs if n.get("k") in ("assign", "assignx")
                   for t in _targets(n.get("target"))}
        reading = _reading_calls(model, fn)
        bound = list(_state_bindings(f, fn, loose))
        declared = {id(node) for _, node in bound}  # the name in its own pattern is no use of it
        for name in {name for name, _ in bound}:
            if not name:
                out.add("secret")
                continue
            for g in f.functions:
                if not (g is fn or fn.line <= g.line <= (fn.end_line or fn.line)):
                    continue
                inner = list(walk_parents(g.body))
                wrote = {id(t) for n, _, _ in inner if n.get("k") in ("assign", "assignx")
                         for t in _targets(n.get("target"))}
                logs = _reading_calls(model, g)
                for n, parent, grand in inner:
                    if n.get("k") == "name" and n.get("id") == name and id(n) not in declared:
                        state_use(_other_use(n, parent, grand, wrote, logs))
        for n, parent, grand in refs:
            k = n.get("k")
            if k in ("assign", "assignx"):
                for t in _targets(n.get("target")):
                    base, prop = t.get("obj") or {}, t.get("prop")
                    own = base.get("k") == "name" and base.get("id") == "this"
                    whole = t is n.get("target")  # not a part of a pattern
                    if (prop == "secret" and not own and _text(base) != "process.env"
                            or prop is None and _state_holder(base)
                            or prop == "state" and not own and (not whole or _may_hold_secret(n.get("value")))):
                        out.add("secret")
                    if prop in ("throw", "assert") and not own or prop == "createContext":
                        out.add("deny")
                    if prop is None and _is_context(base, sure, fn):
                        out |= {"secret", "deny"}  # `ctx[key] = value`
                    if _is_app_context(model, rel, fn, t):
                        out.add("deny")
            elif k == "call":
                args = n.get("args") or []
                name = _assigner(n)
                # a merge into any `.state`, also of an object that is not known to be a context
                if name and args and _state_holder(args[0]):
                    state_use({key for key, _ in _keys_given(name, args[1:])})
                if name and args and _is_context(args[0], sure, fn):
                    for key, value in _keys_given(name, args[1:]):
                        if key in _DENIAL_KEYS:
                            out.add("deny")
                        if key in (None, "__proto__") or key == "state" and _may_hold_secret(value):
                            out.add("secret")
            elif k == "member":
                if n.get("prop") == "state" and _is_context(n.get("obj") or {}, loose, fn) and id(n) not in written:
                    state_use(_other_use(n, parent, grand, written, reading))
                elif _is_app_context(model, rel, fn, n) and id(n) not in written:
                    if _other_use(n, parent, grand, written) & _DENIAL_KEYS:
                        out.add("deny")
    return out


def _context_writes(model) -> set:
    """What the project does that changes how Koa middleware denies: "secret" (`ctx.state.secret`
    overrides the `secret` option of koa-jwt: `ctx.state` is used in any way but reading a member or
    writing a member of another name), "deny" (`throw`, `assert` or the status of a context may be
    replaced: `app.context` or `ctx` written to or handed on)."""
    if "jsauth_context_writes" in model.cache:
        return model.cache["jsauth_context_writes"]
    out: set = set()
    names = {rel: _context_names(f) for rel, f in model.ir.items()}
    _passed_contexts(model, names)
    for rel, f in model.ir.items():
        if hidden_writes(model, rel):
            out |= {"secret", "deny"}
        if not unrun(model, rel):
            out |= _file_context_writes(model, rel, f, names[rel])
    model.cache["jsauth_context_writes"] = out
    return out


def _short_calls(f) -> dict:
    """{name: sorted lines of the functions of `f` that call it with at most one argument}."""
    out = {}
    for fn in f.functions:
        for n in _nodes(fn.body):
            if n.get("k") == "call" and (n.get("callee") or {}).get("k") == "name" and len(n.get("args") or []) < 2:
                out.setdefault(n["callee"].get("id"), []).append(fn.line)
    return {name: sorted(lines) for name, lines in out.items()}


def _is_middleware(fn, calls: dict) -> bool:
    """Is the first parameter of `fn` an incoming request or context: is there a `next` or a response?
    A third parameter of another name is a `next` only when it is called like one."""
    if len(fn.params) > 1 and fn.params[1].name in credential_writes.RESPONDERS:
        return True
    for name in _next_names(fn) & {p.name for p in fn.params[1:]}:
        lines = calls.get(name, [])
        i = bisect.bisect_left(lines, fn.line)
        if name == "next" or i < len(lines) and lines[i] <= (fn.end_line or fn.line):
            return True
    return False


def _fallback_credential(model) -> bool:
    """Does a middleware fill in the `authorization` header of the request with a value of its own?"""
    if "jsauth_fallback" not in model.cache:
        names = {}
        for rel, f in model.ir.items():
            calls = _short_calls(f)
            found = {"ctx"} | {fn.params[0].name for fn in f.functions
                               if fn.params and fn.params[0].name and _is_middleware(fn, calls)}
            names[rel] = (found, set(found))
        requests = _fastify_requests(model)
        for rel, found in requests.items():
            names[rel][0].update(found)
            names[rel][1].update(found)
        _passed_contexts(model, names)
        for rel, found in _nest_requests(model).items():
            names[rel][0].update(found)
        seen = model.cache["jsauth_written"] = set()
        model.cache["jsauth_fallback"] = credential_writes.written(
            model, {r: n[0] for r, n in names.items()}, raw=requests, seen=seen)
    return model.cache["jsauth_fallback"]


def _nest_requests(model) -> dict:
    """{file: the names of request parameters} in the files of NestJS: what a middleware class is
    given first, and what the `validate` of a strategy that is handed the request is given first."""
    out: dict = {}
    for rel, f in model.ir.items():
        if not any(i.spec.startswith("@nestjs/") for i in f.imports):
            continue
        # `passReqToCallback`, or passport-custom: whatever the parameter is called
        handed = any(i.spec == "passport-custom" for i in f.imports) \
            or any(n.get("key") == "passReqToCallback" for fn in f.functions for n in _nodes(fn.body))
        out[rel] = {fn.params[0].name for fn in f.functions if fn.params and fn.params[0].name
                    and (fn.name == "use" or fn.name in ("validate", "verify", "authenticate")
                         and (handed or fn.params[0].name in ("req", "request")))}
    return out


def _fastify_requests(model) -> dict:
    """{file: the names of the request parameter of what may be a Fastify hook}, in a project that
    uses Fastify: a hook is `(request, reply)`, so `next` and `res` do not name one."""
    if not any(_fastify_spec(i.spec) for f in model.ir.values() for i in f.imports):
        return {}
    out: dict = {}
    hooks = ("onRequest", "preParsing", "preValidation", "preHandler")
    # the files Fastify code is in: they import it, or a plugin or hook leads there
    own = {rel for rel, f in model.ir.items() if any(_fastify_spec(i.spec) for i in f.imports)}
    reached = set(own)
    for rel, f in model.ir.items():
        for fn in f.functions:
            for n in _nodes(fn.body):
                given = []
                if n.get("k") == "call" and (n.get("callee") or {}).get("prop") in ("addHook", "decorate"):
                    given = (n.get("args") or [])[1:]
                elif n.get("k") == "obj":
                    given = [p.get("value") for p in n.get("props") or [] if p.get("key") in hooks]
                for e in given:
                    for item in (e.get("items") or []) if e.get("k") == "arr" else [e]:
                        hit = resolve_function(model, rel, item, fn)
                        if hit and hit[1].params and hit[1].params[0].name:
                            out.setdefault(hit[0], set()).add(hit[1].params[0].name)
                            reached.add(hit[0])
                if n.get("k") == "call" and (n.get("callee") or {}).get("prop") == "register" and n.get("args"):
                    hit = resolve_function(model, rel, n["args"][0], fn)
                    if hit:
                        reached.add(hit[0])
    todo = list(reached)
    while todo:
        for i in model.ir[todo.pop()].imports:
            if i.resolved in model.ir and i.resolved not in reached:
                reached.add(i.resolved)
                todo.append(i.resolved)
    for rel in reached:
        out.setdefault(rel, set())  # a request handed to a helper there still has its `raw`
        for fn in model.ir[rel].functions:
            if len(fn.params) > 1 and fn.params[1].name == "reply" and fn.params[0].name:
                out.setdefault(rel, set()).add(fn.params[0].name)
    return out


def _fastify_spec(spec: str) -> bool:
    return spec in ("fastify", "fastify-plugin") or spec.startswith("@fastify/")


_FILLED = "the project fills in the request's `authorization` header, so a request without one may pass it"
# table middleware that reads that header
_HEADER_READERS = {"express-jwt", "koa-jwt", "express-basic-auth", "koa-basic-auth", "passport", "koa-passport",
                   "@clerk/express"}


def _memo(model, name: str) -> dict:
    return model.cache.setdefault(name, {})


def _pkg(key: str) -> str:
    return key[4:].rpartition("#")[0]


_PASSPORT_PKGS = {"passport", "koa-passport"}
_KOA_THROWERS = {"koa-jwt", "koa-basic-auth", "koa-passport"}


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
    if pkg in _HEADER_READERS and _fallback_credential(model):
        return _FILLED
    if key_in(STATE_READERS, origin.key):
        if not assumptions.server_state_trusted():
            return assumptions.STATE_REASON
        if writes.unread_writes(model):
            return "server state may be written in a file the engine does not analyse, or in a test file"
    if pkg == "koa-jwt" and "secret" in _context_writes(model):
        return "`ctx.state.secret` overrides the secret option, and the project may write it"
    if pkg in _KOA_THROWERS and "deny" in _context_writes(model):
        return "it denies with `ctx.throw`, and the project may replace that"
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


def _context_deny(n: dict, context: str) -> str | None:
    """`ctx.throw(401)`, `ctx.assert(x, 401)` and `ctx.status = 401` on the context parameter."""
    def on_context(t, *props):
        base = t.get("obj") or {}
        if base.get("k") == "member" and base.get("prop") == "response":
            base = base.get("obj") or {}
        return t.get("k") == "member" and t.get("prop") in props and base.get("k") == "name" \
            and base.get("id") == context

    if n.get("k") == "call":
        callee, args = n.get("callee") or {}, n.get("args") or []
        if on_context(callee, "throw") and args and _is_deny_status(args[0]):
            return "throw(401/403)"
        if on_context(callee, "assert") and len(args) > 1 and _is_deny_status(args[1]):
            return "assert(..., 401/403)"
    elif n.get("k") == "assign" and on_context(n.get("target") or {}, "status") and _is_deny_status(n.get("value")):
        return "status = 401/403"
    return None


def _only_next(body, nexts) -> bool:
    """Is `body` nothing but calls of `next`?"""
    def is_next(s):
        e = s.get("e") or {}
        if e.get("k") == "await":
            e = e.get("e") or {}
        callee = e.get("callee") or {}
        return s.get("k") in ("expr", "return") and e.get("k") == "call" and callee.get("k") == "name" \
            and callee.get("id") in nexts
    return bool(body) and all(is_next(s) for s in body)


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
    context, answers = None, set()
    if _is_koa(model):
        context = f.params[0].name if f.params else None
        # a `catch` around nothing but `next()` turns what runs later into a response: it checks nothing
        answers = {id(x) for n in found if n.get("k") == "try" and _only_next(n.get("body"), nexts)
                   for x in _nodes(n.get("catch"))}
    hits = []
    for n in found:
        if id(n) in answers:
            continue
        d = _deny_hit(n) or (context and _context_deny(n, context)) \
            or ("next(error)" if hinted and _error_next(n, nexts, catch) else None)
        if d:
            hits.append((n.get("line", 0), d))
    return min(hits) if hits else None


def _next_names(f: FunctionIR, koa: bool = False) -> set[str]:
    """The parameters that are `next`: the one called next, the third of three, and the second of
    two when it is called with no arguments (Hono). Koa passes `next` second, whatever the names."""
    if koa:
        return {p.name for p in f.params[1:2] if p.name}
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
    key = (rel, f.id, hidden_writes(model), _is_koa(model))
    if key in memo:
        return memo[key]
    memo[key] = _Cls("unknown", "recursive middleware", files=[rel])  # cycle guard
    res = _analyze_fn_body(model, rel, f, depth)
    if res.cls == "protective" and _fallback_credential(model) \
            and credential_writes.reads(model, dict.fromkeys([rel, *res.files])):
        res = _Cls("unknown", f"{f.name or '<anonymous>'} ({rel}:{f.line}): {_FILLED}", files=res.files)
    memo[key] = res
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
                here = tuple(i for i, p in enumerate(h.params) if p.name in _next_names(h, _is_koa(model)))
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
    nexts = _next_names(f, _is_koa(model))
    if hidden_writes(model, rel):
        return _Cls("unknown", f"{where}: {rel} is nested too deeply to read in full, so the function or what "
                               f"it uses may be changed", files=[rel])
    if len(f.params) == 4:
        return _Cls("not_auth", f"{where} is an error-handling middleware (4 parameters); "
                                f"it only runs after an error, so it cannot protect a route",
                    files=[rel])
    reqs = set(names) - nexts
    koa = _is_koa(model)
    if koa and is_generator(f):
        return _Cls("unknown", f"{where} is a generator, which is not analysed", files=[rel])
    style = "context" if koa or len(f.params) == 2 else "express"
    env = flow.Env(style=style, req=frozenset(names[:1]),
                   res=frozenset(names[1:2]) if style == "express" else frozenset(),
                   delegate=_delegate_hook(model, rel, f, depth, style),
                   koa=koa and "deny" not in _context_writes(model))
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


def _classify_compose(model, o, depth: int) -> _Cls:
    """`compose([a, b])` runs its items one after another."""
    args = (o.site or {}).get("args") or []
    fn = _top_fn(model, o.file)
    items = _literal_items(model, o.file, args[0]) if args and fn is not None else None
    if items is None or depth > _MAX_DEPTH:
        return _Cls("unknown", "compose(..) of a list that cannot be read")
    return _sequence([_classify(model, o.file, i, fn) for i in items])


def _classify_origin(model, o, depth: int, path: str | None = None) -> _Cls:
    if (o.kind == "method" and o.key == "unless" and o.base is not None and o.base.kind == "call"
            and table_class(o.base.key) == "protective"):
        if _pkg(o.base.key) == "koa-jwt":
            return _Cls("unknown", f"{o.base.key}: which requests .unless skips is not read")
        return _classify_unless(model, o, depth, path)
    if _is_koa(model):
        if o.kind == "method" and o.key == "allowedMethods" and o.base is not None \
                and o.base.key.startswith(("npm:@koa/router#", "npm:koa-router#")):
            return _Cls("not_auth", "allowedMethods() does not authenticate")
        if o.kind == "call" and o.key == "npm:koa-compose#default":
            return _classify_compose(model, o, depth)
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
    key = (file, id(expr), path, hidden_writes(model), _is_koa(model))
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


def classify_full(model, file: str, expr: dict, fn: FunctionIR, *, koa: bool = False) -> _Cls:
    """`classify` plus the never_denies functions involved (for JS-AUTHZ-002)."""
    with _dialect(model, koa):
        return _classify(model, file, expr, fn)


# -- path matching --------------------------------------------------------------

def _segs(p: str | None) -> list[str]:
    return [s for s in (p or "").split("/") if s]


_SPECIAL = re.compile(r"[*?+()\[\]{}]")
_PLAIN_PARAM = re.compile(r":\w+\Z")


def _plain_segment(p: str) -> bool:
    """Is middleware path segment `p` a literal or a `:name`?"""
    return bool(_PLAIN_PARAM.match(p)) or ":" not in p and not _SPECIAL.search(p)


def _loose_segment(s: str) -> bool:
    """May route segment `s` stand for nothing, or for more than one segment?"""
    return "*" in s or "?" in s or "{" in s or "}" in s or "(" in s and ".*" in s


def _match_express(P: list[str], S: list[str], cased: bool = False) -> str:
    """`cased`: the project may route case-sensitively, so a difference in case alone proves nothing."""
    if len(S) < len(P):
        return "no"
    out = "yes"
    for p, s in zip(P, S):
        if p.startswith(":"):
            if not _PLAIN_PARAM.match(p) or _loose_segment(s):
                out = "maybe"
            continue
        if _SPECIAL.search(p) or ":" in p:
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
        if p == "*" or p.startswith(":"):
            # an optional or wildcard route segment may be absent: the pattern asks for one
            if "{" in p or _loose_segment(S[i]):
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
    if framework == "hono":
        return _match_hono(P, S)
    found = _match_express(P, S, cased)
    return "maybe" if found == "yes" and not ev.path.startswith("/") else found


# -- error handlers that let a refused request go on ------------------------------

def _error_handlers(model, file: str, expr: dict, fn: FunctionIR) -> list:
    """[(file, function)] of the error handlers (4 parameters) that middleware `expr` may be, or may
    hold when it is a list."""
    memo = _memo(model, "jsauth_errexpr")
    key = (file, id(expr))
    if key not in memo:
        memo[key] = []  # cycle guard
        k = expr.get("k")
        if k == "arr":
            memo[key] = [h for i in expr.get("items") or [] for h in _error_handlers(model, file, i, fn)]
        elif k == "spread":
            memo[key] = _error_handlers(model, file, expr.get("e") or {}, fn)
        else:
            found = origins(model, file, expr, fn)
            funcs = [(o.file, model.ir[o.file].function(o.key)) for o in found
                     if o.kind == "func" and o.file in model.ir]
            memo[key] = [(rel, f) for rel, f in funcs if f is not None and len(f.params) == 4]
            if any(o.kind == "unknown" for o in found):  # a list in a variable has no origin
                memo[key] += _listed_handlers(model, file, expr, fn)
    return memo[key]


def _listed_handlers(model, file: str, expr: dict, fn: FunctionIR) -> list:
    """The error handlers of the list that `expr` stands for. An item of it that cannot be read
    counts as one that goes on."""
    out: list = []
    todo = list(_list_items(model, file, expr, fn, set()) or [])
    while todo:
        item, rel, g = todo.pop(0)
        k = item.get("k")
        if k == "cond":
            todo += [(item.get(x) or {}, rel, g) for x in ("then", "else")]
        elif k == "bin" and item.get("op") in ("&&", "||", "??"):
            todo += [(item.get(x) or {}, rel, g) for x in (("r",) if item["op"] == "&&" else ("l", "r"))]
        else:
            out += _error_handlers(model, rel, item, g)
    return out


# -- what is added to an app and cannot be read ----------------------------------
#
# It may hold an error handler that goes on, so it counts as one unless it is shown not to.

def _unread_handler(rel: str, expr: dict) -> tuple:
    """A stand-in for what `expr` adds: 4 nameless parameters, so it may do anything."""
    line = expr.get("line", 0)
    return rel, FunctionIR(id=f"<unread>@{line}:{id(expr)}", line=line, params=[ParamIR() for _ in range(4)])


def _from_package(o) -> bool:
    while o is not None:
        if o.key.startswith("npm:"):
            return True
        o = o.base
    return False


def _class_method(model, rel: str, fn: FunctionIR, member: dict) -> list:
    """[(file, function)] of the method that `member` names on an instance or a class of the project."""
    base = origins(model, rel, member.get("obj") or {}, fn)
    hit = classes.find_class(model, base[0]) if len(base) == 1 else None
    if hit is None:
        return []
    crel, cls = hit
    return [(crel, f) for f in model.ir[crel].functions
            if f.name == member.get("prop") and cls.line <= f.line <= cls.end_line]


def _replaced(model, method: tuple, name: str) -> bool:
    """Is the method given another value in its class than itself, bound (`this.m = this.m.bind(this)`)?"""
    rel, m = method
    for g in model.ir[rel].functions:
        for n in _nodes(g.body) if g.class_ == m.class_ else []:
            if n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("prop") == name:
                f = (n.get("value") or {}).get("callee") or {}
                if f.get("prop") != "bind" or (f.get("obj") or {}).get("prop") != name:
                    return True
    return False


def _shown(model, events, file: str, expr: dict, fn: FunctionIR, seen: set, indirect: bool = False) -> bool:
    """Is `expr`, given to `use`, shown to hold no error handler that goes on, other than those
    `_error_handlers` finds behind it? With `indirect` it does not look there, so a function of 4
    parameters has to be proven here."""
    k = expr.get("k")
    if k in ("str", "num", "bool", "null", "tpl", "regex", "obj"):
        return True
    if k == "name" and expr.get("id") == "undefined":
        return True
    if (file, id(expr)) in seen:
        return True
    seen = seen | {(file, id(expr))}

    def all_shown(values, rel, g, ind=indirect) -> bool:
        return all(_shown(model, events, rel, v, g, seen, ind) for v in values)

    if k == "arr":
        items = _list_items(model, file, expr, fn, set()) or []
        return all(_shown(model, events, rel, v, g, seen, indirect) for v, rel, g in items)
    if k == "spread":
        return all_shown([expr.get("e") or {}], file, fn)
    if k == "cond":
        return all_shown([expr.get(x) or {} for x in ("then", "else")], file, fn)
    if k == "bin":
        sides = ("r",) if expr.get("op") == "&&" else ("l", "r")
        return all_shown([expr.get(x) or {} for x in sides], file, fn)
    if k in ("await", "assignx"):
        return all_shown([expr.get("e") or expr.get("value") or {}], file, fn)

    spec = EXPRESS

    def function_shown(rel, g) -> bool:
        return len(g.params) != 4 or not indirect or not _may_go_on(model, events, rel, g)[0]

    found = origins(model, file, expr, fn)
    if found and all(o.kind in ("func", "class", "obj", "param") or spec.is_router(o) or _from_package(o)
                     for o in found):
        for o in found:
            if o.kind == "func" and o.file in model.ir:
                g = model.ir[o.file].function(o.key)
                if g is None or not function_shown(o.file, g):
                    return False
            elif o.kind == "param":
                given = _param_args(_Ctx(model, spec), o)
                if not given or not all(_shown(model, events, rel, a, g, seen, True) for rel, g, a in given):
                    return False
        return True
    items = _list_items(model, file, expr, fn, set())
    if items is not None:
        return all(_shown(model, events, rel, v, g, seen, True) for v, rel, g in items)
    if k == "member" and expr.get("prop"):
        got = _class_method(model, file, fn, expr)
        if got:  # `_error_handlers` does not find it; one without parameters is a getter
            return not _replaced(model, got[0], expr["prop"]) and all(
                g.params and (len(g.params) != 4 or not _may_go_on(model, events, rel, g)[0]) for rel, g in got)
    if k == "call":
        hit = resolve_function(model, file, expr.get("callee") or {}, fn)
        if hit:
            rel, g = hit
            back = [n["e"] for n in flow.tree(model.ir[rel], g) if n.get("k") == "return" and n.get("e")]
            return all(_shown(model, events, rel, v, g, seen, True) for v in back)
    return False


_LAST = 10 ** 9  # the line of what may be added at any time


def _statements(body) -> list:
    return body if isinstance(body, list) else [body]


_QUIET_GLOBALS = ("console", "JSON", "String", "Boolean", "process")


def _given_away(model, events) -> dict:
    """{router: [(event, handlers)]}: a stand-in at every call or `new` that is given the app or a
    router, unless what it calls is shown to add no unread error handler to it."""
    memo = _memo(model, "jsauth_givenaway")
    if memo.get("events") is events:
        return memo["found"]
    out: dict = {}
    memo["events"], memo["found"] = events, out
    ctx = _Ctx(model, EXPRESS)
    sites = {id(u.site) for evs in events.values() for u in evs if u.site is not None}
    done: dict = {}

    def routers(rel, e, g) -> list:
        if e.get("k") not in ("name", "member", "this"):
            return []
        got = _router_origins(ctx, rel, e, g)[0]
        return [i for i in dict.fromkeys(_identity(ctx, o) for o in got) if i in events]

    def held(a):
        """The expressions an argument hands over: itself, or what an object or a list holds."""
        k = a.get("k")
        if k == "obj":
            for p in a.get("props") or []:
                for key, x in held(p.get("value") or {}):
                    yield (p.get("key"), *key), x
        elif k == "arr":
            for i in a.get("items") or []:
                yield from held(i)
        elif k == "spread":
            yield from held(a.get("e") or {})
        else:
            yield (), a

    def handed(call):
        """(callee, [(position, argument)]) of a call, `.call`, `.apply` and `.bind` undone."""
        callee, args = call.get("callee") or {}, call.get("args") or []
        if callee.get("k") == "member" and callee.get("prop") in ("call", "apply", "bind"):
            rest = args[1:]
            if callee["prop"] == "apply":
                rest = (rest[0].get("items") or []) if rest and rest[0].get("k") == "arr" else rest
            return callee.get("obj") or {}, [(None, a) for a in args[:1]] + list(enumerate(rest))
        return callee, list(enumerate(args))

    def harmless(rel, fn, call, index, key, depth) -> bool:
        """Is what `call` does with its argument `index` (under `key` of it) harmless?"""
        callee = handed(call)[0]
        if index is None and path(callee)[:1] == ("this",):  # a method of the same class, read with it
            return True
        if index is None:  # given as `this`
            found = origins(model, rel, callee, fn)
            return bool(found) and all(_from_package(o) for o in found)
        found = origins(model, rel, callee, fn)
        if found and all(_from_package(o) for o in found):
            return True
        targets = []
        for o in found:
            if o.kind == "func" and o.file in model.ir and model.ir[o.file].function(o.key):
                targets.append((o.file, model.ir[o.file].function(o.key)))
            elif o.kind == "class" and (hit := classes.find_class(model, o)):
                crel, cls = hit
                ctor = [(crel, f) for f in [classes._constructor(model, crel, cls)] if f is not None]
                if not ctor and cls.extends:
                    return False
                targets += ctor
            elif not _from_package(o):
                targets = None
                break
        if not targets and callee.get("k") == "member":  # a method of a class of the project
            targets = _class_method(model, rel, fn, callee) or targets
        if (found or targets) and targets is not None:
            return all(uses(r, g, index, key, depth + 1)
                       and ((r, g.id) not in gives_back or id(call) in dropped(rel)) for r, g in targets)
        if callee.get("k") == "member":
            base = origins(model, rel, callee.get("obj") or {}, fn)
            if base and all(_from_package(o) for o in base):
                return True
        return _root(callee) in _QUIET_GLOBALS

    gives_back: set = set()  # functions that return the app they are given
    statements: dict = {}

    def dropped(rel) -> set:
        """The calls of file `rel` whose result nobody takes."""
        if rel not in statements:
            statements[rel] = got = set()
            for g in model.ir[rel].functions:
                for n in _nodes(g.body):
                    if n.get("k") == "expr":
                        e = n.get("e") or {}
                        got.add(id(e.get("e") if e.get("k") == "await" else e))
        return statements[rel]

    def uses(rel, g, index, key, depth) -> bool:
        """Is every use of parameter `index` of `g`, which holds the app under `key`, harmless?"""
        memo_key = (rel, g.id, index, key)
        if memo_key in done:
            return done[memo_key]
        if depth > 8:
            return False
        done[memo_key] = True  # recursion
        if index >= len(g.params):
            done[memo_key] = not any(n.get("k") == "name" and n.get("id") == "arguments"
                                     for n in flow.tree(model.ir[rel], g))
            return done[memo_key]
        p = g.params[index]
        if p.name:
            names = {(p.name, *key)}
        else:
            bound = {n.get("id") for n in _nodes(p.pattern or {}) if n.get("k") == "name"}
            names = {(key[0], *key[1:])} if key and key[0] in bound else {(b,) for b in bound}
            if not bound:
                done[memo_key] = False
                return False
        done[memo_key] = read(rel, g, g.body, names, depth)
        return done[memo_key]

    def path(e) -> tuple:
        if e.get("k") == "name":
            return (e.get("id"),)
        if e.get("k") == "this":
            return ("this",)
        if e.get("k") == "member" and e.get("prop") is not None:
            base = path(e.get("obj") or {})
            return (*base, e["prop"]) if base else ()
        return ()

    def on_app(e, names) -> bool:
        """Is `e` the app, or what a chain of its methods gives back (`app.use(..).use(..)`)?"""
        while e.get("k") == "call" and (e.get("callee") or {}).get("k") == "member":
            e = e["callee"].get("obj") or {}
        return path(e) in names

    def rests(e, names) -> list:
        """What follows `e` in each of `names`: () when `e` is the app, more when it holds it."""
        p = path(e)
        return [n[len(p):] for n in names if p and n[:len(p)] == p]

    def read(rel, g, body, names, depth) -> bool:
        todo = [body]
        own = {n for n in names if n[0] == "this"}
        while todo:
            x = todo.pop()
            if isinstance(x, list):
                todo += x
                continue
            if not isinstance(x, dict):
                continue
            k = x.get("k")
            if rests(x, names):
                return False  # kept, or given to something that cannot be read
            if k == "return" and on_app(x.get("e") or {}, names) and names.isdisjoint(own):
                gives_back.add((rel, g.id))
                if path(x.get("e") or {}) in names:
                    continue
            if k == "func":
                h = model.ir[rel].function(x.get("ref"))
                if h is not None:
                    todo.append(h.body)
                continue
            if k == "unknown" and any(n[0] in (x.get("text") or "") for n in names):
                return False
            if k == "member" and path(x.get("obj") or {}) in names:
                if x.get("prop") in ("use", None):
                    return False
                continue
            if path(x):
                continue
            if k == "call":
                callee, args = handed(x)
                raw = x.get("callee") or {}
                if raw.get("k") == "member" and on_app(raw.get("obj") or {}, names):
                    given, adds = x.get("args") or [], raw.get("prop") in ("use", None)
                    if adds and id(x) not in sites and not all(
                            _shown(model, events, rel, a, g, set(), True) for a in given):
                        return False
                    if not adds and any(_may_go_on(model, events, r, h)[0] for a in given
                                        for r, h in _error_handlers(model, rel, a, g)):
                        return False
                    todo += x.get("args") or []
                    if raw["obj"].get("k") == "call":
                        todo.append(raw["obj"])
                    continue
                for i, a in args:
                    for key, e in held(a):
                        rest = rests(e, names)
                        if not all(harmless(rel, g, x, i, (*key, *more), depth) for more in rest):
                            return False
                        if not rest:
                            todo.append(e)
                todo.append(raw)
                continue
            if k == "var" and rests(x.get("init") or {}, names):
                more = set()
                for rest in rests(x["init"], names):
                    if x.get("name"):
                        more.add((x["name"], *rest))
                        continue
                    for q in (x.get("pattern") or {}).get("props") or []:
                        value = q.get("value") or {}
                        value = value.get("target") or {} if value.get("k") == "assignx" else value
                        if q.get("spread") or q.get("computed") or not rest or value.get("k") != "name":
                            return False
                        if q.get("key") == rest[0]:
                            more.add((value.get("id"), *rest[1:]))
                if not more <= names:
                    return read(rel, g, body, names | more, depth)
                continue
            if k in ("assign", "assignx") and path(x.get("value") or {}) in names:
                t = path(x.get("target") or {})
                if len(t) == 2 and t[0] == "this" and g.class_:
                    kept = (rel, g.class_, t)
                    if kept not in done:
                        done[kept] = True  # recursion
                        done[kept] = depth < 8 and all(read(rel, h, h.body, {t}, depth + 1)
                                                       for h in model.ir[rel].functions if h.class_ == g.class_)
                    if not done[kept]:
                        return False
                    continue
                return False
            if k in ("assign", "assignx") and path(x.get("target") or {}) in own:
                todo.append(x.get("value") or {})  # the class is given the app
                continue
            if k == "unary" or k == "bin" and x.get("op") in ("==", "===", "!=", "!==", "instanceof", "in"):
                todo += [v for v in x.values() if isinstance(v, dict) and path(v) not in names]
                continue
            todo += [v for key, v in x.items()
                     if isinstance(v, (dict, list)) and not (key == "test" and path(v) in names)]
        return True

    def kept(rel, fn):
        """(node, router) where the app is kept in an object, a list or a property, or `use` is taken
        from it, and what is done with it there cannot be read."""
        for n in _nodes(fn.body):
            k = n.get("k")
            if k == "var":
                init = n.get("init") or {}
                if init.get("k") in ("obj", "arr"):
                    for key, e in held(init):
                        for router in routers(rel, e, fn):
                            if init["k"] == "arr" or not n.get("name") or None in key or not all(
                                    read(rel, g, [x for x in _statements(g.body) if x is not n],
                                         {(n["name"], *key)}, 0) for g in model.ir[rel].functions):
                                yield n, router
                elif n.get("pattern") and any(p.get("key") in ("use", None) or p.get("spread")
                                              for p in n["pattern"].get("props") or []):
                    for router in routers(rel, init, fn):
                        yield n, router
            elif k in ("assign", "assignx"):
                t = n.get("target") or {}
                if t.get("k") == "member" and _root(t) not in ("module", "exports", "this"):
                    for _, e in held(n.get("value") or {}):
                        for router in routers(rel, e, fn):
                            yield n, router
            elif k == "call" and (n.get("callee") or {}).get("prop") in ("call", "apply", "bind"):
                f = n["callee"].get("obj") or {}
                if f.get("k") == "member" and f.get("prop") == "use":
                    for router in routers(rel, f.get("obj") or {}, fn):
                        yield n, router

    for rel in sorted(model.ir):
        if unrun(model, rel, _is_test_file):
            continue
        counter = 0
        for fn in model.ir[rel].functions:
            pos = _post_order(fn)
            base = counter
            counter += len(pos)
            for c in iter_calls(fn):
                if c.get("k") not in ("call", "new"):
                    continue
                raw = c.get("callee") or {}
                if raw.get("k") == "member" and raw.get("prop") not in ("call", "apply", "bind") \
                        and routers(rel, raw.get("obj") or {}, fn):
                    continue  # a method of the app: judged with its own events
                for i, a in handed(c)[1]:
                    for key, e in held(a):
                        for router in routers(rel, e, fn):
                            if not harmless(rel, fn, c, i, key, 0):
                                line = c.get("line", 0)
                                order = (rel, line, base + pos.get(id(c), 0))
                                u = RouterEvent(router, order, "use", None, [], rel, line, rel, fn)
                                if c["k"] == "new":  # what the object does later has no place
                                    u.order = (rel, _LAST, 0)
                                out.setdefault(router, []).append((u, [_unread_handler(rel, c)]))
            for n, router in kept(rel, fn):
                u = RouterEvent(router, (rel, _LAST, 0), "use", None, [], rel, n.get("line", 0), rel, fn)
                out.setdefault(router, []).append((u, [_unread_handler(rel, n)]))
    return out


def _list_items(model, file: str, expr: dict, fn: FunctionIR, seen: set) -> list | None:
    """[(expr, file, function)] of what the list that `expr` stands for may hold, what is added to it
    later included; None when no list of the project is found behind `expr`."""
    if not isinstance(expr, dict) or (file, id(expr)) in seen:
        return None
    seen.add((file, id(expr)))

    def each(values, rel, g):
        """The items of `values`: of those that are lists, what they hold."""
        out = []
        for v in values:
            sub = _list_items(model, rel, v, g, seen)
            out += [(v, rel, g)] if sub is None else sub
        return out

    def one_of(values, rel, g):
        found = [x for x in (_list_items(model, rel, v, g, seen) for v in values) if x is not None]
        return [i for x in found for i in x] if found else None

    k = expr.get("k")
    if k == "arr":
        out = [i for v in expr.get("items") or []
               for i in (each([v.get("e") or {}], file, fn) if v.get("k") == "spread" else [(v, file, fn)])]
        return out + [i for values, rel, g in _list_writes(model)[0].get(id(expr), []) for i in each(values, rel, g)]
    if k == "member" and expr.get("prop") is None:  # any entry of the list
        return _list_items(model, file, expr.get("obj") or {}, fn, seen)
    if k in ("name", "member"):
        value = resolve_value(model, file, expr, fn, deep=True)
        if value and value[0] is not expr and value[0].get("k") != "name":
            return _list_items(model, value[1], value[0], value[2], seen)
        given = _list_writes(model)[1].get(expr.get("sym"), []) if k == "name" else []
        return one_of([v for v, _, _ in given], file, fn) if given else None  # it is reassigned
    if k in ("cond", "bin"):
        return one_of([expr[x] for x in ("then", "else", "l", "r") if isinstance(expr.get(x), dict)], file, fn)
    if k in ("await", "assignx"):
        return _list_items(model, file, expr.get("e") or expr.get("value") or {}, fn, seen)
    if k == "new" and _root(expr.get("callee") or {}) == "Set":
        return one_of(expr.get("args") or [], file, fn)
    if k != "call":
        return None
    callee = expr.get("callee") or {}
    args = expr.get("args") or []
    if _root(callee) == "Array" and _prop_of(callee) == "from":
        return one_of(args[:1], file, fn)
    if _root(callee) == "Object" and _prop_of(callee) == "values" and args:
        value = resolve_value(model, file, args[0], fn, deep=True)
        if not value or value[0].get("k") != "obj":
            return None
        return each([p.get("value") or {} for p in value[0].get("props") or []], value[1], value[2])
    if _prop_of(callee) in ("map", "flatMap"):
        hit = resolve_function(model, file, args[0], fn) if args else None
        if not hit or _list_items(model, file, callee.get("obj") or {}, fn, seen) is None:
            return None
        rel, g = hit
        return each([n["e"] for n in flow.tree(model.ir[rel], g)
                     if n.get("k") == "return" and n.get("e")], rel, g)
    if _prop_of(callee) in ("concat", "filter", "slice", "reverse", "sort", "flat"):
        base = _list_items(model, file, callee.get("obj") or {}, fn, seen)
        if base is None:
            return None
        return base + (each(args, file, fn) if _prop_of(callee) == "concat" else [])
    hit = resolve_function(model, file, callee, fn)
    if not hit:
        return None
    rel, g = hit
    return one_of([n["e"] for n in flow.tree(model.ir[rel], g) if n.get("k") == "return" and n.get("e")], rel, g)


def _list_writes(model) -> tuple[dict, dict]:
    """({id of an array literal: [(values, file, function)] added to the list it makes},
    {symbol of a variable: [(value, file, function)] it is given})."""
    found = model.cache.get("jsauth_listwrites")
    if found is not None:
        return found
    added, given, writes_, assigned = {}, {}, [], set()
    found = model.cache["jsauth_listwrites"] = (added, given)
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        for g in model.ir[rel].functions:
            for n in _nodes(g.body):
                k = n.get("k")
                if k == "var" and n.get("sym") and n.get("init"):
                    given.setdefault(n["sym"], []).append((n["init"], rel, g))
                elif k in ("assign", "assignx"):
                    t = n.get("target") or {}
                    if t.get("k") == "name" and t.get("sym"):
                        assigned.add(t["sym"])
                        given.setdefault(t["sym"], []).append((n.get("value") or {}, rel, g))
                    elif t.get("k") == "member" and t.get("prop") is None:
                        writes_.append((t.get("obj") or {}, [n.get("value") or {}], rel, g))
                elif k == "call" and _prop_of(n.get("callee") or {}) in ("push", "unshift", "splice"):
                    args = n.get("args") or []
                    values = args[2:] if _prop_of(n["callee"]) == "splice" else args
                    writes_.append((n["callee"].get("obj") or {}, values, rel, g))
    for sym in [s for s in given if s not in assigned]:  # only declared: `resolve_value` reads it
        del given[sym]
    for target, values, rel, g in writes_:
        targets = [(target, rel, g)]
        at = next((i for i, p in enumerate(g.params) if p.name and p.name == target.get("id")), None)
        if at is not None:  # the list is the caller's
            targets += [((c.get("args") or [])[at], r, f) for r, f, c in call_sites(model, rel, g.id)
                        if at < len(c.get("args") or [])]
        for t, r, f in targets:
            value = resolve_value(model, r, t, f, deep=True)
            if value and value[0].get("k") == "arr":
                added.setdefault(id(value[0]), []).append((values, rel, g))
    return found


def _holds_error(cond: dict, err: str | None) -> bool | None:
    """What `cond` says while `err` holds the error: True, False, or None when that does not say."""
    k = cond.get("k")
    if k == "name":
        return True if err and cond.get("id") == err else None
    if k == "unary" and cond.get("op") == "!":
        inner = _holds_error(cond.get("e") or {}, err)
        return None if inner is None else not inner
    if k != "bin":
        return None
    op, left, right = cond.get("op"), cond.get("l") or {}, cond.get("r") or {}
    if op in ("==", "===", "!=", "!=="):
        for a, b in ((left, right), (right, left)):
            empty = b.get("k") == "null" or (b.get("k") == "name" and b.get("id") == "undefined")
            if empty and err and a.get("k") == "name" and a.get("id") == err:
                return op.startswith("!")
        return None
    sides = (_holds_error(left, err), _holds_error(right, err))
    if op == "&&":
        return False if False in sides else True if sides == (True, True) else None
    if op == "||":
        return True if True in sides else False if sides == (False, False) else None
    return None


def _reached(stmts, err: str | None, out: list) -> bool:
    """Collect in `out` what of `stmts` may run while `err` holds the error; True when none of it goes
    past `stmts`."""
    for st in stmts:
        k = st.get("k")
        if k == "if":
            cond = st.get("cond") or {}
            out.append(cond)
            holds = _holds_error(cond, err)
            branches = [st.get("then")] if holds else [st.get("else")] if holds is False \
                else [st.get("then"), st.get("else")]
            if all([_reached(b or [], err, out) for b in branches]):
                return True
        elif k == "block":
            if _reached(st.get("body") or [], err, out):
                return True
        else:
            out.append(st)
            if k in ("return", "throw"):
                return True
    return False


def _app_handlers(model, events) -> set:
    """{(file, function id)} that the app registers for a path, as they are, wrapped in a call, or as
    all that a handler calls, and what a route's handler gives the response to outside a `catch`."""
    memo = _memo(model, "jsauth_handlers")
    if memo.get("events") is not events:
        out: set = set()
        routes: list = []

        def add(file, e, fn):
            for o in origins(model, file, e, fn):
                g = model.ir[o.file].function(o.key) if o.kind == "func" and o.file in model.ir else None
                if g is None or (o.file, g.id) in out:
                    continue
                out.add((o.file, g.id))
                if len(g.body) == 1 and len(g.params) < 4:  # what an error handler calls is judged there
                    only = g.body[0].get("e") or {}
                    only = only.get("e") or {} if only.get("k") == "await" else only
                    if only.get("k") == "call":
                        add(o.file, only.get("callee") or {}, g)

        unread = False
        for evs in events.values():
            for ev in evs:
                for n in (n for a in ev.args for n in _nodes(a)):
                    if n.get("k") in ("name", "member", "func"):
                        add(ev.file, n, ev.fn)
                        if ev.kind == "route":
                            routes.append((ev.file, n, ev.fn))
                if ev.kind == "route" and ev.args:
                    last = ev.args[-1]
                    last = last.get("e") or {} if last.get("k") == "spread" else last
                    if last.get("k") not in ("name", "member") or any(
                            o.kind == "func" or _from_package(o)
                            for o in origins(model, ev.file, last, ev.fn)):
                        continue
                    items = _list_items(model, ev.file, last, ev.fn, set())
                    unread = unread or not items
                    for item, rel, g in items or []:
                        add(rel, item, g)
                        routes.append((rel, item, g))
        if unread:  # any function kept as a value in a list or table may be a route's handler
            for rel, g, v in _kept_values(model):
                add(rel, v, g)
                routes.append((rel, v, g))
        out |= _senders(model, routes)
        memo["events"], memo["found"] = events, out
    return memo["found"]


def _kept_values(model):
    """(file, function, value) of the values a list or a table object holds; what a module exports
    in an object is not a table."""
    for rel in sorted(model.ir):
        if unrun(model, rel, _is_test_file):
            continue
        for g in model.ir[rel].functions:
            exported: set = set()
            for n in _nodes(g.body):
                if n.get("pattern"):  # what a value is taken apart into holds nothing
                    exported.update(id(x) for x in _nodes(n["pattern"]))
                if id(n) in exported:
                    continue
                if n.get("k") in ("assign", "assignx") and _root(n.get("target") or {}) in ("module", "exports"):
                    exported.add(id(n.get("value")))
                elif n.get("k") == "arr":
                    for v in n.get("items") or []:
                        if v.get("k") in ("name", "member", "func"):
                            yield rel, g, v
                elif n.get("k") == "obj" and id(n) not in exported:
                    for p in n.get("props") or []:
                        v = p.get("value") or {}
                        if v.get("k") in ("name", "member", "func"):
                            yield rel, g, v


def _gives(e, names: set) -> bool:
    """Is the response, held by one of `names`, in the argument `e`: itself, in an object or a list,
    or as what one of its own methods returns?"""
    todo = [e]
    while todo:
        x = todo.pop()
        k = x.get("k")
        if k == "name" and x.get("id") in names:
            return True
        if k == "call" and (x.get("callee") or {}).get("k") == "member" and _root(x) in names:
            return True
        if k == "obj":
            todo += [p.get("value") or {} for p in x.get("props") or []]
        elif k in ("arr", "seq"):
            todo += x.get("items") or []
        elif k in ("spread", "await"):
            todo.append(x.get("e") or {})
        elif k in ("cond", "bin", "assignx"):
            todo += [x.get(key) or {} for key in ("then", "else", "l", "r", "value")]
    return False


def _senders(model, routes: list) -> set:
    """{(file, function id)} of the project functions that the route handlers `routes` give the
    response to. One that is called only in a `catch` or `.catch(..)` is an error responder."""
    todo: list = []
    for file, e, fn in routes:
        for o in origins(model, file, e, fn):
            g = model.ir[o.file].function(o.key) if o.kind == "func" and o.file in model.ir else None
            if g is not None:
                # the response is the second parameter of a handler
                todo.append((o.file, g, frozenset(p.name for p in (g.params[1:2] or g.params) if p.name)))
    out: set = set()
    seen: set = set()
    while todo:
        rel, g, given = todo.pop()
        if (rel, g.id, given) in seen:
            continue
        seen.add((rel, g.id, given))
        t = model.ir[rel]
        found = list(flow.tree(t, g))
        names = set(given)
        caught: set = set()
        for n in found:
            k = n.get("k")
            if k == "func":
                x = t.function(n.get("ref"))
                if x is not None and len(x.params) > 1 and x.params[1].name:
                    names.add(x.params[1].name)
            elif k == "try":
                caught.update(id(x) for x in flow.tree_body(t, n.get("catch") or []))
            elif k == "call" and (n.get("callee") or {}).get("prop") == "catch":
                caught.update(id(x) for x in flow.tree_body(t, n.get("args") or []))
        names |= {n.get("name") for n in found if n.get("k") == "var" and n.get("name")
                  and _gives(n.get("init") or {}, names)}
        for n in found:
            if n.get("k") != "call" or id(n) in caught:
                continue
            callee, args = n.get("callee") or {}, n.get("args") or []
            if callee.get("k") == "member" and callee.get("prop") in ("call", "apply", "bind"):
                callee = callee.get("obj") or {}
            hit = [i for i, a in enumerate(args) if _gives(a, names)]
            if not hit:
                continue
            # ... and a function given along with the response may be called with it
            passed = [x for a in args for x in _nodes(a) if x.get("k") in ("name", "member")]
            # a callee that is only held under a name may be any function the handler names
            if callee.get("k") == "name" and not any(o.kind in ("func", "npm") for o in origins(model, rel, callee, g)):
                passed += [x for x in found if x.get("k") in ("name", "member") and id(x) not in caught]
            targets = [(o.file, model.ir[o.file].function(o.key)) for e in [callee, *passed]
                       for o in origins(model, rel, e, g) if o.kind == "func" and o.file in model.ir]
            if (callee.get("obj") or {}).get("id") == "this":  # a method of the same class
                targets += [(rel, m) for m in t.functions if m.class_ == g.class_ and m.name == callee.get("prop")]
            for file, h in targets:
                if h is None:
                    continue
                out.add((file, h.id))
                mapped = [h.params[i].name for i in hit if i < len(h.params)]
                if len(mapped) != len(hit) or not all(mapped):
                    mapped = [p.name for p in h.params if p.name]
                todo.append((file, h, frozenset(mapped)))
    return out


# What Express and Node define on the response and the request, by which a function that is given
# them only reads the request or answers by itself.
_RES_ENDS = frozenset(("download", "end", "format", "json", "jsonp", "redirect", "render", "send", "sendFile",
                       "sendStatus"))
_RES_CALLS = _RES_ENDS | {
    "append", "attachment", "clearCookie", "contentType", "cookie", "flushHeaders", "get", "getHeader",
    "getHeaders", "hasHeader", "header", "links", "location", "on", "once", "removeHeader", "set", "setHeader",
    "setTimeout", "status", "type", "vary", "write", "writeContinue", "writeHead"}
_RES_VALUES = frozenset(("get", "getHeader", "getHeaders", "hasHeader", "write"))  # they return no response
_REQ_CALLS = frozenset(("accepts", "acceptsCharsets", "acceptsEncodings", "acceptsLanguages", "get", "header", "is",
                        "param", "range"))
_REQ_DATA = frozenset((
    "baseUrl", "body", "cookies", "headers", "hostname", "httpVersion", "ip", "ips", "method", "originalUrl",
    "params", "path", "protocol", "query", "secure", "signedCookies", "subdomains", "url", "xhr"))
_TEXT_CALLS = frozenset(("endsWith", "includes", "indexOf", "join", "match", "replace", "slice", "split",
                         "startsWith", "substring", "toLowerCase", "toString", "toUpperCase", "trim"))
_LEVELS = frozenset(("debug", "error", "fatal", "info", "log", "trace", "warn"))
_REPORTS = _LEVELS | {"captureException", "captureMessage"}
_LATER = frozenset(("catch", "finally", "nextTick", "queueMicrotask", "setImmediate", "setInterval", "setTimeout",
                    "then"))
_CALLBACKS = frozenset(("download", "end", "on", "once", "render", "sendFile", "write"))  # may call back


def _children(n: dict):
    """The expressions and statements right under `n`."""
    todo = list(n.values())
    while todo:
        v = todo.pop()
        if isinstance(v, list):
            todo += v
        elif isinstance(v, dict):
            if "k" in v:
                yield v
            else:
                todo += v.values()


def _may_run(model, events, rel: str, f: FunctionIR, found: list, taint: dict, depth: int) -> bool:
    """May the nodes `found` of `f`, in which the names of `taint` hold the request ("req") or the
    response ("res"), run a handler of the app? False only when they show that they do not: they name
    none, the request and the response are only read, asked by their own methods, given to `console`,
    or given to functions of the project of which the same holds, and such a function that is given
    the response (`depth` over 0) ends it."""
    handlers = _app_handlers(model, events)
    parent = {id(c): n for n in found if "k" in n for c in _children(n)}

    def funcs(e) -> list | None:
        """The project functions `e` is, or None when it may be something else."""
        out = []
        for o in origins(model, rel, e, f):
            g = model.ir[o.file].function(o.key) if o.kind == "func" and o.file in model.ir else None
            if g is None:
                return None
            out.append((o.file, g))
        return out or None

    def kind(e) -> str | None:
        """"req" or "res" when `e` is the request or the response, or may give it back."""
        while e.get("k") == "await":
            e = e.get("e") or {}
        if e.get("k") == "name":
            what = taint.get(e.get("id"))
            return None if what == "loose" else what
        if e.get("k") != "call":
            return None
        callee = e.get("callee") or {}
        if callee.get("k") == "member" and kind(callee.get("obj") or {}) == "res":
            return None if callee.get("prop") in _RES_VALUES else "res"
        if _root(callee) != "console" and any(kind(a) for a in e.get("args") or []) and funcs(callee):
            return "res"
        return None

    def held_by(e) -> bool:
        """Is `e` a member of the request or the response which Express does not define, or a name
        that holds one?"""
        if e.get("k") == "name":
            return e.get("id") in loose
        first = None
        while e.get("k") == "member":
            first, e = e.get("prop"), e.get("obj") or {}
        return first is not None and kind(e) is not None and first not in _REQ_DATA

    def reports(call) -> bool:
        """A logger or error reporter of a package."""
        callee = call.get("callee") or {}
        return callee.get("k") == "member" and callee.get("prop") in _REPORTS and all(
            o.kind in ("npm", "method", "prop") for o in origins(model, rel, callee, f))

    def logged(e, what: str) -> bool:
        """Does `e` end up as an argument of `console`, or, for the request, of a logger?"""
        while True:
            p = parent.get(id(e))
            if p is None:
                return False
            if p.get("k") == "call" and e is not p.get("callee"):
                return _root(p.get("callee")) == "console" or what == "req" and reports(p)
            if p.get("k") not in ("obj", "arr", "tpl", "bin", "cond", "spread"):
                return False
            e = p

    # names that hold a member which Express does not define
    loose: set = {name for name, what in taint.items() if what == "loose"}

    def takes(target, what: str) -> bool:
        """`const {..} = req`: may the pattern only take data?"""
        if target.get("k") != "obj":
            return False
        for p in target.get("props") or []:
            value = p.get("value") or {}
            value = value.get("target") or {} if value.get("k") == "assignx" else value
            key = p.get("key")
            if p.get("spread") or p.get("computed") or value.get("k") != "name" \
                    or key in ("next", "req", "res", "app"):
                return False
            if what == "res" or key not in _REQ_DATA:
                loose.add(value.get("id"))
        return True

    def member(e, what: str) -> bool:
        """May `e`, the request or the response, be used through the member taken from it?"""
        props: list = []
        p = parent.get(id(e))
        while p is not None and p.get("k") == "member" and p.get("obj") is e:
            computed = p.get("computed") or {}
            props.append(computed.get("v") if computed.get("k") == "str" else p.get("prop"))
            e, p = p, parent.get(id(p))
        if props[0] in ("next", "req", "res"):
            return False
        if p is not None and p.get("k") in ("call", "new") and p.get("callee") is e:
            if p.get("k") == "new":
                return False
            if what == "res":
                return len(props) == 1 and props[0] in _RES_CALLS
            if len(props) == 1:
                return props[0] in _REQ_CALLS
            return props == ["app", "get"] and len(p.get("args") or []) == 1 \
                or len(props) == 2 and props[0] == "log" and props[1] in _LEVELS \
                or props[0] in _REQ_DATA and props[-1] in _TEXT_CALLS
        if props[0] == "app":
            return len(props) > 1 and props[1] in ("locals", "settings", "mountpath")
        if what == "req" and props[0] in _REQ_DATA or p is None:
            return True
        if p.get("k") == "var" and p.get("init") is e:
            if not p.get("name"):
                return False
            loose.add(p.get("name"))
            return True
        held = p.get("k") in ("obj", "arr")
        while p is not None and p.get("k") in ("obj", "arr"):
            e, p = p, parent.get(id(p))
        if p is not None and p.get("k") == "call":
            callee = p.get("callee") or {}
            name = callee.get("prop") or callee.get("id")
            if name == "format" or not held and (name in _LATER or name in _CALLBACKS and p.get("args")[:1] != [e]):
                return False
        return True

    def used_well(e, what: str) -> bool:
        result = e.get("k") != "name"
        p = parent.get(id(e))
        while p is not None and p.get("k") == "await":
            e, p = p, parent.get(id(p))
        if p is None:  # a condition
            return True
        k = p.get("k")
        if k == "member" and p.get("obj") is e:
            return member(e, what)
        if k == "call" and e is not p.get("callee"):
            return True  # the calls below judge who is given it
        if result and k in ("expr", "return"):
            return True
        if k == "if" and p.get("cond") is e or k == "cond" and p.get("test") is e \
                or k == "unary" and p.get("op") in ("!", "typeof") \
                or k == "bin" and (p.get("op") in ("==", "===", "!=", "!==", "instanceof")
                                   or p.get("op") == "&&" and p.get("l") is e):
            return True
        if k == "var" and p.get("init") is e and p.get("pattern"):
            return takes(p["pattern"], what)
        return logged(e, what)

    ended = False
    called = {id(n.get("callee")) for n in found if n.get("k") in ("call", "new")}
    for n in found:
        k = n.get("k")
        if k == "name" and n.get("id") == "arguments":
            return True
        if k == "unknown" and any(x in (n.get("text") or "") for x in taint):
            return True
        for o in origins(model, rel, n, f) if k in ("name", "member", "func") else []:
            if o.kind != "func" or o.file not in model.ir:
                continue
            if (o.file, o.key) in handlers:
                return True
            g = model.ir[o.file].function(o.key)
            # a function that is passed on, not called here, may be called by whoever gets it
            if k != "func" and id(n) not in called and g is not None \
                    and (depth >= 3 or _helper_runs(model, events, o.file, g, {}, depth + 1)):
                return True
        what = kind(n) if k in ("name", "call") else None
        if what and not used_well(n, what):
            return True

    for n in found:
        if n.get("k") != "call":
            continue
        callee = n.get("callee") or {}
        if _root(callee) in loose and not (callee.get("k") == "member" and callee.get("prop") in _TEXT_CALLS):
            return True
        if (callee.get("prop") or callee.get("id")) in _LATER \
                and any(a.get("k") == "name" and a.get("id") in loose for a in n.get("args") or []):
            return True
        if _root(callee) == "console" and _root(callee) not in taint:
            continue
        if callee.get("k") == "member" and kind(callee.get("obj") or {}):
            ended = ended or callee.get("prop") in _RES_ENDS and kind(callee["obj"]) == "res"
            continue  # a method of the request or the response is judged with its object
        given = [(i, w) for i, a in enumerate(n.get("args") or []) for w in [kind(a)] if w]
        kept = [i for i, a in enumerate(n.get("args") or []) if held_by(a)]
        targets = funcs(callee)
        if targets is None:
            if given and not (all(w == "req" for _, w in given) and reports(n)):
                return True
            continue
        ended = ended or any(w == "res" for _, w in given)  # the function that takes it has to end it
        for file, g in targets:
            if (file, g.id) in handlers or depth >= 3 or hidden_writes(model, file) \
                    or given and (any(p.name is None for p in g.params) or given[-1][0] >= len(g.params)):
                return True
            names = {g.params[i].name: "loose" for i in kept if i < len(g.params) and g.params[i].name}
            names.update((g.params[i].name, w) for i, w in given)
            if _helper_runs(model, events, file, g, names, depth + 1):
                return True
    return depth > 0 and not ended and "res" in taint.values()


def _helper_runs(model, events, rel: str, g: FunctionIR, taint: dict, depth: int) -> bool:
    """`_may_run` for the whole of the project function `g`."""
    memo = _memo(model, "jsauth_errhelper")
    if memo.get("events") is not events:
        memo.clear()
        memo["events"] = events
    key = (rel, g.id, frozenset(taint.items()), depth)
    if key not in memo:
        memo[key] = False  # a function that calls itself adds nothing
        memo[key] = _may_run(model, events, rel, g, list(flow.tree(model.ir[rel], g)), taint, depth)
    return memo[key]


def _may_go_on(model, events, rel: str, f: FunctionIR) -> tuple[bool, bool]:
    """(may pass the request on, may run another handler) for error handler `f`."""
    memo = _memo(model, "jsauth_errfn")
    if (rel, f.id) in memo:
        return memo[rel, f.id]
    err, req, res, nxt = (p.name for p in f.params)
    if nxt is None or hidden_writes(model, rel) or is_generator(f):
        memo[rel, f.id] = (True, True)  # it cannot be read
        return memo[rel, f.id]
    # the parameter proves an error only while nothing else is given its name
    nested = [x for x in (model.ir[rel].function(n.get("ref")) for n in flow.tree(model.ir[rel], f)
                          if n.get("k") == "func") if x is not None]
    renamed = any(p.name == err or p.pattern is not None and any(
        n.get("k") == "name" and n.get("id") == err for n in _nodes(p.pattern))
        for g in nested for p in g.params)
    for n in flow.tree(model.ir[rel], f):
        if n.get("k") == "var" and n.get("name") == err:
            renamed = True
        elif n.get("k") in ("assign", "assignx"):
            t = n.get("target") or {}
            renamed = renamed or t.get("k") != "member" and any(
                x.get("k") == "name" and x.get("id") == err for x in _nodes(t))
    known = None if renamed else err

    def is_error(a) -> bool:
        if a.get("k") == "new":
            return True
        if a.get("k") == "name":
            return bool(known) and a.get("id") == known
        if a.get("k") == "bin" and a.get("op") == "??":
            return is_error(a.get("l") or {})
        if a.get("k") == "bin" and a.get("op") == "||":
            return is_error(a.get("l") or {}) or is_error(a.get("r") or {})
        return a.get("k") == "call" and any(o.key.startswith("npm:http-errors#")
                                             for o in origins(model, rel, a.get("callee") or {}, f))

    nodes: list = []
    _reached(f.body, known, nodes)
    todo, seen = list(nodes), {f.id}
    found: list = []
    passes = runs = False
    accepted: set = set()
    while todo:
        for n in _nodes(todo.pop()):
            found.append(n)
            k = n.get("k")
            if k == "func" and n.get("ref") not in seen:
                seen.add(n.get("ref"))
                g = model.ir[rel].function(n.get("ref"))
                if g is not None:
                    _reached(g.body, known, todo)
            elif k == "call":
                callee = n.get("callee") or {}
                args = []
                for a in n.get("args") or []:
                    a = a.get("e") or {} if a.get("k") == "spread" else a
                    args += a.get("items") or [] if a.get("k") == "arr" else [a]
                if callee.get("k") == "name" and callee.get("id") == nxt:
                    if len(args) == 1 and is_error(args[0]):
                        accepted.add(id(callee))
            elif k == "name" and n.get("id") == nxt and id(n) not in accepted:
                passes = True
            elif k == "name" and n.get("id") == "arguments":
                passes = runs = True
            elif k == "unknown" and any(x and x in (n.get("text") or "") for x in (nxt, res)):
                passes = runs = True
    taint = {name: what for name, what in ((req, "req"), (res, "res")) if name}
    runs = runs or _may_run(model, events, rel, f, found, taint, 0)
    memo[rel, f.id] = (passes or runs, runs)
    return memo[rel, f.id]


def _before(model, u: RouterEvent, anchor: RouterEvent) -> bool:
    """Is `use` event `u` registered before `anchor` for certain (whether or not it runs)?"""
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return u.order < anchor.order
    pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
    return pu is not None and pa is not None and pu[0] == pa[0] and pu[1] < pa[1]


def _handler_events(model, events, router: str) -> list:
    """[(event, handlers)] of the `use` and mount calls of `router` that register an error handler."""
    memo = _memo(model, "jsauth_errrouter")
    if router not in memo or memo[router][0] is not events:
        found = []
        for u in events.get(router, []):
            if u.kind not in ("use", "mount"):
                continue
            handlers = [h for e in _mw_exprs(u.args) for h in _error_handlers(model, u.file, e, u.fn)]
            handlers += [_unread_handler(u.file, e) for e in _mw_exprs(u.args)
                         if not _shown(model, events, u.file, e, u.fn, set())]
            found.append((u, handlers))
        found += _given_away(model, events).get(router, [])
        memo[router] = (events, [(u, hs) for u, hs in found if hs])
    return memo[router][1]


def _let_through(model, events, levels: list, level: int, check: RouterEvent, index: int,
                 dynamic: bool) -> str | None:
    """Where an error handler stands that may let a request on to the route after middleware `index`
    of `check`, registered at `levels[level]`, refused it by an error; None when there is none."""
    def found(handlers, want: int) -> str | None:
        return next((f"{'?' if f.id.startswith('<unread>') else ''}{rel}:{f.line}" for rel, f in handlers
                     if _may_go_on(model, events, rel, f)[want]), None)

    # the rest of the check's own list, the route's handler included
    for e in _mw_exprs(check.args)[index + 1:]:
        handlers = _error_handlers(model, check.file, e, check.fn)
        listed = e.get("k") == "spread" or _list_items(model, check.file, e, check.fn, set()) is not None
        if listed and not _shown(model, events, check.file, e, check.fn, set()):
            handlers = handlers + [_unread_handler(check.file, e)]
        where = found(handlers, 0)
        if where:
            return where
    for m, (router, anchor, remaining) in enumerate(levels[:level + 1]):
        for u, handlers in _handler_events(model, events, router):
            if u is check or (u is anchor and (m < level or anchor.kind != "mount")):
                continue
            if u is not anchor and _before(model, u, check if m == level else anchor):
                continue
            if _match("express", u, remaining, dynamic, casing.case_sensitive(model)) == "no":
                continue
            # outside the check's router, or behind the route, only a handler that answers with
            # another handler reaches anything
            passes_on = m == level and (u is anchor or _order(model, u, anchor) != "after")
            where = found(handlers, 0 if passes_on else 1)
            if where:
                return where
    return None


def _refused_goes_on(text: str, where: str) -> str:
    if where.startswith("?"):
        return (f"auth {text}: what is added to the app at {where[1:]} could not be read; it may hold an error "
                "handler that lets a refused request go on")
    return f"auth {text}: the error handler at {where} may let a refused request go on"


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


def _consider(model, w: _Walk, ev: RouterEvent, exprs_, label: str, path, route: Route, *, route_level=False,
              gap=None):
    """`gap(i)`: where an error handler undoes what middleware `i` refuses, or None."""
    for i, e in enumerate(exprs_):
        c = _classify(model, ev.file, e, ev.fn, path)
        text = _text(e)
        w.files += [ev.file, *c.files]
        w.reasons.append(f"{label}: {text} is {c.cls} ({c.reason})")
        doubt = _doubtful(model, ev.file, route)
        if c.cls == "protective" and doubt:
            w.unknown.append(f"{label}: {text}: {doubt}")
        elif c.cls == "protective" and gap and gap(i):
            w.unknown.append(_refused_goes_on(text, gap(i)))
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


def _may_be_skipped(fn: FunctionIR, c: dict, awaited: bool = False) -> bool:
    """May `fn` return or throw before it reaches the top-level statement of call `c`, or let its
    caller go on without it by an `await` before the call? `awaited`: the module itself waits for
    `fn` to finish (never taken so for a method)."""
    leaves = ("return", "throw") if awaited and not fn.class_ else ("return", "throw", "await")
    for st in fn.body:
        if st.get("k") == "expr" and any(n is c for n in _nodes(st)):
            # what is awaited for an argument or the receiver is awaited before the call
            return "await" in leaves and any(n.get("k") == "await" for n in _nodes([c.get("callee"), c.get("args")]))
        if any(n.get("k") in leaves for n in _nodes(st)):
            return True
    return False


def _awaited(model, rel: str, fn: FunctionIR) -> bool:
    """Is the only call of `fn` a top-level `await` of the module?"""
    sites = call_sites(model, rel, fn.id)
    if len(sites) != 1:
        return False
    _, sfn, c = sites[0]
    return any(st.get("k") == "expr" and (st.get("e") or {}).get("k") == "await"
               and any(n is c for n in _nodes(st)) for st in sfn.body) and _unconditional(sfn, c)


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
        if pu is not None and pa is not None and pu[0] == pa[0]:
            if pu[1] == pa[1]:
                return "unprovable"  # two functions on one line: nothing says which runs first
            if pu > pa:
                return "after"
    if u.site is None or hidden_writes(model, u.fn_file) or not _unconditional(u.fn, u.site):
        return "unprovable"  # conditional, in a callback or loop: it may not run
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return "before"
    if u.fn.id != model.ir[u.fn_file].top and _may_be_skipped(u.fn, u.site, _awaited(model, u.fn_file, u.fn)):
        return "unprovable"
    pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
    if pu is None or pa is None:
        return "unprovable"
    if pu[0] != pa[0]:
        return "cross_file"
    return "before"


def same_line(model, u: RouterEvent, anchor: RouterEvent) -> bool:
    """Do the two take effect on one line, in different functions? Then their order is not known."""
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return False
    pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
    return pu is not None and pa is not None and pu[:2] == pa[:2]


def _joined(chain: list[RouterEvent], ev: RouterEvent, start: int, first: str = "") -> str:
    """The path of the route of `ev` as the router at `chain[start]` sees it, without that router's
    own prefix (`first` puts one in front)."""
    parts = [first]
    for i in range(start, len(chain)):
        parts += [chain[i].path or "/", (chain[i + 1] if i + 1 < len(chain) else ev).own]
    return join_path_segments(*parts, ev.path or "/")


def level_is_router(model, u: RouterEvent) -> bool:
    """Is `u` registered on a router, not on an app?"""
    origin = model.cache.get("js_router_origins", {}).get(u.router)
    return origin is None or origin.key != "npm:koa#default"


def _copy_order(model, u: RouterEvent, mount: RouterEvent, order: str) -> str:
    """`order` of `use` event `u`, given that the routes were copied where `mount` stands."""
    if order == "after":
        return order
    copied = _order(model, u, mount)
    if copied == "cross_file":
        # the file that makes the router runs in full before another file can mount it
        home = model.cache.get("js_router_origins", {}).get(u.router)
        if home is not None and u.fn_file == home.file and u.fn.id == model.ir[u.fn_file].top:
            return order
    if copied in ("after", "unprovable"):
        return copied
    return order if order != "before" else copied


def _match_koa(model, u: RouterEvent, remaining: str, dynamic: bool, chain, ev, level: int) -> str:
    """`_match` with what the Koa routers and `koa-mount` do differently."""
    if u.path is not None and _segs(u.path) and not (u.meta.get("path_dynamic") or u.meta.get("path_regex")):
        if "mounted_at" in u.meta:
            # `koa-mount` compares the path as it is written, case included
            M, S = _segs(u.path), _segs(remaining)
            if any(":" in p or "*" in p or "(" in p for p in M):
                return "maybe"
            if S[:len(M)] != M and [x.lower() for x in S[:len(M)]] == [x.lower() for x in M]:
                return "maybe"
        elif (not u.path.startswith("/") or u.path.endswith("/") or "//" in u.path
                or not all(map(_plain_segment, _segs(u.path)))):
            return "maybe"
    m = _match("koa", u, remaining, dynamic, bool(u.meta.get("cased")))
    if m != "yes" or u.path is None:
        return m
    if "mounted_at" not in u.meta:
        # version 16 of @koa/router matches `use('/', mw)` against the root path only
        if u.path == "/" and _segs(remaining):
            return "maybe"
        return m
    if not _segs(u.path):
        return m
    # `koa-mount` is case sensitive and routers are not: `/Admin/x` may get past the middleware
    for j in range(level, len(chain)):
        prefix = [chain[level].path or "/"]
        for k in range(level + 1, j + 1):
            prefix += [chain[k].own, chain[k].path or "/"]
        if chain[j].meta.get("by_mount_fn") and _segs(join_path_segments(*prefix)) == _segs(u.path):
            return m
    routers = [x for x in chain[level:] + [ev] if level_is_router(model, x)]
    return m if all(x.meta.get("strict_case") for x in routers) else "maybe"


def _walk_chain(model, route: Route, ev: RouterEvent, chain: list[RouterEvent],
                events: dict[str, list[RouterEvent]]) -> _Walk:
    framework = route.meta.get("framework", "express")
    dynamic = bool(route.meta.get("path_dynamic") or route.meta.get("path_regex"))
    w = _Walk()
    # what `.unless` compares: the whole path of the route, only when all of it is known
    known = not (dynamic or _caps(route))
    full = _joined(chain, ev, 0, (chain[0] if chain else ev).own) if known else None
    levels = [(m.router, m, _joined(chain, ev, i)) for i, m in enumerate(chain)]
    levels.append((ev.router, ev, ev.path or "/"))
    exclusive = any(x.meta.get("exclusive") for x in chain + [ev])

    def gap(level: int, check: RouterEvent, index: int) -> str | None:
        if framework != "express":
            return None
        return _let_through(model, events, levels, level, check, index, dynamic)

    for level, (router, anchor, remaining) in enumerate(levels):
        copies = [m for m in chain[:level] if m.meta.get("copies")]
        for u in events.get(router, []):
            if u.kind != "use":
                continue
            covering = _mw_exprs(u.args)
            # an inventory route made from a `use` call: what stands before the mount there is the
            # route's own, and what follows it does not run
            if ev.stands_for and u.site is ev.site and any(a is ev.args[-1] for a in covering):
                continue
            if framework == "koa":
                m = _match_koa(model, u, remaining, dynamic, chain, ev, level)
            else:
                m = _match(framework, u, remaining, dynamic, casing.case_sensitive(model))
            if m == "yes" and ev.ends is not None and u.path is not None:
                # also served under other paths: a check on one path covers it only above the mount
                above = _segs(_joined(chain, replace(ev, path=ev.ends or "/"), level))
                if _segs(u.path) != above[:len(_segs(u.path))]:
                    m = "maybe"
            where = f"use({u.path!r}) at {u.file}:{u.line}" if u.path is not None else f"use at {u.file}:{u.line}"
            if m == "no":
                for e in covering:
                    w.reasons.append(f"{where}: {_text(e)} does not cover {remaining}")
                continue
            order = _order(model, u, anchor)
            for copy in copies:
                order = _copy_order(model, u, copy, order)
            w.files.append(u.file)
            for i, e in enumerate(covering):
                c = _classify(model, u.file, e, u.fn, full)
                text = _text(e)
                w.files += c.files
                if order == "after":
                    w.reasons.append(f"{where}: {text} is {c.cls} but registered after the "
                                     f"route/mount at line {anchor.line}, so it does not apply")
                    continue
                w.reasons.append(f"{where}: {text} is {c.cls} ({c.reason})")
                if c.cls == "protective":
                    if exclusive and level_is_router(model, u):
                        w.unknown.append(f"{where}: {text}: with `exclusive`, router middleware may be left out")
                    elif u.meta.get("one_of_several"):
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
                    elif gap(level, u, i):
                        w.unknown.append(_refused_goes_on(text, gap(level, u, i)))
                    else:
                        w.protective.append((text, f"{text} via {where}"))
                elif c.cls == "unknown":
                    w.unknown.append(f"{where}: {text}: {c.reason}")
        if anchor.kind == "mount":
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"mount middleware at {anchor.file}:{anchor.line}", full, route,
                      gap=lambda i: gap(level, anchor, i))
        else:
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"route middleware at {anchor.file}:{anchor.line}", full, route, route_level=True,
                      gap=lambda i: gap(level, anchor, i))
    return w


def _overlap(a: str, b: str) -> bool:
    """May path `a` be at, under or above path `b`? A segment that stands for others matches any."""
    for x, y in zip(_segs(a), _segs(b)):
        if any(ch in x or ch in y for ch in ":*({?+[<"):
            return True
        if x.lower() != y.lower():
            return False
    return True


# routers that serve nothing until they are mounted
_ROUTER_ONLY = frozenset(("npm:express#Router", "npm:express#default.Router", "npm:@koa/router#default",
                          "npm:@koa/router#Router", "npm:koa-router#default"))


def _file_mounts(model, events, framework: str) -> list:
    """[(event, chain, its full path or None when that cannot be read, is it under a check?)] of every
    place the files of a documentation page are served. The check is judged as a route's would be."""
    cached = model.cache.get("js_file_mounts")
    if cached is not None and cached[0] is events:
        return cached[1]
    out: list = []
    origins_of = model.cache.get("js_router_origins", {})
    shared = model.cache.get("js_shared_routers", {})
    for router, evs in list(events.items()):
        for e in evs:
            # a verb route on one exact path leaves the request path whole: no file is found there
            if e.kind == "route" and not (e.meta.get("path_dynamic") or e.meta.get("path_regex")
                                          or any(ch in (e.path or "") for ch in ":*({?+[")):
                continue
            given = _mw_exprs(e.args[:-1] if e.kind == "mount" else e.args)
            at = next((i for i, x in enumerate(given) if inventory.holds_files(model, e.fn_file, x, e.fn)), None)
            if at is None:
                continue
            synth = replace(e, kind="route", args=given[:at + 1], children=[], inventory="", stands_for=True)
            for chain in _chains(router, _parents(events)):
                links = chain + [synth]
                flags = {k for x in links for k, v in x.meta.items() if v}
                origin = origins_of.get(links[0].router)
                unresolved = "router_unresolved" in flags
                unmounted = not unresolved and origin is not None and origin.key in _ROUTER_ONLY
                path = _joined(chain, synth, 0, links[0].own)
                meta = {"framework": framework,
                        "router_unresolved": unresolved, "unmounted": unmounted,
                        "path_dynamic": "path_dynamic" in flags, "path_regex": "path_regex" in flags}
                probe = Route(path=path, methods=["GET"], handler_name="", file=synth.file, line=synth.line, meta=meta)
                with _dialect(model, synth.koa):
                    w = _walk_chain(model, probe, synth, chain, events)
                guarded = bool(w.route_level) if unresolved or unmounted else bool(w.protective)
                readable = not (unresolved or unmounted or flags & {"path_dynamic", "path_regex"})
                out.append((synth, path if readable else None, guarded and router not in shared))
    model.cache["js_file_mounts"] = events, out
    return out


def _open_files(model, route: Route, events) -> str | None:
    """Why the files of the documentation page, which hold the document, may be had without a check."""
    unreadable = bool(route.meta.get("path_dynamic") or route.meta.get("path_regex"))
    for e, path, guarded in _file_mounts(model, events, route.meta.get("framework", "express")):
        if not guarded and (path is None or unreadable or _overlap(path, route.path)):
            return (f"the files at {e.file}:{e.line} hold the API document and no check in front of them "
                    "could be proven")
    return None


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
    if m.get("added_after_mount"):
        out.append("the route is added after the router was copied into its parent, so it may not be served there")
    if m.get("prefix_after_mount"):
        out.append("the prefix is set after the router was copied into its parent, so the path may differ")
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
    exact = [c for c in chains if _joined(c, ev, 0, (c[0] if c else ev).own) == route.path]
    with _dialect(model, ev.koa):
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

    if route.meta.get("inventory") == inventory.SWAGGER and any(w.protective for w in walks):
        why = _open_files(model, route, events)
        if why:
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
