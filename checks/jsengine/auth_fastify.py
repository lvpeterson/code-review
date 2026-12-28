"""Three-state auth for Fastify routes (see `routes_fastify` for the encapsulation contexts).

A route is covered by its own `onRequest`/`preParsing`/`preValidation`/`preHandler` hooks, the hooks
of its context (in any order) and those of the contexts around it that were added before the inner one
was registered. A hook protects only when every way through it that lets the request go on is proven by
the proof model of `flow.py`:

* a hook without `done` lets the request go on by completing; with `done`, by calling `done()`;
* it stops the request by throwing, by `done(err)`, or by sending a reply that is returned or awaited.
  A reply that is only sent counts when nothing can delay it (no `onSend` hook or package that adds
  one, no unknown plugin) and it is the last thing on that path. `reply.code(401)` alone stops nothing;
* `request.jwtVerify()` proves the request when `@fastify/jwt` is registered around the route with a
  secret the engine accepts.

`@fastify/auth`, `@fastify/bearer-auth` and `@fastify/basic-auth` are read from their registrations.
"""
from __future__ import annotations

from checks.jsengine import auth, credential_writes, flow, keys, verifiers
from checks.jsengine.auth import AuthState, _Cls, _combine, _sequence
from checks.jsengine.auth_tables import AUTH_NAME_HINT
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.exprs import (chain, hidden_writes, is_name, literal_bool, nodes, proving, text,
                                   unwrap_await)
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.options import UNREADABLE, option_sets, walk_parents
from checks.jsengine.routes_express import _literal_items
from checks.jsengine.routes_fastify import PROTECTING, FastifyContext, Hook
from core.models import Route

_SEND_CHAIN = {"code", "status", "header", "headers", "type", "serializer"}
_SENDS = {"send", "redirect"}
_SENSIBLE = {"unauthorized", "forbidden"}  # `@fastify/sensible`: they send; without it they throw
_BEARER_KEYS = {"keys", "addHook", "errorResponse", "contentType", "bearerType", "specCompliance",
                "verifyErrorLogLevel", "auth"}
_MAX = 6


def _unknown(why: str) -> _Cls:
    return _Cls("unknown", why)


def _chain(ctx: FastifyContext, cid: str | None) -> list:
    out = []
    while cid is not None:
        out.append(ctx.contexts[cid])
        cid = ctx.contexts[cid].parent
    return out


def _registered(ctx, cid: str, spec: str) -> list:
    return [r for c in _chain(ctx, cid) for r in c.plugins.get(spec, [])]


# -- @fastify/jwt ------------------------------------------------------------------

def _secret_refusal(model, rel, fn, e) -> str | None:
    if e.get("k") == "obj":
        props = e.get("props") or []
        if not props or any(p.get("spread") or p.get("key") not in ("public", "private") for p in props):
            return "the secret option cannot be read"
        return next((w for p in props if (w := _secret_refusal(model, rel, fn, p["value"]))), None)
    ok, reason = keys.accepted(model, rel, fn, e)
    return None if ok else reason or "the secret is empty, a function or cannot be read"


def _verify_options_refusal(model, rel, fn, e, allowed) -> str | None:
    sets = option_sets(model, rel, e, fn)
    for opts in sets or [None]:
        if opts is None or UNREADABLE in opts or any(k not in allowed for k in opts):
            return "verify options cannot be read or widen what is accepted"
        algorithms = opts.get("algorithms")
        if algorithms is not None:
            found = resolve_value(model, rel, algorithms, fn)
            items = found[0].get("items") if found and found[0].get("k") == "arr" else None
            if not items or any(i.get("k") != "str" or i.get("v", "").lower() == "none" for i in items):
                return "the algorithms option cannot be read or allows none"
    return None


def _replaced_methods(model) -> set:
    """The request properties the project sets itself, by assignment or `decorateRequest`."""
    if "jsauth_fastify_replaced" not in model.cache:
        out = model.cache["jsauth_fastify_replaced"] = set()
        for f in model.ir.values():
            for fn in f.functions:
                for n in nodes(fn.body):
                    if n.get("k") in ("assign", "assignx"):
                        out.add((n.get("target") or {}).get("prop"))
                    args = n.get("args") or []
                    if n.get("k") == "call" and (n.get("callee") or {}).get("prop") in ("decorateRequest",
                                                                                        "decorateReply") \
                            and args and args[0].get("k") == "str":
                        out.add(args[0]["v"])
    return model.cache["jsauth_fastify_replaced"]


def _jwt_methods(model, ctx: FastifyContext, cid: str) -> dict:
    """{name of a verify method on the request: None when it is a verification, else why not}."""
    out: dict = {}
    for reg in _registered(ctx, cid, "@fastify/jwt"):
        if reg.opts is None:
            out["jwtVerify"] = "the @fastify/jwt options cannot be read"
            continue
        for opts in reg.opts:
            space, name = opts.get("namespace"), opts.get("jwtVerify")
            if any(x is not None and x.get("k") != "str" for x in (space, name)):
                continue  # the method has a name that is not known
            method = name["v"] if name else f"{space['v']}JwtVerify" if space else "jwtVerify"
            why = None
            if "secret" not in opts:
                why = "@fastify/jwt is given no secret"
            else:
                why = _secret_refusal(model, reg.file, reg.fn, opts["secret"])
            if why is None and "verify" in opts:
                why = _verify_options_refusal(model, reg.file, reg.fn, opts["verify"], verifiers.ALLOWED_OPTIONS)
            if method in _replaced_methods(model):
                why = why or f"the project replaces request.{method}"
            out[method] = out.get(method) or why
    return out


# -- one function ------------------------------------------------------------------

def _send_call(e, reply: set, sends=frozenset(_SENDS)):
    """The call `e` when it is `[await] reply.[code(..).]send(..)`."""
    call, _ = unwrap_await(e)
    if not isinstance(call, dict) or call.get("k") != "call":
        return None
    callee = call.get("callee") or {}
    if callee.get("k") != "member" or callee.get("prop") not in sends:
        return None
    base = callee.get("obj") or {}
    while base.get("k") == "call" and (base.get("callee") or {}).get("prop") in _SEND_CHAIN:
        base = base["callee"].get("obj") or {}
    return call if base.get("k") == "name" and base.get("id") in reply else None


def _send_places(body, reply: set, sends, tail: bool, out: dict) -> None:
    """For each statement that only sends a reply: "returned" when `return reply` or `return` follows,
    "tail" when nothing runs after it, else absent."""
    body = body or []
    for i, s in enumerate(body):
        last = tail and i == len(body) - 1
        following = body[i + 1] if i + 1 < len(body) else None
        k = s.get("k")
        if k == "expr" and _send_call(s.get("e"), reply, sends):
            back = (following or {}).get("e")
            if following and following.get("k") == "return" and back and back.get("k") == "name" \
                    and back.get("id") in reply:
                out[id(s["e"])] = "returned"
            elif last or following and following.get("k") == "return" and not back:
                out[id(s["e"])] = "tail"
        elif k == "if":
            _send_places(s.get("then"), reply, sends, last, out)
            _send_places(s.get("else"), reply, sends, last, out)
        elif k == "block":
            _send_places(s.get("body"), reply, sends, last, out)
        elif k == "try":
            clean = not s.get("finally")
            _send_places(s.get("body"), reply, sends, last and clean, out)
            _send_places(s.get("catch"), reply, sends, last and clean, out)
        elif k == "switch":
            for c in s.get("cases") or []:
                _send_places(c.get("body"), reply, sends, False, out)
        elif k == "loop":
            _send_places(s.get("body"), reply, sends, False, out)


class _Guard:
    """What `flow.run` needs to know about a Fastify hook."""

    def __init__(self, hook: FunctionIR, reply: set, done: str | None, jwt: dict, mode: str, delayed: bool,
                 places: dict, errors: set, sends: frozenset):
        self.hook, self.reply, self.done, self.jwt = hook, reply, done, jwt
        self.mode, self.delayed, self.places, self.errors = mode, delayed, places, errors
        self.sends = sends
        self.passes = 0
        self.unproven: list = []
        self.hangs = False  # it can end without returning anything, so the request waits
        self.bare: int | None = None  # the line of a send that stops nothing for sure
        self.key = ("fastify", tuple(sorted(jwt.items())), mode)

    def term(self, *_):
        return None

    def strict_null(self, *_):
        return None

    def client_params(self, *_):
        return frozenset()

    def unwrap(self, found):
        return found

    def write(self, *_):
        return None

    def _verify_call(self, f, call):
        callee = call.get("callee") or {}
        base = callee.get("obj") or {}
        if callee.get("k") == "member" and base.get("k") == "name" and base.get("id") in f.scope.req \
                and callee.get("prop") in self.jwt and self.jwt[callee["prop"]] is None:
            return callee["prop"]
        return None

    def _verifies(self, f, call) -> str | None:
        name = self._verify_call(f, call)
        args = call.get("args") or []
        if name is None or len(args) > 1:
            return None
        allowed = verifiers.ALLOWED_OPTIONS | {"onlyCookie"}
        if args and _verify_options_refusal(f.model, f.rel, f.scope.fn, args[0], allowed):
            return None
        return f"request.{name}() completing without error"

    def verification(self, f, call, awaited):
        return self._verifies(f, call) if awaited else None

    def visit(self, f, e, p) -> bool:
        if e.get("k") != "call":
            return False
        args = e.get("args") or []
        callee = e.get("callee") or {}
        if f.is_sink(callee) and len(args) == 1:  # `done(err)`: the route is not reached
            a = args[0]
            if a.get("k") == "new" or f.is_error_arg(a) or a.get("k") == "name" and a.get("id") in self.errors:
                f.ev(args, p)
                return True
        if self._verify_call(f, e) and args and args[-1].get("k") == "func":
            f.ev(callee.get("obj"), p)
            f.run_nested(args[-1].get("ref"), p, falsy_idx=0, term_idx=1)
            return True
        return False

    def ends(self, f, e) -> bool:
        if f.top_fn is not self.hook or f.scope.fn is not self.hook or self.done or self.mode != "hook":
            return False
        if not _send_call(e, self.reply, self.sends):
            return False
        place = self.places.get(id(e))
        if e.get("k") == "await" or place == "returned":
            return True
        if place == "tail" and not self.delayed:
            return True
        self.bare = e.get("line", 0)
        return False

    def completion(self, f, e, p) -> bool:
        if f.top_fn is not self.hook:
            return False
        if self.done:
            return True  # only calling `done` lets the request go on
        if e is None and self.mode == "hook" and not self.hook.is_async:
            self.hangs = True
        if e is not None and self.mode == "hook" and _send_call(e, self.reply, self.sends):
            return True
        if e is not None and self.mode == "validate":
            value = unwrap_await(e)[0]
            if value.get("k") == "new" and str((value.get("callee") or {}).get("id", "")).endswith("Error"):
                return True  # resolving with an error refuses
        proof = p
        if not proof and e is not None:
            call = unwrap_await(e)[0]
            got = f.verified(e, ret=True)
            proof = got.desc if got else self._verifies(f, call) if call.get("k") == "call" else None
        if proof:
            self.passes += 1
        else:
            line = (e or {}).get("line", self.hook.line)
            self.unproven.append((line, f"the request goes on without proof of authentication (line {line})"))
        return True


def _deny_like(model, rel, f: FunctionIR, done: str | None) -> str | None:
    """Does `f` do anything that looks like refusing a request, without it being proof?"""
    for n in flow.tree(model.ir[rel], f):
        if n.get("k") != "call":
            continue
        args = n.get("args") or []
        if done and is_name(n.get("callee"), done) and args and args[0].get("k") == "new":
            return "passes an error to done on some path"
        prop = (n.get("callee") or {}).get("prop") or ""
        if prop.lower().endswith("verify") or prop.endswith("BearerAuth") or prop == "authenticate":
            return f"calls {text(n.get('callee'))}, which proves nothing as written"
        if prop == "code" and n.get("args") and auth._is_deny_status(n["args"][0]):
            return "sets a 401/403 status, which does not stop the request by itself"
    return None


def _analyze(model, ctx: FastifyContext, cid: str, rel: str, f: FunctionIR, hook: str | None,
             mode: str = "hook") -> _Cls:
    jwt = model.cache.setdefault("jsauth_fastify_jwt", {})
    if (id(ctx), cid) not in jwt:
        jwt[id(ctx), cid] = _jwt_methods(model, ctx, cid)
    jwt = jwt[id(ctx), cid]
    delayed = ctx.changes_send
    memo = model.cache.setdefault("jsauth_fastify", {})
    key = (id(ctx), rel, f.id, hook == "preParsing", mode, tuple(sorted(jwt.items())), delayed, hidden_writes(model))
    if key not in memo:
        memo[key] = _analyze_body(model, rel, f, hook, mode, jwt, delayed)
    return memo[key]


def _analyze_body(model, rel, f: FunctionIR, hook, mode, jwt, delayed) -> _Cls:
    where = f"{f.name or '<anonymous>'} ({rel}:{f.line})"
    names = [p.name for p in f.params]
    done_at = 4 if mode == "validate" else 3 if hook == "preParsing" else 2
    if hidden_writes(model, rel):
        return _Cls("unknown", f"{where}: {rel} is nested too deeply to read in full", files=[rel])
    if f.generator or len(names) > done_at + 1:
        return _Cls("unknown", f"{where} does not have the shape of a hook", files=[rel])
    done = names[done_at] if len(names) > done_at else None
    if len(names) > done_at and done is None:
        return _Cls("unknown", f"{where} takes `done` apart", files=[rel])
    if done and f.is_async:
        return _Cls("unknown", f"{where} is async and takes `done`, which Fastify refuses", files=[rel])

    def at(*idx):
        return frozenset(names[i] for i in idx if i < len(names) and names[i])

    if mode == "validate":
        req, res, derived = at(2), at(3), at(0, 1)
    else:
        req, res, derived = at(0), at(1), frozenset()
    reply = set(res)
    sends = frozenset(_SENDS | (_SENSIBLE - _replaced_methods(model)))
    found = list(flow.tree(model.ir[rel], f))
    if done and mode == "hook":
        for n in nodes(f.body):
            e = unwrap_await(n.get("e"))[0] if n.get("k") == "return" and n.get("e") else None
            if isinstance(e, dict) and e.get("k") in ("call", "new") and not _send_call(e, reply, sends) \
                    and not is_name(e.get("callee"), done):
                return _Cls("unknown", f"{where} returns a promise and also takes `done`", files=[rel])
    errors = {n["param"] for n in found if n.get("k") == "try" and n.get("param")}
    places: dict = {}
    _send_places(f.body, reply, sends, True, places)
    guard = _Guard(f, reply, done, jwt, mode, delayed, places, errors, sends)
    env = flow.Env(style="express", req=req, res=res, derived=derived, guard=guard,
                   credentials=derived)
    res_ = flow.run(model, rel, f, sinks=frozenset([done]) if done else frozenset(), env=env)
    if not done:
        res_.sinks = guard.passes + len(guard.unproven)
        res_.unproven += guard.unproven
    files = list(res_.files)
    jumps = any(n.get("k") == "jump" for n in found)
    if guard.hangs:
        return _Cls("unknown", f"{where} is not async, takes no `done` and can return nothing", files=files)
    if res_.sinks and not res_.unproven and not jumps:
        why = ", ".join(dict.fromkeys(res_.proofs)) or "proof on every path"
        out = _Cls("protective", f"{where}: the request goes on only with {why}", files=files)
        # `jwtVerify()` reads the header itself
        if auth._fallback_credential(model) and (any("Verify()" in p for p in res_.proofs)
                                                 or credential_writes.reads(model, dict.fromkeys([rel, *files]))):
            out = _Cls("unknown", f"{where}: {auth._FILLED}", files=files)
        return auth._refusals(res_, out)
    refused = [w for w in jwt.values() if w]
    if guard.bare is not None:
        return _Cls("unknown", f"{where}: a reply is sent at line {guard.bare} but the handler may still start; "
                               f"return the reply", files=files)
    if jumps:
        return _Cls("unknown", f"{where}: a labelled break or continue can skip a check", files=files)
    deny = _deny_like(model, rel, f, done)
    if deny:
        return _Cls("unknown", "; ".join([f"{where}: {deny}", *refused]), files=files)
    for c in iter_calls(f):
        base, props = chain(c.get("callee"))
        if is_name(base) and base.get("id") in req and props[:1] == ("server",):
            return _Cls("unknown", f"{where} calls {text(c.get('callee'))}, which is not read", files=files)
    hinted = bool(AUTH_NAME_HINT.search(f.name or "") or AUTH_NAME_HINT.search(rel.rsplit("/", 1)[-1]))
    out = auth._verdict(model, rel, f, 0, "express", res_, where, hinted, set(req | res),
                        {done} if done else set())
    return auth._refusals(res_, out)


# -- hook expressions --------------------------------------------------------------

def _kept(model, rel: str, name: dict) -> bool:
    """Is the variable `name` only handed to `new Set` or held in an options object?"""
    sym = name.get("sym")
    if not sym or sym.startswith("npm:"):
        return False
    for g in model.ir[rel].functions:
        for n, parent, _ in walk_parents(g.body):
            if n.get("k") != "name" or n.get("sym") != sym:
                continue
            parent = parent or {}
            held = "k" not in parent and parent.get("value") is n and not parent.get("spread")
            made = parent.get("k") == "new" and is_name(parent.get("callee"), "Set")
            if not held and not made:
                return False
    return True


def _keys_refusal(model, reg) -> str | None:
    for opts in reg.opts or [None]:
        if opts is None:
            return "the options cannot be read"
        if "auth" in opts:
            return "a custom `auth` function decides, which is not analysed"
        extra = [k for k in opts if k not in _BEARER_KEYS]
        if extra:
            return f"the option {extra[0]} is not one the engine reads"
        hook = opts.get("addHook")
        if hook is not None and not (literal_bool(hook) is not None
                                     or hook.get("k") == "str" and hook.get("v") in ("onRequest", "preParsing")):
            return "the option addHook cannot be read"
        value = opts.get("keys")
        if value is None:
            return "no keys are given"
        for _ in range(3):  # the variable, `new Set(..)`, and the variable it is made of
            if value.get("k") == "name":
                if not _kept(model, reg.file, value):
                    return "the keys may be changed after they are written"
                found = resolve_value(model, reg.file, value, reg.fn)
                value = found[0] if found else value
            elif value.get("k") == "new" and is_name(value.get("callee"), "Set") \
                    and len(value.get("args") or []) == 1:
                value = value["args"][0]
        items = value.get("items") or [] if value.get("k") == "arr" else []
        if not items:
            return "the keys cannot be read"
        for item in items:
            ok, reason = keys.accepted(model, reg.file, reg.fn, item)
            if not ok:
                return reason or "a key is empty, a function or cannot be read"
    return None


def _filled(model, out: _Cls) -> _Cls:
    if out.cls == "protective" and auth._fallback_credential(model):
        return _unknown(auth._FILLED)
    return out


def _bearer(model, regs) -> _Cls:
    why = next((w for r in regs if (w := _keys_refusal(model, r))), None)
    if why:
        return _unknown(f"@fastify/bearer-auth: {why}")
    return _filled(model, _Cls("protective", "@fastify/bearer-auth refuses a request without one of its keys",
                               files=[r.file for r in regs]))


def _basic(model, ctx, cid, regs) -> _Cls:
    out = []
    for reg in regs:
        for opts in reg.opts or [None]:
            value = (opts or {}).get("validate")
            found = origins(model, reg.file, value, reg.fn) if value else []
            if not found or any(o.kind != "func" for o in found):
                return _unknown("@fastify/basic-auth: the validate function cannot be read")
            for o in found:
                got = _analyze(model, ctx, cid, o.file, model.ir[o.file].function(o.key), None, "validate")
                if got.cls != "protective":
                    return _unknown(f"@fastify/basic-auth: validate is not proven to refuse ({got.reason})")
                out.append(got)
    return _filled(model, _combine(out))


def _instance(model, ctx, rel, fn, e, inst: dict) -> str | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "name" and e.get("id") in inst:
        return inst[e["id"]]
    if not ctx.sites or e.get("k") not in ("name", "member"):
        return None
    found = origins(model, rel, e, fn)
    ids = {ctx.sites.get(id(o.site)) for o in found if o.kind == "call"}
    return ids.pop() if len(ids) == 1 else None


def _decorator(model, ctx, owner: str, name: str) -> list:
    """The definitions of `name` that the context `owner` sees."""
    seen = {c.id for c in _chain(ctx, owner)}
    found = {id(d.expr): d for c, d in ctx.decorators.get(name, []) if c in seen}
    return list(found.values())


def _member(model, ctx, cid, owner: str, prop: str, hook, mode, depth) -> _Cls:
    """`instance.<prop>` used as a hook."""
    defs = _decorator(model, ctx, owner, prop)
    if _decorator(model, ctx, owner, None):
        return _unknown(f"a decorator with a name that cannot be read may define {prop}")
    if not defs:
        for spec, names in (("@fastify/bearer-auth", "verifyBearerAuth"), ("@fastify/basic-auth", "basicAuth")):
            regs = _registered(ctx, owner, spec)
            if prop == names and regs:
                return _bearer(model, regs) if prop == "verifyBearerAuth" else _basic(model, ctx, cid, regs)
        return _unknown(f"no definition of the decorator {prop} is visible here")
    if len(defs) > 1:
        return _unknown(f"the decorator {prop} is defined more than once")
    d = defs[0]
    if not d.provable or d.expr is None:
        return _unknown(f"the decorator {prop} may not be defined")
    return _classify(model, ctx, cid, d.expr, d.file, d.fn, hook, d.inst, mode, depth + 1)


def _composite(model, ctx, cid, owner, e, rel, fn, hook, inst, depth) -> _Cls:
    """`fastify.auth([a, b], { relation })` of `@fastify/auth`."""
    regs = _registered(ctx, owner, "@fastify/auth")
    args = e.get("args") or []
    if not regs or not args or len(args) > 2:
        return _unknown("fastify.auth(..) without a readable @fastify/auth registration")
    defaults = set()
    for reg in regs:
        for opts in reg.opts or [None]:
            value = {"k": "str", "v": "or"} if opts is not None and "defaultRelation" not in opts \
                else (opts or {}).get("defaultRelation")
            defaults.add(value.get("v") if value and value.get("k") == "str" else None)
    relation = defaults.pop() if len(defaults) == 1 else None
    if len(args) > 1:
        sets = option_sets(model, rel, args[1], fn)
        one = sets[0] if sets and len(sets) == 1 else None
        if one is None or UNREADABLE in one or set(one) - {"relation", "run"}:
            return _unknown("the options of fastify.auth(..) cannot be read")
        if "relation" in one:
            relation = one["relation"].get("v") if one["relation"].get("k") == "str" else None
    if relation not in ("and", "or"):
        return _unknown("the relation of fastify.auth(..) cannot be read")

    def combine(items, how, level):
        if not items or level > 1:
            return _unknown("the list of fastify.auth(..) cannot be read")
        out = []
        for item in items:
            if item.get("k") == "arr":
                out.append(combine(item.get("items") or [], "or" if how == "and" else "and", level + 1))
            else:
                out.append(_classify(model, ctx, cid, item, rel, fn, hook, inst, "auth", depth + 1))
        if how == "and":
            return _sequence(out)
        return _combine(out)

    items = _literal_items(model, rel, args[0])
    return combine(items or [], relation, 0)


def _classify(model, ctx, cid, e, rel, fn, hook, inst, mode="hook", depth=0) -> _Cls:
    """The class of the hook expression `e`, for a route of the context `cid`."""
    if depth > _MAX or not isinstance(e, dict):
        return _unknown("the hook cannot be followed")
    k = e.get("k")
    if k == "arr":
        return _sequence([_classify(model, ctx, cid, i, rel, fn, hook, inst, mode, depth + 1)
                          for i in e.get("items") or []])
    if k == "spread":
        return _unknown("spread hook list")
    if k == "member":
        owner = _instance(model, ctx, rel, fn, e.get("obj"), inst)
        if owner is not None and e.get("prop"):
            return _member(model, ctx, cid, owner, e["prop"], hook, mode, depth)
    if k == "call" and (e.get("callee") or {}).get("k") == "member":
        owner = _instance(model, ctx, rel, fn, e["callee"].get("obj"), inst)
        if owner is not None:
            if e["callee"].get("prop") == "auth" and not _decorator(model, ctx, owner, "auth"):
                return _composite(model, ctx, cid, owner, e, rel, fn, hook, inst, depth)
            return _unknown(f"what {text(e)} returns is not analysed")
    if k == "name" and e.get("id") not in inst:
        items = _literal_items(model, rel, e)
        if items is not None:
            return _classify(model, ctx, cid, {"k": "arr", "items": items}, rel, fn, hook, inst, mode, depth + 1)
    found = origins(model, rel, e, fn)
    out = []
    for o in found:
        if o.kind == "func":
            f = model.ir[o.file].function(o.key) if o.file in model.ir else None
            out.append(_analyze(model, ctx, cid, o.file, f, hook, mode) if f
                       else _unknown(f"function {o.key} not found"))
        else:
            out.append(auth.classify_full(model, rel, e, fn))
    return _combine(out) if out else _unknown("the hook has no resolvable origin")


def classify_hook(model, ctx: FastifyContext, cid: str, h: Hook) -> _Cls:
    if h.bearer is not None:
        return _bearer(model, [h.bearer])
    return _classify(model, ctx, cid, h.expr, h.file, h.fn, h.name, h.inst)


# -- routes ------------------------------------------------------------------------

def _label(e: dict) -> str:
    if e.get("k") == "arr":
        return "[" + ", ".join(text(i) for i in e.get("items") or []) + "]"
    return text(e)


def _hooks(ctx: FastifyContext, cid: str, own: list):
    """(hook, why it is not sure to cover the route or None) for every hook that may run."""
    for h in own:
        yield h, None if h.provable else "something that cannot be read may replace it"
    chain_ = _chain(ctx, cid)
    if chain_[0].orphan:
        return
    child = None
    for c in chain_:
        for h in c.hooks:
            why = None if h.provable else "it is added conditionally or where it may not run"
            if child is not None and not h.order < child.created:
                why = why or "it is added after the plugin of the route is registered"
            yield h, why
        child = c


def _resolve(model, route: Route, ctx: FastifyContext) -> tuple[AuthState, list]:
    info = ctx.routes.get(id(route))
    if info is None:
        return AuthState("unknown", "route registration not found", ["the route could not be located"]), []
    cid = info.context
    rewrites = [w for c in _chain(ctx, cid) for w in c.rewrites]
    reasons, unknown, protective = [], [], []
    files = [route.file]
    for h, doubt in _hooks(ctx, cid, info.hooks):
        where = f"{h.name or 'a hook'} at {h.file}:{h.line}"
        label = "@fastify/bearer-auth" if h.bearer is not None else _label(h.expr)
        if h.name is not None and h.name not in PROTECTING:
            reasons.append(f"{where}: {label} runs too late to protect the route")
            continue
        if rewrites and h in info.hooks:
            doubt = doubt or rewrites[0]
        c = classify_hook(model, ctx, cid, h)
        files += [h.file, *c.files]
        reasons.append(f"{where}: {label} is {c.cls} ({c.reason})")
        if c.cls == "protective":
            doubt = doubt or auth._doubtful(model, h.file, route) or (
                "the hook name cannot be read" if h.name is None else None)
            if doubt:
                unknown.append(f"{where}: {label}: {doubt}")
            else:
                protective.append(label)
        elif c.cls == "unknown":
            unknown.append(f"{where}: {label}: {c.reason}")
    context = ctx.contexts[cid]
    for c in _chain(ctx, cid):
        unknown += c.unresolved
    if context.orphan:
        unknown.append("no register() of the plugin this route is in could be found")
    if info.options_unresolved:
        unknown.append("the route options cannot be read in full")
    files = list(dict.fromkeys(files))
    reasons = list(dict.fromkeys(reasons + unknown))
    if protective:
        return AuthState("protected", protective[0], reasons, files), list(dict.fromkeys(protective))
    if unknown:
        return AuthState("unknown", unknown[0], reasons, files), []
    return AuthState("unprotected", "no authentication hook found", reasons, files), []


def resolve(model, route: Route, ctx: FastifyContext) -> AuthState:
    """Resolve `route`'s auth state and record it on the route."""
    try:
        with proving(model):
            state, texts = _resolve(model, route, ctx)
    except RecursionError:
        why = auth.too_deep(model, route.file, route.line)
        state, texts = AuthState("unknown", why, [why], [route.file]), []
    return auth.record(route, state, texts)


def never(model, ctx: FastifyContext) -> list:
    """(file, line, name, fid) of the hooks that look like auth and never deny."""
    seen: dict = {}
    hooks = [(c.id, h) for c in ctx.contexts.values() for h in c.hooks]
    hooks += [(r.context, h) for r in ctx.routes.values() for h in r.hooks]
    for cid, h in hooks:
        try:
            with proving(model):
                c = classify_hook(model, ctx, cid, h)
        except RecursionError:
            auth.too_deep(model, h.file, h.line)
            continue
        for rel, line, name, fid in c.never:
            seen.setdefault((rel, fid), (line, name))
    return [(rel, line, name, fid) for (rel, fid), (line, name) in seen.items()]
