"""What counts as proof of authentication (terms and conditions) for flow.py.

A TERM is an expression whose truthiness proves the request is authenticated; it is decided by
where the value comes from, never by its name alone:

1. server-set state on the request or context parameter, matched exactly, and anything below it,
2. a local variable with exactly one definition whose value is a term,
3. `a && b` when either side is a term, `a || b` and `a ?? b` only when both are,
4. a first-party function whose every completion is proven or returns a falsy literal.

Everything else (raw request data, imported values, config, environment variables, lookups) is
not a term. A condition IMPLIES a state when that state of the condition proves authentication.

A token is request data. What a first-party function gives for a token is request data only when
everything it may return comes from the request or is a value no verifier accepts (`_Returns`):
a helper that falls back to a value of the project supplies the token itself.
"""
from __future__ import annotations

import re

from checks.jsengine import assumptions, classes, keys, verifiers
from checks.jsengine.bindings import _stmts, origins
from checks.jsengine.exprs import (chain, default_values, is_name, is_null, is_undefined, literal_bool, member, nodes,
                                   pattern_names, prop_of, text)
from checks.jsengine.localdefs import index_for

# `!name` beside `name` in a scope's derived names: request data that may hold a value of the
# project's own, so it is no proof as a token. A comparison of a secret still reads it.
# `!name.prop` says so of one property of an object, beside `=name.prop` for the others.
NO_TOKEN, HOLDS = "!", "="
SESSION_KEYS = {"user", "userId", "user_id", "uid", "accountId", "authenticated", "isAuthenticated",
                "loggedIn", "isLoggedIn"}
AUTH_KEYS = {"userId", "sub", "id", "user"}
CONTEXT_KEYS = {"user", "userId", "jwtPayload"}
# A secret comparison proves authentication only when the request side is a credential field and
# the other side is an environment variable named like a secret (never a public one).
_SECRET_ENV = re.compile(r"(?i)secret|token|password|passwd|credential|api_?key|access_?key|auth_?key|private_?key")
_PUBLIC_ENV = re.compile(r"(?i)public|publishable|site_?key")
_CREDENTIAL = re.compile(r"(?i)auth|api[-_]?key|token|secret|signature|password|credential")
_FIELD_HOLDERS = {"headers", "cookies", "signedCookies", "query", "body"}
_FIELD_METHODS = {("get",), ("header",), ("req", "header"), ("req", "query"), ("req", "cookie")}
_CMP_WRAPPERS = {"String", "decodeURIComponent", "atob"}
# State that is a plain flag: only `=== true` says anything about it (`loggedIn === 'false'` is truthy)
_FLAGS = {"authenticated", "isAuthenticated", "loggedIn", "isLoggedIn"}
# Strings that name an empty or non-authenticated value: equal to one of them proves nothing
_NO_PROOF_STRINGS = {"false", "0", "null", "undefined", "guest", "anonymous", "public"}
# A property that says the user IS a guest: a user object that has it truthy is not authenticated
_GUEST = re.compile(r"(?i)guest|anonymous")


def request_paths(path: tuple, style: str) -> bool:
    """Is `path` (below the request or context parameter) server-set authentication state?"""
    express, context = style in ("express", "any"), style in ("context", "any")
    if express and (path == ("user",) or (len(path) == 2 and path[0] == "auth" and path[1] in AUTH_KEYS)):
        return True
    if path[:1] == ("session",) and (
            (len(path) == 2 and path[1] in SESSION_KEYS) or path == ("session", "passport", "user")):
        return True
    if context and ((len(path) == 2 and path[0] == "var" and path[1] in CONTEXT_KEYS) or path == ("state", "user")):
        return True
    return False


def response_paths(path: tuple, style: str) -> bool:
    return style in ("express", "any") and path in {("locals", "user"), ("locals", "userId"),
                                                    ("locals", "session", "user")}


def _good_literal(e) -> bool:
    k = e.get("k") if isinstance(e, dict) else None
    if k == "str":
        return e.get("v", "") != "" and e["v"].lower() not in _NO_PROOF_STRINGS
    if k == "num":
        return isinstance(e.get("v"), (int, float)) and not isinstance(e.get("v"), bool) and e.get("v") != 0
    return k == "bool" and bool(e.get("v"))


# members of a context or request that hold the application's own side, not what was sent
_APP_SIDE = {"env", "server", "app", "routeOptions"}
_WRAPS = {"request", "req", "raw"}


def _app_side(e) -> bool:
    """`c.env`, `ctx.app`, and the same behind `ctx.request` or `c.req.raw`."""
    base, path = chain(e)
    if not is_name(base) or not path or any(p not in _WRAPS for p in path[:-1]):
        return False
    return path[-1] in _APP_SIDE or len(path) > 1 and path[-2] == "raw" and path[-1] == "cf"


# `env(c)` of hono/adapter is the application's settings, though it is given the context
_ENV_OF = "npm:hono/adapter#env"


def _env_call(model, rel: str, callee: dict, fn) -> bool:
    return any(o.key == _ENV_OF for o in origins(model, rel, callee, fn))


def _flat(shape: tuple) -> tuple:
    """A shape read through a name: what lies deeper may be changed by whoever is given it."""
    return tuple((k, _whole(s)) for k, s in shape)


def _whole_uses(f) -> set:
    """The syms of `f` used other than by a plain read of a named property."""
    out: set = set()
    for fn in f.functions:
        todo = [(x, None, None) for x in [fn.body, *(p.pattern for p in fn.params)]]
        todo += [(x.get("init"), None, None) for c in f.classes for x in c.fields] if fn.id == f.top else []
        while todo:
            n, up, above = todo.pop()
            if isinstance(n, list):
                todo += [(x, up, above) for x in n]
            elif isinstance(n, dict):
                if n.get("k") == "name" and n.get("sym") and not _plain_read(n, up or {}, above or {}):
                    out.add(n["sym"])
                inner = (n, up) if "k" in n else (up, above)  # a property or a case is no node
                todo += [(v, *inner) for v in n.values() if isinstance(v, (dict, list))]
    return out


def _plain_read(n: dict, up: dict, above: dict) -> bool:
    k = up.get("k")
    if k == "unary":
        return up.get("op") == "!"
    if k == "var":  # `const { a } = name`
        return up.get("init") is n and (up.get("pattern") or {}).get("k") == "obj"
    if k != "member" or up.get("obj") is not n or not isinstance(up.get("prop"), str):
        return False
    w = above.get("k")
    return not (w == "call" and above.get("callee") is up or w in ("assign", "assignx") and above.get("target") is up
                or w == "unary" and above.get("op") in ("delete", "++", "--"))


def _empty_value(e) -> bool:
    """A default that holds nothing: `''`, `null`, `undefined`, `false`, `{}`, `[]`."""
    if not isinstance(e, dict):
        return False
    if e.get("k") in ("obj", "arr"):
        return not (e.get("props") or e.get("items"))
    return is_null(e) or is_undefined(e) or literal_bool(e) is False or _empty_string(e)


def _empty_defaults(pattern) -> bool:
    return all(d is None or _empty_value(d) for d in default_values(pattern))


def _shapeable(e) -> bool:
    """An object literal whose every property has a name."""
    return isinstance(e, dict) and e.get("k") == "obj" and bool(e.get("props")) \
        and not any(p.get("spread") or p.get("key") is None for p in e["props"])


def _literal(e) -> bool:
    return isinstance(e, dict) and e.get("k") in ("str", "num", "bool", "null") or is_undefined(e)


def _empty_string(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "str" and e.get("v") == ""


# What a value may be: nothing a verifier accepts, data of the request (or nothing), or anything else.
# Of several outcomes the highest counts.
_NONE, _REQ, _OTHER = 0, 1, 2
# string methods whose other arguments end up in the result, and the index of the first such argument
_MIXING = {"concat": 0, "replace": 1, "replaceAll": 1, "reduce": 1, "padStart": 1, "padEnd": 1}
_FILLING = {"push", "unshift", "splice", "set", "append"}


def _whole(status) -> int:
    """A status is one of the three, or the (property, status) pairs of an object that is written out;
    used as a whole, such an object is the worst of its properties."""
    if isinstance(status, int):
        return status
    return max((_whole(s) for _, s in status), default=_NONE)


class _Returns:
    """What the values of one function may be, given what its parameters stand for."""

    def __init__(self, prover, rel, fn, names: dict, depth: int, stack: tuple, this: tuple | None = None):
        self.pr, self.model, self.rel, self.fn = prover, prover.f.model, rel, fn
        self.names, self.depth, self.stack = names, depth, stack  # names: parameter or request name -> status
        self.this = this  # the object `fn` runs on, as `classes.called_member` has it
        self.locals = index_for(self.model, rel)
        self.memo: dict = {}  # sym -> what the local may be
        self.cuts = 0  # cycles met: a value found through one is not kept
        self._nodes: list | None = None

    def body(self) -> list:
        if self._nodes is None:
            self._nodes = [n for n in nodes(self.fn.body) if n.get("k") in ("assign", "assignx", "call")]
        return self._nodes

    def own(self, callee) -> list | None:
        """[(file, function, object)] of the first-party functions a callee may be; None when it is a method
        of a class of the project that cannot be told."""
        guard = self.pr.f.env.guard
        this, held = self.this, getattr(guard, "chain", None)
        if this is None and held:  # a Nest guard is analysed on behalf of its class
            this = (*held[0], True)
        member_of = classes.called_member(self.model, self.rel, callee, this)
        if member_of is not None:
            return member_of or None
        found = origins(self.model, self.rel, callee, self.fn)
        if guard is not None:
            found = guard.unwrap(found)
        out = []
        for o in found:
            target = self.model.ir.get(o.file) if o.kind == "func" else None
            h = target.function(o.key) if target else None
            if h is not None:
                out.append((o.file, h, None))
        return out

    def read_only(self, e) -> bool:
        """Is every use of the parameter or local `e` a plain read of a named property? Only then is one
        property judged without the others: a callee, another name or a closure may change them."""
        cache = self.model.cache.setdefault("jsflow_whole_uses", {})
        if self.rel not in cache:
            cache[self.rel] = _whole_uses(self.model.ir[self.rel])
        return bool(e.get("sym")) and e["sym"] not in cache[self.rel]

    def status(self, e, seen=frozenset()):
        """`value(e)`, but an object that is written out keeps one status for each property."""
        if _shapeable(e):
            return tuple(sorted({p["key"]: self.status(p["value"], seen) for p in e["props"]}.items()))
        if isinstance(e, dict) and e.get("k") == "name":
            ident, sym = e.get("id"), e.get("sym")
            if self.locals.by_sym.get(sym or "") is None:
                if ident in self.names and not self.locals.assigns.get(sym or ""):
                    got = self.names[ident]
                    if isinstance(got, int):
                        return got
                    return _flat(got) if self.read_only(e) else _whole(got)
            elif sym not in seen and not self._filled(ident) and self.read_only(e):
                got = self.status(self.locals.definition(e), seen | {sym})
                if not isinstance(got, int):
                    return _flat(got)
        if isinstance(e, dict) and e.get("k") == "member" and isinstance(e.get("prop"), str):
            got = self.picked(e.get("obj"), e["prop"], seen)
            if got is not None:
                return got
        return self.value(e, seen)

    def picked(self, o, prop: str, seen=frozenset()):
        """The status of the one property `prop` of `o`, or None when only `o` as a whole can be judged."""
        while isinstance(o, dict) and o.get("k") == "await":
            o = o.get("e")
        if not isinstance(o, dict):
            return None
        k = o.get("k")
        if _shapeable(o):
            hit = [p["value"] for p in o["props"] if p["key"] == prop]
            return self.status(hit[-1], seen) if hit else _NONE
        if k == "cond" or k == "bin" and o.get("op") in ("||", "??"):
            sides = [o.get("then"), o.get("else")] if k == "cond" else [o.get("l"), o.get("r")]
            got = [_NONE if is_null(s) or is_undefined(s) else self.picked(s, prop, seen) for s in sides]
            return None if None in got else max(map(_whole, got))
        if k == "call":
            functions, args = self.own(o.get("callee") or {}), o.get("args") or []
            if not functions or not any(self.value(a, seen) == _REQ for a in args):
                return None
            return self.called(functions, args, prop)
        if k == "name" and self.locals.by_sym.get(o.get("sym") or "") is not None:
            if o["sym"] in seen or self._filled(o.get("id")) or not self.read_only(o):
                return None
            d = self.locals.definition(o)
            if d is None:
                return None
            if d.get("k") == "obj" and not any(p.get("spread") or p.get("key") in (None, prop)
                                                for p in d.get("props") or []):
                return None
            got = self.picked(d, prop, seen | {o["sym"]})
            return None if got is None else _whole(got)  # nested in a local: judged as one
        shape = self.status(o, seen) if k in ("name", "member") else None
        return dict(shape).get(prop, _NONE) if isinstance(shape, tuple) else None

    def called(self, functions: list, args: list, prop: str | None = None) -> int:
        """What a call of one of `functions` with `args` may give, or the property `prop` of that."""
        from checks.jsengine.flow import MAX_HELPER_DEPTH  # flow imports this module

        if self.depth >= MAX_HELPER_DEPTH:
            return _OTHER
        spread = any(a.get("k") == "spread" for a in args)
        given = [self.status(a) for a in args]
        return max(self._function(rel, h, this, given, spread, prop) for rel, h, this in functions)

    def _function(self, rel, h, this, given: list, spread: bool, prop: str | None) -> int:
        if (rel, h.id) in self.stack or self.model.ir[rel].too_deep:
            return _OTHER
        names: dict = {}
        for at, q in enumerate(h.params):
            got = _OTHER if spread else given[at] if at < len(given) else _NONE
            if not spread and at == len(h.params) - 1 and len(given) > len(h.params):
                got = max(map(_whole, given[at:]))  # it may be `...rest`, which takes all of them
            pattern = q.pattern or {}
            clean = _empty_defaults(pattern)  # a default stands in when nothing is sent
            if pattern.get("k") == "assignx":
                if not clean:
                    got = _OTHER
                pattern = pattern.get("target") or {}
            if q.name:
                names[q.name] = got
            for nm, path, dflt in pattern_names(pattern):
                part = got
                for key in path:
                    if isinstance(part, tuple) and key is not None:
                        part = dict(part).get(key, _NONE)
                    else:  # `({ headers, app })` of a context that was handed on whole
                        part = _OTHER if key in _APP_SIDE and _whole(part) == _REQ else _whole(part)
                names[nm.get("id")] = _OTHER if dflt and not clean else part
        memo = self.model.cache.setdefault("jsflow_returns", {})
        guard = self.pr.f.env.guard
        key = (rel, h.id, tuple(sorted(names.items())), self.depth, guard.key if guard is not None else None, prop,
               this and (id(this[1]), this[2]))
        if key not in memo:
            memo[key] = _OTHER  # while it is being read
            inner = _Returns(self.pr, rel, h, names, self.depth + 1, self.stack + ((rel, h.id),), this)
            returns = [s["e"] for s in _stmts(h.body) if s.get("k") == "return" and s.get("e")]
            if prop is not None:
                returns = [member(r, prop) for r in returns if not (is_null(r) or is_undefined(r))]
            memo[key] = max((inner.value(r) for r in returns), default=_NONE)
        return memo[key]

    def value(self, e, seen=frozenset()) -> int:
        if not isinstance(e, dict):
            return _OTHER
        k = e.get("k")
        if k == "null" or literal_bool(e) is False or is_undefined(e) or _empty_string(e):
            return _NONE
        if k == "num":
            return _OTHER if e.get("v") else _NONE
        if k == "name":
            return self._name(e, seen)
        if k == "member":
            got = self.picked(e.get("obj"), e["prop"], seen) if isinstance(e.get("prop"), str) else None
            if got is None:
                got = _OTHER if _app_side(e) else self.value(e.get("obj"), seen)
            return max([_whole(got), *(self.value(v, seen | {path}) for path, v in self._written(e)
                                       if path not in seen)])
        if k in ("await", "spread"):
            return self.value(e.get("e"), seen)
        if k == "assignx":
            return self.value(e.get("value"), seen)
        if k == "seq" and e.get("items"):
            return self.value(e["items"][-1], seen)
        if k == "cond":
            return max(self.value(e.get("then"), seen), self.value(e.get("else"), seen))
        if k == "unary":
            if e.get("op") == "void":
                return _NONE
            return self.value(e.get("e"), seen) if e.get("op") in ("+", "-") else _OTHER
        if k == "bin":
            op = e.get("op")
            if op == "&&":  # a falsy left side is no token
                return self.value(e.get("r"), seen)
            if op in ("||", "??"):
                return max(self.value(e.get("l"), seen), self.value(e.get("r"), seen))
            return self._joined([e.get("l"), e.get("r")], seen) if op == "+" else _OTHER
        if k == "tpl" and not e.get("tag"):
            return self._joined([{"k": "str", "v": p} if isinstance(p, str) else p for p in e.get("parts") or []], seen)
        if k == "arr":
            return max((self.value(x, seen) for x in e.get("items") or []), default=_NONE)
        if k == "obj":
            values = [p.get("value") for p in e.get("props") or []]
            got = self._joined(values, seen) if values else _OTHER
            return got
        if k == "new":
            return _REQ if any(self.value(a, seen) == _REQ for a in e.get("args") or []) else _OTHER
        if k == "call":
            return self._call(e, seen)
        return _OTHER

    def _joined(self, parts: list, seen) -> int:
        """Texts put together: a literal beside request data is allowed, on its own it is a value."""
        rest = [p for p in parts if not (isinstance(p, dict) and p.get("k") == "str")]
        got = max((self.value(p, seen) for p in rest), default=_NONE)
        literal = any(isinstance(p, dict) and p.get("k") == "str" and p.get("v") for p in parts)
        return _OTHER if literal and got == _NONE else got

    def _call(self, e, seen) -> int:
        callee, args = e.get("callee") or {}, e.get("args") or []
        if _env_call(self.model, self.rel, callee, self.fn):
            return _OTHER
        receiver = self.value(callee.get("obj"), seen) if callee.get("k") == "member" else None
        functions = self.own(callee)
        if functions is None:
            return _OTHER
        if functions:
            if receiver != _REQ and not any(self.value(a, seen) == _REQ for a in args):
                return _OTHER  # not given the request
            return self.called(functions, args)
        if receiver in (_NONE, _REQ):
            prop = prop_of(callee)
            if prop in ("then", "catch", "finally"):
                return _OTHER
            if prop in _MIXING:
                mixed = [a for a in args[_MIXING[prop]:] if a.get("k") not in ("str", "func")]
                return max([receiver, *(self.value(a, seen) for a in mixed)])
            return receiver
        # a package or something unresolved: as for the verifier's own argument
        given = [self.value(a, seen) for a in args]
        return _REQ if _REQ in given else _OTHER

    def _name(self, e, seen) -> int:
        ident, sym = e.get("id"), e.get("sym")
        if sym in seen:
            self.cuts += 1
            return _NONE  # counted where it was first met
        if sym in self.memo:
            return self.memo[sym]
        before = self.cuts
        got = self._bound(e, seen | {sym} if sym else seen)
        if sym and self.cuts == before:
            self.memo[sym] = got
        return got

    def _bound(self, e, seen) -> int:
        ident, sym = e.get("id"), e.get("sym")
        rec = self.locals.by_sym.get(sym or "")
        if rec is None:
            if ident not in self.names:
                return _OTHER
            # a parameter: what it is given, and whatever is assigned to it
            assigned = self.locals.assigns.get(sym or "", [])
            bound = sum(1 for q in self.fn.params if q.name == ident) \
                + sum(1 for q in self.fn.params for nm, _, _ in pattern_names(q.pattern) if nm.get("id") == ident)
            if bound and self.locals.total(self.fn.id, ident) - bound != len(assigned):
                return _OTHER
            return max([_whole(self.names[ident]), *(self.value(v, seen) for v in assigned)])
        values, _ = self.locals.values(e)
        fid, name, _, _, default = rec
        # `values` is all of them when every write is counted: an array item has no key to read
        counted = len(values)
        if default:  # the default on the way to the name is counted as one more write
            pattern = next((n["pattern"] for n in nodes(self.fn.body) if n.get("k") == "var" and n.get("pattern")
                            and any(nm.get("sym") == sym for nm, _, _ in pattern_names(n["pattern"]))), None)
            if pattern is None or not _empty_defaults(pattern):
                return _OTHER
            counted += 1
        if counted != self.locals.total(fid, name) or self._filled(ident):
            return _OTHER
        return max((self.value(v, seen) for v in values), default=_NONE)

    def _written(self, e):
        """(path, value) of the assignments to the property `e` reads, or to one above it."""
        base, props = chain(e)
        if not is_name(base):
            return
        for n in self.body():
            if n.get("k") in ("assign", "assignx") and (n.get("target") or {}).get("k") == "member":
                top, path = chain(n["target"])
                if is_name(top, base.get("id")) and props[:len(path)] == path:
                    yield f"{id(n)}", n.get("value")

    def _filled(self, ident) -> bool:
        """Is a property of the local `ident` assigned, or something added to it?"""
        for n in self.body():
            k = n.get("k")
            if k in ("assign", "assignx"):
                base = n.get("target")
                if (base or {}).get("k") == "member" and is_name(chain(base)[0], ident):
                    return True
            elif k == "call":
                callee, args = n.get("callee") or {}, n.get("args") or []
                if callee.get("prop") in _FILLING and is_name(callee.get("obj"), ident):
                    return True
                if callee.get("prop") == "assign" and is_name(callee.get("obj"), "Object") \
                        and args and is_name(args[0], ident):
                    return True
        return False


def _both(a, b):
    return f"{a} and {b}" if a and b else None


class Prover:
    """Proof rules, evaluated in the scope (request names, shadowing, callback facts) of the
    flow `f` that owns it."""

    def __init__(self, f):
        self.f = f
        self.supplied: list = []  # the helpers met that may give a token of their own

    @property
    def scope(self):
        return self.f.scope

    # -- server-set state ----------------------------------------------------------------

    def _is(self, n, names) -> bool:
        return is_name(n) and n.get("id") in names

    def registered(self, e, allow_call=True):
        """Description when `e` itself is an exact server-set state chain or call."""
        k = e.get("k")
        style = self.f.env.style
        if k == "member":
            base, props = chain(e)
            if None in props or not is_name(base):
                return None
            if self._is(base, self.scope.req) and request_paths(props, style):
                path = props
            elif self._is(base, self.scope.res) and response_paths(props, style):
                path = props
            else:
                return None
        elif k == "call" and allow_call:
            callee = e.get("callee") or {}
            if callee.get("k") != "member":
                return None
            base, props = chain(callee)
            if not self._is(base, self.scope.req) or None in props:
                return None
            args = e.get("args") or []
            if props == ("isAuthenticated",):
                path = ("isAuthenticated",)
            elif (props == ("get",) and style in ("context", "any") and len(args) == 1
                  and args[0].get("k") == "str" and args[0].get("v") in CONTEXT_KEYS):
                path = ("var", args[0]["v"])
            else:
                return None
        else:
            return None
        if not assumptions.server_state_trusted():
            self.f.res.refused.add(assumptions.STATE_REASON)
            return None
        return text(e) if self.f.usable_state(path) else None

    def state_info(self, e, allow_call=True):
        """(description, depth below the registered chain, is a call, name of the registered state) for
        server-set state. A property below the state that says the user is a guest or anonymous
        (`req.user.isGuest`) is never a term: when it is truthy the user IS a guest."""
        cur, depth, below = e, 0, []
        for _ in range(16):
            d = self.registered(cur, allow_call)
            if d:
                if any(_GUEST.search(p or "") for p in below):
                    return None
                leaf = prop_of(cur) if cur.get("k") == "member" else prop_of(cur.get("callee") or {})
                return d, depth, e.get("k") == "call", leaf
            k = cur.get("k")
            if k == "member":
                below.append(prop_of(cur))
                cur = cur.get("obj")
            elif k == "call" and allow_call:
                cur = cur.get("callee")
            else:
                return None
            depth += 1
            if not isinstance(cur, dict):
                return None
        return None

    # -- terms -----------------------------------------------------------------------------

    def term_info(self, e, awaited=False, seen=(), allow_call=True):
        """(description, depth, is a call, state name) when `e` is a term, else None."""
        if not isinstance(e, dict):
            return None
        if self.f.env.guard is not None:
            got = self.f.env.guard.term(self, e, awaited, seen, allow_call)
            if got is not None:
                return got or None
        k = e.get("k")
        if k == "await":
            return self.term_info(e.get("e"), True, seen, allow_call)
        if k == "unary" and e.get("op") == "!" and (e.get("e") or {}).get("k") == "unary" \
                and e["e"].get("op") == "!":
            inner = self.term_info(e["e"].get("e"), awaited, seen, allow_call)
            return (inner[0], 0, True, None) if inner and allow_call else None
        if k == "name":
            if e.get("id") in self.scope.terms:
                return e["id"], 0, False, None
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            if d is None or sym in seen:
                return None
            return self.term_info(d, False, seen + (sym,), allow_call)
        if k in ("member", "call"):
            got = self.state_info(e, allow_call)
            if got or k == "member" or not allow_call:
                return got
            d = self.helper_term(e, awaited)
            return (d, 0, True, None) if d else None
        if k == "bin" and allow_call:
            op = e.get("op")
            left = self.term_info(e.get("l"), False, seen)
            right = self.term_info(e.get("r"), False, seen)
            if op == "&&" and (left or right):
                return (left or right)[0], 0, True, None
            if op in ("||", "??") and left and right:
                return left[0], 0, True, None
        return None

    def term(self, e):
        got = self.term_info(e)
        return got[0] if got else None

    def helper_term(self, call, awaited):
        runs = self.f.helper_runs(call)
        if not runs:
            return None
        for h, res in runs:
            if h.generator or not res.completes or res.unproven_completion \
                    or awaited != (h.is_async or res.returns_promise):
                return None
        return f"{text(call.get('callee'))}(...) returning a value"

    # -- request-derived values ------------------------------------------------------------

    def contains_request(self, e) -> bool:
        names = self.scope.req | self.scope.derived
        return any(n.get("k") == "name" and n.get("id") in names for n in nodes(e))

    def token(self, e) -> bool:
        """`derived(e, "token")` for what a verifier is given; a helper that stops it is named."""
        before = len(self.supplied)
        if self.derived(e, "token"):
            return True
        self._name_helpers(before)
        return False

    def handed(self, e, here: _Returns):
        """What `e`, handed on with the request in it, may be (`_Returns.status`). A token is proven
        only when this says it was sent or is nothing: a form that cannot be read is not."""
        before = len(self.supplied)
        if not self.derived(e, "token") and len(self.supplied) > before:
            self._name_helpers(before)
            return _OTHER
        return here.status(e)

    def passed_on(self, name: str, args: list, pattern, here: _Returns) -> list:
        """The marks of the parameter `name` that is given `args` (more than one: it may be `...rest`)."""
        got = self.handed(args[0], here)
        if len(args) > 1:
            got = max(_whole(got), *(_whole(self.handed(a, here)) for a in args[1:]))
        if self.supplies_default(pattern):
            return [NO_TOKEN + name]
        if isinstance(got, tuple) and any(_whole(s) == _OTHER for _, s in got):
            return [f"{NO_TOKEN if _whole(s) == _OTHER else HOLDS}{name}.{k}" for k, s in got]
        return [NO_TOKEN + name] if _whole(got) == _OTHER else []

    def supplies_default(self, pattern) -> bool:
        """Is `pattern` a parameter's default that may give a token of its own, `check(t = DEV)`?"""
        return (pattern or {}).get("k") == "assignx" and not _empty_value(pattern.get("value")) \
            and self.returns().value(pattern.get("value")) == _OTHER

    def returns(self) -> _Returns:
        """The values of the function of the current scope."""
        derived = self.scope.derived
        parts: dict = {}
        for mark in derived:
            if mark[:1] in (NO_TOKEN, HOLDS) and "." in mark:
                name, _, prop = mark[1:].partition(".")
                parts.setdefault(name, {})[prop] = _OTHER if mark[0] == NO_TOKEN else _REQ
        names = {n: _OTHER if NO_TOKEN + n in derived else tuple(sorted(parts[n].items())) if n in parts else _REQ
                 for n in self.scope.req | derived if not n.startswith((NO_TOKEN, HOLDS))}
        return _Returns(self, self.f.rel, self.scope.fn, names, self.f.depth, ())

    def _marked(self, name) -> bool:
        """Is some property of `name` no proof as a token?"""
        return any(n.startswith(f"{NO_TOKEN}{name}.") for n in self.scope.derived)

    def _name_helpers(self, since: int) -> None:
        for name in self.supplied[since:]:
            self.f.res.refused.add(f"{name} may give a token that does not come from the request")

    def _own_token(self, e) -> bool:
        """False when the call `e` is of a first-party function that may return something else than
        request data or nothing."""
        here = self.returns()
        callee = e.get("callee") or {}
        functions = here.own(callee)
        if not _env_call(self.f.model, self.f.rel, callee, self.scope.fn) and functions is not None \
                and (not functions or here.called(functions, e.get("args") or []) != _OTHER):
            return True
        self.supplied.append(f"{text(callee)}(...)")
        return False

    def derived(self, e, mode, seen=()) -> bool:
        """Does the value of `e` come from the request? `mode` "token" lets any call of the
        request data count; "cmp" (secret comparison) allows only plain wrappers and literal
        fallbacks, so a constant cannot pass for request data."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "name":
            if mode == "token" and (NO_TOKEN + str(e.get("id")) in self.scope.derived
                                    or self._marked(e.get("id"))):
                self.supplied.append(e["id"])
                return False
            if e.get("id") in self.scope.req or e.get("id") in self.scope.derived:
                return True
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return d is not None and sym not in seen and self.derived(d, mode, seen + (sym,))
        if k == "member":
            if mode == "token":
                return self._derived_member(e, seen)
            return self.derived(e.get("obj"), mode, seen)
        if k in ("await", "spread"):
            return self.derived(e.get("e"), mode, seen)
        if k == "assignx":
            return self.derived(e.get("value"), mode, seen)
        if k == "seq":
            return bool(e.get("items")) and self.derived(e["items"][-1], mode, seen)
        if k == "cond":
            return self.derived(e.get("then"), mode, seen) and self.derived(e.get("else"), mode, seen)
        if k == "tpl":
            return any(self.derived(p, mode, seen) for p in e.get("parts") or [] if isinstance(p, dict))
        if k == "unary":
            return e.get("op") in ("+", "-") and self.derived(e.get("e"), mode, seen)
        if k == "bin":
            return self._derived_bin(e, mode, seen)
        if k == "call":
            callee = e.get("callee") or {}
            args = e.get("args") or []
            through = callee.get("k") == "member" and self.derived(callee.get("obj"), mode, seen)
            if mode == "token":
                return (through or any(self.derived(a, mode, seen) for a in args)) and self._own_token(e)
            if through:
                return True
            wrapper = (callee.get("k") == "name" and callee.get("id") in _CMP_WRAPPERS) or self._buffer_from(e)
            return bool(wrapper and args and self.derived(args[0], mode, seen))
        return False

    def _derived_member(self, e, seen) -> bool:
        """`derived(e, "token")` of a property."""
        base, path = chain(e)
        if _app_side(e):
            return False
        if is_name(base) and self._marked(base.get("id")):  # one property of an object handed on
            if NO_TOKEN + f"{base['id']}.{path[0]}" in self.scope.derived or not self.returns().read_only(base):
                self.supplied.append(base["id"])
                return False
        elif not self._result_property(e, seen):
            return False
        # `req.token = h || DEV` in this function supplies what `req.token` reads
        if not is_name(base):
            return True
        mark = ("written", base.get("id"), path)
        if mark in seen:
            return True
        written = self.f.model.ir[self.f.rel].function(self.scope.fn.id)  # as written: a guard renames
        for n in [*nodes(self.scope.fn.body), *nodes(written.body if written else [])]:
            target = n.get("target") or {}
            if n.get("k") not in ("assign", "assignx") or target.get("k") != "member" or is_null(n.get("value")):
                continue
            top, props = chain(target)
            if is_name(top, base.get("id")) and props == path \
                    and not self.derived(n.get("value"), "token", seen + (mark,)):
                return False
        return True

    def _result_property(self, e, seen) -> bool:
        """Of the result of a first-party call, only the property that is read is judged."""
        obj, followed = e.get("obj") or {}, seen
        while obj.get("k") in ("await", "name"):
            if obj["k"] == "await":
                obj = obj.get("e") or {}
                continue
            sym = obj.get("sym")
            d = None if sym in followed else self.f.locals.definition(obj)
            if d is None:
                break
            if not self.returns().read_only(obj):  # the whole result counts
                return self.derived(e.get("obj"), "token", seen)
            obj, followed = d, followed + (sym,)
        if obj.get("k") == "call" and isinstance(e.get("prop"), str):
            here, args = self.returns(), obj.get("args") or []
            functions = here.own(obj.get("callee") or {})
            if functions and any(self.derived(a, "token", followed) for a in args):
                if here.called(functions, args, e["prop"]) != _OTHER:
                    return True
                self.supplied.append(f"{text(obj['callee'])}(...)")
                return False
        return self.derived(e.get("obj"), "token", seen)

    def _derived_bin(self, e, mode, seen) -> bool:
        op, left, right = e.get("op"), e.get("l"), e.get("r")
        dl, dr = self.derived(left, mode, seen), self.derived(right, mode, seen)
        if op == "+":
            return dl or dr if mode == "token" else (dl and (dr or _literal(right))) or (dr and _literal(left))
        if op in ("||", "??"):
            # `x || ''` as a token: an empty token makes the verifier throw, so the fallback proves nothing
            fallback = (mode == "cmp" and _literal(right)) or (mode == "token" and _empty_string(right))
            return dl and (dr or fallback)
        return op == "&&" and dl and dr

    def request_reaches(self, e, seen=()) -> bool:
        """May the value of `e` come from the request? Any mention of the request (or of a name marked
        as derived) counts. Locals are followed through every definition, and a local whose
        definitions cannot all be listed counts as yes. A function literal counts when its body
        mentions the request (a closure over it)."""
        names = self.scope.req | self.scope.derived
        for n in nodes(e):
            k = n.get("k")
            if k == "name":
                if n.get("id") in names:
                    return True
                sym = n.get("sym")
                got = self.f.locals.values(n) if sym and sym not in seen else None
                if got is not None:
                    vals, complete = got
                    if not complete or any(self.request_reaches(v, seen + (sym,)) for v in vals):
                        return True
            elif k == "func" and self.f.function_reads(n.get("ref"), names):
                return True
        return False

    @staticmethod
    def _buffer_from(e) -> bool:
        callee = e.get("callee") or {}
        return (callee.get("k") == "member" and callee.get("prop") == "from"
                and is_name(callee.get("obj"), "Buffer"))

    # -- secrets ---------------------------------------------------------------------------

    def secret_env(self, e, seen=()):
        """The `process.env` variables a string or template is made of (literals allowed);
        None when it contains anything else."""
        if not isinstance(e, dict):
            return None
        read = keys.config_read(self.f.model, self.f.rel, self.scope.fn, e)
        if read is not None:
            return self.secret_env(read, seen)
        k = e.get("k")
        if k == "str":
            return []
        if k == "tpl" and not e.get("tag"):
            out: list[str] = []
            for p in e.get("parts") or []:
                sub = [] if isinstance(p, str) else self.secret_env(p, seen)
                if sub is None:
                    return None
                out += sub
            return out
        if k == "bin" and e.get("op") == "+":
            a, b = self.secret_env(e.get("l"), seen), self.secret_env(e.get("r"), seen)
            return None if a is None or b is None else a + b
        if k == "member":
            base, props = chain(e)
            if (is_name(base, "process") and len(props) == 2 and props[0] == "env" and props[1]
                    and _SECRET_ENV.search(props[1]) and not _PUBLIC_ENV.search(props[1])):
                return [props[1]]
            return None
        if k == "call" and self._buffer_from(e) and e.get("args"):
            return self.secret_env(e["args"][0], seen)
        if k == "name":
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return self.secret_env(d, seen + (sym,)) if d is not None and sym not in seen else None
        return None

    def credential(self, e, seen=()) -> bool:
        """Does the value of `e` come from a credential field of the request: a header, cookie,
        query or body field whose literal name looks like one (`req.headers['x-api-key']`,
        `req.get('authorization')`, `c.req.header('x-token')`), read directly, through a
        single-definition local, or through plain wrappers (`.split(' ')[1]`, `String(x)`, `x || ''`)?
        `req.hostname`, `req.ip`, `req.url`, `req.headers.host` and the like never count."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "name":
            if e.get("id") in self.f.env.credentials and e.get("id") in self.scope.derived:
                return True
            d = self.f.locals.definition(e)
            sym = e.get("sym")
            return d is not None and sym not in seen and self.credential(d, seen + (sym,))
        if k == "member":
            base, props = chain(e)
            if is_name(base) and base.get("id") in self.scope.req | self.scope.derived:
                props = props[1:] if props[:1] == ("request",) else props
                return len(props) >= 2 and props[0] in _FIELD_HOLDERS and isinstance(props[1], str)                     and bool(_CREDENTIAL.search(props[1]))
            return self.credential(e.get("obj"), seen)
        if k in ("await", "assignx"):
            return self.credential(e.get("e") if k == "await" else e.get("value"), seen)
        if k == "bin" and e.get("op") in ("||", "??"):
            return self.credential(e.get("l"), seen) and (self.credential(e.get("r"), seen) or _literal(e.get("r")))
        if k == "call":
            callee, args = e.get("callee") or {}, e.get("args") or []
            wrapper = (callee.get("k") == "name" and callee.get("id") in _CMP_WRAPPERS) or self._buffer_from(e)
            if wrapper:
                return bool(args) and self.credential(args[0], seen)
            if callee.get("k") == "member":
                base, props = chain(callee)
                if (is_name(base) and base.get("id") in self.scope.req | self.scope.derived
                        and props in _FIELD_METHODS):
                    return bool(args) and args[0].get("k") == "str" and bool(_CREDENTIAL.search(args[0].get("v", "")))
                return self.credential(callee.get("obj"), seen)  # a method of a credential: .trim(), .split()
            return False
        return False

    def _secret_pair(self, a, b):
        envs = self.secret_env(b)
        if envs and self.credential(a) and not self.derived(b, "cmp"):
            return f"{text(a)} matching process.env.{envs[0]} (assumed to be set)"
        return None

    def secret_compare(self, a, b):
        got = self._secret_pair(a, b) or self._secret_pair(b, a)
        if got and not assumptions.env_secrets_assumed():
            self.f.res.refused.add(assumptions.ENV_REASON)
            return None
        return got

    def timing_safe(self, c):
        found = origins(self.f.model, self.f.rel, c.get("callee") or {}, self.scope.fn)
        if not found or not all(o.kind == "npm" and verifiers.key_in(verifiers.TIMING_SAFE, o.key) for o in found):
            return None
        args = c.get("args") or []
        if len(args) < 2:
            return None
        return self.secret_compare(args[0], args[1])

    # -- conditions ------------------------------------------------------------------------

    def imp(self, c, want: bool):
        """Description when the condition `c` being `want` (true or false) proves authentication."""
        if not isinstance(c, dict):
            return None
        k = c.get("k")
        if k == "await":
            t = self.term(c) if want else None  # an awaited helper call is a term only as a whole
            return t or self.imp(c.get("e"), want)
        if k == "name" and c.get("id") in self.scope.falsy_err:
            return None if want else "an empty callback error"
        if want:
            t = self.term(c)
            if t:
                return t
        if k == "unary" and c.get("op") == "!":
            return self.imp(c.get("e"), not want)
        if k == "bin":
            op, left, right = c.get("op"), c.get("l"), c.get("r")
            if op == "&&":
                return (self.imp(left, True) or self.imp(right, True)) if want else \
                    _both(self.imp(left, False), self.imp(right, False))
            if op == "||":
                return _both(self.imp(left, True), self.imp(right, True)) if want else \
                    (self.imp(left, False) or self.imp(right, False))
            if op in ("==", "===", "!=", "!=="):
                return self._compare(c, want)
        if k == "call" and want:
            return self.timing_safe(c)
        return None

    def _compare(self, c, want: bool):
        op, left, right = c["op"], c["l"], c["r"]
        equal = op in ("==", "===")
        strict = op in ("===", "!==")
        for a, b in ((left, right), (right, left)):
            if strict and self.f.env.guard is not None and is_null(b) and equal != want:
                d = self.f.env.guard.strict_null(self.f, a)
                if d:
                    return d
            if self._nullish(b, strict):
                if is_name(a) and a.get("id") in self.scope.falsy_err:
                    return "an empty callback error" if equal == want else None
                # `term != null` proves; `term == null` is false for authenticated requests. Only plain
                # state counts: a call such as isAuthenticated() returns false, which is not null.
                if self.term_info(a, allow_call=False) and equal != want:
                    return self.term_info(a, allow_call=False)[0]
                return None
        for a, b in ((left, right), (right, left)):
            d = self._equals_literal(a, b, strict)
            if d and equal == want:
                return d
        if equal == want:
            return self.secret_compare(left, right)
        return None

    @staticmethod
    def _nullish(e, strict: bool) -> bool:
        return (not strict) and (is_null(e) or is_undefined(e))

    def _equals_literal(self, a, b, strict: bool):
        """`P === L` with P a property below a term (or a term call compared with `true`) and L a
        non-empty string, non-zero number or `true`: P is not undefined, so the term exists.
        A plain flag (`loggedIn`, `authenticated`, ...) is compared with `true` only; strings that
        mean "no" or "guest" (`'false'`, `'0'`, `'guest'`, ...) prove nothing."""
        if not _good_literal(b):
            return None
        info = self.term_info(a)
        if info is None:
            return None
        desc, depth, is_call, leaf = info
        if depth == 0 and is_call:
            return desc if literal_bool(b) is True else None
        if depth == 0 and leaf in _FLAGS:
            return desc if literal_bool(b) is True else None
        if depth > 0 or strict:
            return desc
        return None
