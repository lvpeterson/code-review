"""A password check as proof of authentication.

`await bcrypt.compare(input, hash)`, `bcrypt.compareSync(input, hash)` (also `bcryptjs`) and
`await argon2.verify(hash, input)` are true only when the request knows the password of the account
the hash belongs to, so being true proves authentication. Without this, an ordinary login route
(`req.session.userId = user.id` after the check) would make every session guard unknown. The call
counts only when:

* it is awaited when it returns a promise (an un-awaited promise is always truthy),
* it has no callback (the callback form is not supported),
* the input is request data (a constant proves nothing), and
* the hash is not request data: it is a property of a local whose only definition is a lookup
  (`const user = await User.findOne({ email: req.body.email })`), or the lookup itself. A literal, a
  parameter, anything read from the request, a local with several definitions, or `user?.hash || x`
  is not.

A lookup is a call that does not hand back its own request-derived arguments: not a call on request
data, not a builtin that reshapes data (`JSON.parse`, `Buffer.from`, ...), not a function named like a
decoder or parser, and for a first-party function, one whose returned values do not come from its
parameters. The request may be the KEY of a lookup.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from checks.jsengine.auth_tables import _variants
from checks.jsengine.bindings import origins
from checks.jsengine.exprs import is_name, prop_of, unwrap_await
from checks.jsengine.localdefs import index_for

MAX_DEPTH = 6


@dataclass(frozen=True)
class Spec:
    name: str
    input: int
    hash: int
    asynchronous: bool


_BCRYPT = {"compare": Spec("bcrypt.compare", 0, 1, True), "compareSync": Spec("bcrypt.compareSync", 0, 1, False)}
_FUNCS = {f"npm:{pkg}#{fn}": spec for pkg in ("bcrypt", "bcryptjs") for fn, spec in _BCRYPT.items()}
_FUNCS["npm:argon2#verify"] = Spec("argon2.verify", 1, 0, True)

# globals that reshape the data they are given: calling them on request data returns request data
_RESHAPERS = {"JSON", "Object", "Array", "Buffer", "String", "Number", "Boolean", "Math", "Reflect", "URL",
              "URLSearchParams", "Date", "Promise", "Symbol", "BigInt", "atob", "btoa", "decodeURI",
              "decodeURIComponent", "encodeURI", "encodeURIComponent", "unescape", "escape", "structuredClone",
              "parseInt", "parseFloat", "querystring", "qs"}
_TRANSFORM = re.compile(r"(?i)^(parse\w*|decode\w*|deserial\w*|unserial\w*|unpack\w*|extract\w*|clone\w*|"
                        r"assign|merge|from\w*|stringify)$")


def spec_of(model, rel, fn, call) -> Spec | None:
    found = origins(model, rel, call, fn)
    specs = set()
    for o in found:
        spec = None
        if o.kind == "call" and o.key.startswith("npm:"):
            for v in _variants(o.key):
                spec = spec or _FUNCS.get(v)
        if spec is None:
            return None
        specs.add(spec)
    return next(iter(specs)) if len(specs) == 1 else None


def _root(e):
    """The leftmost expression of a chain of members, calls and awaits."""
    while isinstance(e, dict):
        k = e.get("k")
        if k == "member":
            e = e.get("obj")
        elif k == "call":
            e = e.get("callee")
        elif k == "await":
            e = e.get("e")
        else:
            return e
    return None


def _callee_name(call) -> str:
    c = call.get("callee") or {}
    if c.get("k") == "name":
        return c.get("id", "")
    return str(prop_of(c) or "") if c.get("k") == "member" else ""


class Checker:
    """Password-check proof for one flow (scope, locals and request names come from it)."""

    def __init__(self, prover):
        self.pr = prover
        self.f = prover.f

    def check(self, call, awaited: bool) -> str | None:
        """A description when `call` (a call expression) is a password check that proves
        authentication when true."""
        spec = spec_of(self.f.model, self.f.rel, self.pr.scope.fn, call)
        if spec is None:
            return None
        args = call.get("args") or []
        if len(args) <= max(spec.input, spec.hash) or any(a.get("k") in ("spread", "func") for a in args):
            return None
        if len(args) > 2 and spec.name != "argon2.verify":
            return None  # the callback form, or options we do not know
        if spec.asynchronous and not awaited:
            return None
        if not self.pr.derived(args[spec.input], "token"):
            return None
        if not self.hash_ok(args[spec.hash]):
            return None
        return f"{spec.name}(...) returning true"

    # -- the hash --------------------------------------------------------------------------

    def hash_ok(self, e, depth=0) -> bool:
        if not isinstance(e, dict) or depth > MAX_DEPTH:
            return False
        k = e.get("k")
        if k == "await":
            return self.hash_ok(e.get("e"), depth + 1)
        if k == "member":
            return prop_of(e) is not None and self.hash_ok(e.get("obj"), depth + 1)
        if k == "call":
            return self.lookup(e, depth)
        if k == "name":
            d = self.f.locals.definition(e)
            return d is not None and self.hash_ok(d, depth + 1)
        return False

    def lookup(self, call, depth) -> bool:
        core, _ = unwrap_await(call)
        if not isinstance(core, dict) or core.get("k") != "call":
            return False
        root = _root(core)
        if not isinstance(root, dict) or root.get("k") not in ("name",):
            return False
        ident = root.get("id", "")
        if ident in _RESHAPERS or self.pr.derived(root, "token") or _TRANSFORM.match(_callee_name(core)):
            return False
        # a chain such as `User.findOne(...).select(...).lean()`: every method on the way must be harmless
        c = core.get("callee") or {}
        while isinstance(c, dict) and c.get("k") in ("member", "call", "await"):
            if c.get("k") == "member" and _TRANSFORM.match(str(prop_of(c) or "")):
                return False
            c = c.get("obj") if c.get("k") == "member" else c.get("callee") if c.get("k") == "call" else c.get("e")
        return not self._returns_its_arguments(core, depth)

    def _returns_its_arguments(self, call, depth) -> bool:
        """A first-party function whose result is built from its own parameters hands the request
        data it was given straight back (`function parse(s) { return JSON.parse(s) }`)."""
        from checks.jsengine.flow import tree_body  # flow imports this module

        found = origins(self.f.model, self.f.rel, call, self.pr.scope.fn)
        for o in found:
            if o.kind != "func":
                continue
            target = self.f.model.ir.get(o.file)
            h = target.function(o.key) if target else None
            if h is None or depth > 2:
                return True
            names = {q.name for q in h.params if q.name}
            idx = index_for(self.f.model, o.file)
            for n in tree_body(target, h.body):
                if n.get("k") == "return" and n.get("e") is not None and _from(idx, n["e"], names, 0, ()):
                    return True
        return False


def _from(idx, e, names, depth, seen) -> bool:
    """Does the value of `e` come from the parameters `names`, directly, through a local, or through a
    reshaping call? Anything that cannot be followed counts as yes."""
    if not isinstance(e, dict) or depth > MAX_DEPTH:
        return depth > MAX_DEPTH
    k = e.get("k")
    if k == "name":
        if e.get("id") in names:
            return True
        sym = e.get("sym")
        got = idx.values(e) if sym and sym not in seen else None
        if got is None:
            return False
        vals, complete = got
        return not complete or any(_from(idx, v, names, depth + 1, seen + (sym,)) for v in vals)
    if k == "member":
        return _from(idx, e.get("obj"), names, depth + 1, seen)
    if k in ("await", "spread"):
        return _from(idx, e.get("e"), names, depth + 1, seen)
    if k == "cond":
        return any(_from(idx, e.get(x), names, depth + 1, seen) for x in ("then", "else"))
    if k == "bin":
        return any(_from(idx, e.get(x), names, depth + 1, seen) for x in ("l", "r"))
    if k == "tpl":
        return any(_from(idx, p, names, depth + 1, seen) for p in e.get("parts") or [] if isinstance(p, dict))
    if k == "arr":
        return any(_from(idx, i, names, depth + 1, seen) for i in e.get("items") or [])
    if k == "obj":
        return any(_from(idx, pr.get("value"), names, depth + 1, seen) for pr in e.get("props") or [])
    if k == "call":
        callee = e.get("callee") or {}
        root = _root(callee)
        if callee.get("k") == "member" and _from(idx, callee.get("obj"), names, depth + 1, seen):
            return True
        reshaper = (is_name(root) and root.get("id") in _RESHAPERS) or bool(_TRANSFORM.match(_callee_name(e)))
        return reshaper and any(_from(idx, a, names, depth + 1, seen) for a in e.get("args") or [])
    return False
