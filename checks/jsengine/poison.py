"""Server-set state that the project itself fills in from raw request data.

`req.user` is trusted proof only while nothing in the project writes it from request data. This
module scans every non-test file once per model for writes to a request, response or context
parameter (`req.user = ...`, `Object.assign(req, {...})`, `c.set('user', ...)`, also through a
local alias) whose value contains raw request data (`headers`, `cookies`, `query`, `body`,
`params`, `c.req.*`, `get`/`header` calls on the request) or a call named like `decode`, `parse`
or `atob`, or is truthy whatever the request (`req.user = {}`, `req.user = req.user || guest`), and
which is not at a point where the request is already proven. Data passed to a
verifier call does not count (the value is what the verifier returned). A written path poisons
itself and everything below it.
"""
from __future__ import annotations

import re

from checks.jsengine import verifiers
from checks.jsengine.exprs import callee_name, chain, is_name, nodes

_RAW = {"headers", "cookies", "signedCookies", "query", "body", "params", "rawHeaders", "rawBody"}
_RAW_CALLS = {"get", "header", "cookie", "param", "query", "getHeader"}
_DECODE = re.compile(r"(?i)^(\w*decode\w*|parse|atob|parse(token|jwt)\w*)$")
_WRITE_CALLS = {"assign", "defineProperty", "defineProperties", "set"}
_TEST_DIRS = {"__tests__", "__mocks__", "test", "tests", "spec", "specs", "e2e", "cypress"}


def is_test_file(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    return any(p in _TEST_DIRS for p in parts[:-1]) or ".test." in name or ".spec." in name


class Poison:
    def __init__(self):
        self.paths: list[tuple] = []

    def hit(self, path: tuple) -> bool:
        return any(path[:len(w)] == w for w in self.paths)


def is_poisoned(model, path: tuple) -> bool:
    idx = model.cache.get("jsflow_poison")
    if idx is None:
        idx = model.cache["jsflow_poison"] = _build(model)
    return idx.hit(path)


def _candidate(fn) -> bool:
    for n in nodes(fn.body):
        k = n.get("k")
        if k in ("assign", "assignx") and (n.get("target") or {}).get("k") == "member":
            return True
        if k == "call" and (n.get("callee") or {}).get("k") == "member" \
                and (n["callee"].get("prop") in _WRITE_CALLS):
            return True
    return False


def _param_names(f) -> dict[str, frozenset]:
    """Parameter names visible in each function: its own and those of the functions around it."""
    parent: dict[str, str] = {}
    for fn in f.functions:
        for n in nodes(fn.body):
            if n.get("k") == "func" and n.get("ref"):
                parent[n["ref"]] = fn.id
            elif n.get("k") == "class":
                for c in f.classes:
                    if c.name == n.get("ref"):
                        for fid in c.methods:
                            parent[fid] = fn.id
    own = {fn.id: {p.name for p in fn.params if p.name} for fn in f.functions}
    out: dict[str, frozenset] = {}
    for fn in f.functions:
        names, cur, seen = set(), fn.id, set()
        while cur and cur not in seen:
            seen.add(cur)
            names |= own.get(cur, set())
            cur = parent.get(cur)
        out[fn.id] = frozenset(names)
    return out


def tainted(fl, e, seen=()) -> bool:
    """Does the value of `e` contain raw request data or a decoded value?"""
    if isinstance(e, list):
        return any(tainted(fl, x, seen) for x in e)
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k == "call":
        if verifiers.spec_of(fl.model, fl.rel, fl.scope.fn, e) is not None:
            return False  # the value is what the verifier returned
        if _DECODE.match(callee_name(e)):
            return True
        callee = e.get("callee") or {}
        if callee.get("k") == "member":
            base, props = chain(callee)
            if is_name(base) and base["id"] in fl.scope.req and props and (props[-1] in _RAW_CALLS or props[0] == "req"):
                return True
        return tainted(fl, [callee] + (e.get("args") or []), seen)
    if k == "member":
        base, props = chain(e)
        if is_name(base) and base["id"] in fl.scope.req and props and (props[0] in _RAW or props[0] == "req"):
            return True
        return tainted(fl, base, seen)
    if k == "name":
        d = fl.locals.definition(e)
        sym = e.get("sym")
        return d is not None and sym not in seen and tainted(fl, d, seen + (sym,))
    return any(tainted(fl, v, seen) for v in e.values() if isinstance(v, (dict, list)))


def always_truthy(fl, e, seen=()) -> bool:
    """A value that is truthy for every request (`{}`, `true`, `x || {}`): written to
    state like `req.user` it makes requests look authenticated (a guest user)."""
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k in ("obj", "arr", "func", "new", "class"):
        return True
    if k == "str":
        return e.get("v", "") != ""
    if k == "num":
        return e.get("v") not in (0, None)
    if k == "bool":
        return bool(e.get("v"))
    if k == "await":
        return always_truthy(fl, e.get("e"), seen)
    if k == "bin" and e.get("op") == "||":
        return always_truthy(fl, e.get("r"), seen)
    if k == "cond":
        return always_truthy(fl, e.get("then"), seen) and always_truthy(fl, e.get("else"), seen)
    if k == "name":
        d = fl.locals.definition(e)
        sym = e.get("sym")
        return d is not None and sym not in seen and always_truthy(fl, d, seen + (sym,))
    return False


def _build(model) -> Poison:
    from checks.jsengine import flow

    out = Poison()
    for rel, f in model.ir.items():
        if is_test_file(rel):
            continue
        names = None
        for fn in f.functions:
            if not _candidate(fn):
                continue
            if names is None:
                names = _param_names(f)
            ids = names[fn.id]
            fl = flow.Flow(model, rel, fn, frozenset(), flow.Env(style="any", req=ids, res=ids, poison=False))
            for w in fl.execute(False).writes:
                if not w.proven and (w.path[-1:] == ("isAuthenticated",) or tainted(fl, w.value)
                                 or always_truthy(fl, w.value)):
                    out.paths.append(w.path)
    return out
