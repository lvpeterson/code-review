"""A middleware that fills in the request's `authorization` header lets a request without a
credential pass the checks that read it, unless what it fills in comes from the request itself."""
from __future__ import annotations

import re

from checks.jsengine.bindings import resolve_value
from checks.jsengine.common import is_generator, unrun
from checks.jsengine.exprs import nodes

_HEADERS = {"headers", "header"}
_HOLDERS = _HEADERS | {"cookies", "signedCookies", "query"}
_SCHEME = re.compile(r"(?i)(bearer|basic|token|jwt|apikey|api-key) ")
_ASSIGN = {"assign", "assignIn", "merge", "mergeWith", "extend", "defaults", "defaultsDeep"}
_GETTERS = {"get", "header"}


def _lower(p) -> str:
    return str(p).lower()


class _File:
    def __init__(self, model, rel, contexts: set, raw: set = frozenset()):
        self.model, self.rel, self.contexts, self.raw = model, rel, contexts, raw
        self._defs = None

    def path(self, e, fn) -> list | None:
        """The properties that lead from the incoming request or context to `e`; None when `e` is
        not part of it."""
        props = []
        while isinstance(e, dict) and e.get("k") == "member":
            if e.get("prop") == "ctx":
                return props[::-1]
            props.append(self._key(e.get("computed"), fn) if e.get("prop") is None else e["prop"])
            e = e.get("obj")
        if isinstance(e, dict) and e.get("k") == "name" \
                and (e.get("id") in self.contexts or e.get("id") == "this" and is_generator(fn)):
            return props[::-1]
        return None

    def _key(self, e, fn) -> str | None:
        """The text of a computed key; None when it is not one readable string."""
        found = resolve_value(self.model, self.rel, e, fn, deep=True) if isinstance(e, dict) else None
        return found[0].get("v") if found and found[0].get("k") == "str" else None

    def _definitions(self) -> tuple[dict, dict, dict]:
        """({sym: its declarations}, {sym: the assignments to it}, {sym: the patterns that bind or set
        it, each with the value it takes apart}) in the file."""
        if self._defs is None:
            decls, given, unpacked = self._defs = {}, {}, {}
            for g in self.model.ir[self.rel].functions:
                for p in g.params:
                    for m in nodes(p.pattern) if p.pattern else ():
                        if m.get("k") == "name" and m.get("sym"):
                            unpacked.setdefault(m["sym"], []).append((p.pattern, None))
                for n in nodes(g.body):
                    k = n.get("k")
                    if k == "var" and n.get("sym"):
                        decls.setdefault(n["sym"], []).append(n)
                    target = n.get("pattern") if k == "var" else n.get("target") if k in ("assign", "assignx") else None
                    if not isinstance(target, dict):
                        continue
                    if target.get("k") == "name":
                        given.setdefault(target.get("sym"), []).append(n)
                    elif target.get("k") != "member":
                        value = n.get("init") if k == "var" else None
                        for m in nodes(target):
                            if m.get("k") == "name" and m.get("sym"):
                                unpacked.setdefault(m["sym"], []).append((target, value))
        return self._defs

    # -- values ------------------------------------------------------------------

    def _request_read(self, e, fn) -> bool:
        """Is `e` one header, cookie or query value of the request?"""
        if e.get("k") == "call":
            callee = e.get("callee") or {}
            if callee.get("k") != "member" or callee.get("prop") not in _GETTERS:
                return False
            base = self.path(callee.get("obj"), fn)
            return base is not None and all(p in _HOLDERS | {"request", "req"} for p in base)
        p = self.path(e, fn)
        return p is not None and len(_strip(p)) >= 2 and _strip(p)[0] in _HOLDERS

    def client_value(self, e, fn, depth=0) -> bool:
        """Is every alternative of `e` read from the request (optionally after a bare scheme), or
        empty? Then the client gains nothing it could not send itself."""
        if not isinstance(e, dict) or depth > 6:
            return False
        k = e.get("k")
        again = lambda x, f=fn: self.client_value(x, f, depth + 1)  # noqa: E731
        if k == "str":
            return e.get("v") == ""
        if k == "null" or k == "name" and e.get("id") == "undefined":
            return True
        if self._request_read(e, fn):
            return True
        if k == "bin":
            op, left, right = e.get("op"), e.get("l") or {}, e.get("r")
            if op in ("||", "??"):
                return again(left) and again(right)
            if op == "&&":
                return again(right)
            return op == "+" and left.get("k") == "str" and bool(_SCHEME.fullmatch(left.get("v", ""))) \
                and again(right)
        if k == "cond":
            return again(e.get("a")) and again(e.get("b"))
        if k == "tpl":
            parts = [p for p in e.get("parts") or [] if p != ""]
            if parts and isinstance(parts[0], str) and _SCHEME.fullmatch(parts[0]):
                parts = parts[1:]
            return not e.get("tag") and len(parts) == 1 and isinstance(parts[0], dict) and again(parts[0])
        if k == "name":
            return self._named(e, fn, depth)
        return False

    def _named(self, e, fn, depth) -> bool:
        sym = e.get("sym")
        if not sym:
            return False
        decls, given, unpacked = (d.get(sym, []) for d in self._definitions())
        if given:
            # every value it ever holds has to come from the client
            return len(decls) == 1 and not unpacked \
                and all(n.get("op") in (None, "=", "||=", "??=") for n in given) \
                and all(self.client_value(v, fn, depth + 1)
                        for v in [d["init"] for d in decls if d.get("init")] + [n.get("value") for n in given])
        if unpacked:
            pattern, init = unpacked[0]
            if len(unpacked) > 1 or not init or pattern.get("k") != "obj" \
                    or not any((p.get("value") or {}).get("sym") == sym for p in pattern.get("props") or []):
                return False
            base = self.path(init, fn)
            return base is not None and bool(_strip(base)) and _strip(base)[0] in _HOLDERS
        found = resolve_value(self.model, self.rel, e, fn)
        if found is None or found[0] is e or found[1] != self.rel:
            return False
        return self.client_value(found[0], found[2], depth + 1)

    def client_headers(self, e, fn, depth=0) -> bool:
        """May the object `e` be written as or into the headers: its `authorization`, if it has one,
        comes from the request?"""
        if not isinstance(e, dict) or depth > 4:
            return False
        p = self.path(e, fn)
        if p is not None and len(_strip(p)) == 1 and _strip(p)[0] in _HEADERS | {"query", "cookies"}:
            return True
        k = e.get("k")
        if k == "obj":
            for pr in e.get("props") or []:
                value = pr.get("value") or {}
                if pr.get("spread"):
                    if not self.client_headers(value, fn, depth + 1):
                        return False
                elif pr.get("key") is None:
                    return False
                elif _lower(pr["key"]) == "authorization" and not self.client_value(value, fn):
                    return False
            return True
        if k == "call" and (e.get("callee") or {}).get("prop") == "assign":
            return all(self.client_headers(a, fn, depth + 1) for a in e.get("args") or [])
        if k == "name" and e.get("sym"):
            found = resolve_value(self.model, self.rel, e, fn)
            return found is not None and found[0] is not e and found[1] == self.rel \
                and found[0].get("k") == "obj" and self.client_headers(found[0], found[2], depth + 1)
        return False

    # -- writes ------------------------------------------------------------------

    def _fills(self, path: list, value, fn) -> bool:
        """Does writing `value` at `path` of the request give it a credential it was not sent with?"""
        p = _strip(path)
        if self.raw and p[:1] == ["raw"]:  # `request.raw.headers` of Fastify
            p = p[1:]
        if not p:
            return False
        if p[0] not in _HEADERS:
            return False
        if len(p) == 1:
            return not self.client_headers(value, fn)
        return len(p) == 2 and (p[1] is None or _lower(p[1]) == "authorization") \
            and not self.client_value(value, fn)

    def _call_fills(self, call, fn) -> bool:
        """`Object.assign` and the like into the headers."""
        callee = call.get("callee") or {}
        name = callee.get("prop") if callee.get("k") == "member" else callee.get("id")
        args = call.get("args") or []
        base = self.path(args[0], fn) if name in _ASSIGN and len(args) > 1 else None
        p = _strip(base or [])
        if self.raw and p[:1] == ["raw"]:
            p = p[1:]
        return len(p) == 1 and p[0] in _HEADERS and not all(self.client_headers(a, fn) for a in args[1:])

    def fills(self) -> bool:
        for fn in self.model.ir[self.rel].functions:
            for n in nodes(fn.body):
                if n.get("k") in ("assign", "assignx"):
                    target = n.get("target") or {}
                    path = self.path(target, fn) if target.get("k") == "member" else None
                    if path is not None and self._fills(path, n.get("value"), fn):
                        return True
                elif n.get("k") == "call" and self._call_fills(n, fn):
                    return True
        return False


def _strip(path: list) -> list:
    """`path` without the leading `request` / `req` of a context."""
    i = 0
    while i < len(path) and path[i] in ("request", "req"):
        i += 1
    return path[i:]


def written(model, contexts: dict, raw: dict | None = None) -> bool:
    """Does the project fill in the `authorization` header of an incoming request? `contexts`:
    {file: the names that are taken for a request or context there}; `raw`: {file: ..} of the files
    where the request also has a `raw` request."""
    return any(_File(model, rel, contexts[rel], (raw or {}).get(rel, frozenset())).fills()
               for rel in model.ir if not unrun(model, rel))


def reads(model, files) -> bool:
    """May code in `files` read the `authorization` header?"""
    for rel in files:
        f = model.ir.get(rel)
        for fn in f.functions if f else []:
            for n in nodes([fn.body, [p.pattern for p in fn.params]]):
                k = n.get("k")
                if k == "str" and _lower(n.get("v")) == "authorization" or _lower(n.get("prop")) == "authorization" \
                        or _lower(n.get("key")) == "authorization":
                    return True
                if k == "member" and n.get("prop") is None and (n.get("obj") or {}).get("prop") in _HEADERS:
                    return True
                callee = n.get("callee") or {}
                if k == "call" and callee.get("prop") in _GETTERS and n.get("args") \
                        and n["args"][0].get("k") != "str":
                    return True
    return False
