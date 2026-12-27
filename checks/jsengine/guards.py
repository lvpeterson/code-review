"""Is the work a handler (or a middleware) does reached only with a session?

The path analysis is flow.py; this module only says what matters on a path and what proves one:

* handler mode: every SENSITIVE operation must be reached proven. Anything is sensitive unless it is
  known to be harmless: reading the request, a few globals, validation, building a response from such
  values, a session getter, or a first-party function that does only such things.
* middleware mode: every way of PASSING the request on must be reached proven: any completion that is
  not shown to be a redirect or a 401/403 response.
* a session value is what a library getter of session_tables.py returns, found by the getter's origin,
  never by a name, and only in the plain form of the call.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from checks.jsengine import flow, keys, objuse, session_tables as tables, verifiers
from checks.jsengine.auth_tables import AUTH_NAME_HINT, _variants
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.common import unrun
from checks.jsengine.exprs import (chain, declared_names, falsy_literal, hidden_writes, is_name, is_null, nodes,
                                   pattern_names, prop_of, proving, text, unwrap_await)
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.options import UNREADABLE, option_sets

COOKIE_REASON = "only checks that a cookie is present"
SOME_REQUESTS_REASON = "denies only for some requests"

_GLOBAL_VALUES = {"undefined", "NaN", "Infinity", "console", "JSON", "Math", "Number", "String", "Boolean", "Date",
                  "Object", "Array", "URL", "URLSearchParams", "Response", "Headers", "Error", "Promise", "Buffer"}
_GLOBAL_CALLS = {"Number", "String", "Boolean", "Date", "Array", "parseInt", "parseFloat", "isNaN", "isFinite",
                 "BigInt", "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI", "atob", "btoa",
                 "structuredClone"}
_GLOBAL_NEW = {"URL", "URLSearchParams", "Response", "Headers", "Date", "Set", "Map", "TextEncoder", "TextDecoder"}
_GLOBAL_METHODS = {  # None: every method
    "console": None, "Math": None, "Number": None, "String": None, "Date": None, "JSON": {"parse", "stringify"},
    "Object": {"keys", "values", "entries", "fromEntries", "freeze"}, "Array": {"isArray", "from", "of"},
    "Response": {"json", "redirect", "error"}, "URL": {"canParse"}, "Buffer": {"from"},
    "Promise": {"all", "allSettled", "resolve", "reject"},
}
_PARSERS = {"parse", "safeParse", "parseAsync", "safeParseAsync"}
_HOLDERS = {"headers", "cookies", "nextUrl", "searchParams", "signal"}  # parts of a request or a response
_PAYLOAD = {"body", "query", "params", "url", "method"}  # plain data read from the request
_READS = {"get", "getAll", "has", "entries", "keys", "values", "forEach", "toString", "clone"}
_REQUEST_METHODS = _READS | {"json", "text", "formData", "arrayBuffer", "blob", "header"}
_HOLDER_METHODS = _READS | {"set", "delete", "append"}
_RESPONSE_METHODS = {"status", "json", "end", "send", "redirect", "setHeader", "getHeader", "writeHead", "write",
                     "appendHeader", "removeHeader"}
_DATA_METHODS = _HOLDER_METHODS | {
    "trim", "split", "slice", "substring", "startsWith", "endsWith", "includes", "replace", "replaceAll",
    "toLowerCase", "toUpperCase", "match", "map", "filter", "join", "concat", "indexOf", "test", "some", "every",
    "reduce", "find", "push", "encode", "add", "sort", "flatten", "format", "getTime", "toISOString", "localeCompare"}
_TOKEN_OPTIONS = {"req", "secret", "cookieName", "secureCookie", "salt"}
_SESSION_OPTIONS = {"headers", "query"}
_MOCKS = {"mock", "doMock", "unstable_mockModule", "setMock", "module"}


@dataclass
class Guard:
    state: Literal["guarded", "none", "unknown"]
    reason: str
    line: int = 0
    files: list[str] = field(default_factory=list)  # every file whose code was considered


@dataclass
class _Source:
    """Where a session value comes from: the getter, the path read below its result and how."""

    getter: tables.Getter
    desc: str
    path: tuple = ()
    awaited: bool = False
    optional: bool = False  # read through `?.`, so it may be `undefined` rather than `null`
    roots: tuple = ()  # the local variables it was read through
    helper: bool = False


def _lookup(table, key: str):
    for v in _variants(key):
        if v in table:
            return table[v]
    return None


def _in(keys_, key: str) -> bool:
    return any(v in keys_ for v in _variants(key))


def _param_names(fn) -> set:
    return {p.name for p in fn.params if p.name} | {
        nm.get("id") for p in fn.params for nm, _, _ in pattern_names(p.pattern)}


# -- project-wide facts ---------------------------------------------------------------------

def _facts(model) -> dict:
    """What the files the app runs do that can change what a getter is: mocks, member writes and
    anonymous sign-in."""
    got = model.cache.get("jsguard_facts")
    if got is not None:
        return got
    got = model.cache["jsguard_facts"] = {"mocks": set(), "writes": [], "anonymous": False}
    for rel, f in model.ir.items():
        if unrun(model, rel):
            continue
        for g in f.functions:
            for n in flow.tree_body(f, g.body, {g.id}):
                k = n.get("k")
                if k == "member" and prop_of(n) == "signInAnonymously":
                    got["anonymous"] = True
                if k in ("assign", "assignx"):
                    t = n.get("target") or {}
                    if t.get("k") == "member":
                        got["writes"].append((rel, g, t.get("obj"), prop_of(t)))
                if k != "call":
                    continue
                callee, args = n.get("callee") or {}, n.get("args") or []
                base, _ = chain(callee)
                first = args[0] if args else {}
                if (callee.get("k") == "member" and is_name(base) and base.get("id") in ("jest", "vi", "mock")
                        and prop_of(callee) in _MOCKS and first.get("k") == "str"):
                    got["mocks"].add(first.get("v", ""))
                if (prop_of(callee) in ("spyOn", "assign", "defineProperty", "set", "stub", "replace",
                                        "defineProperties") and len(args) > 1):
                    if args[1].get("k") == "str":
                        got["writes"].append((rel, g, first, args[1].get("v")))
                    else:
                        for pr in args[1].get("props") or []:
                            got["writes"].append((rel, g, first, pr.get("key")))
    return got


def _stem(path: str) -> str:
    parts = path.split("/")
    name = parts[-1].split(".")[0]
    return parts[-2] if name == "index" and len(parts) > 1 else name


def _mocked(model, files) -> str | None:
    """A first-party file of `files` that a loaded file replaces with a mock."""
    stems = {_stem(s) for s in _facts(model)["mocks"] if s.startswith((".", "@/", "~", "#", "/"))}
    return next((f for f in files if _stem(f) in stems), None)


def _replaced(model, key: str, names: set, instance) -> bool:
    """Is the getter replaced: its package mocked, or a member of the module or instance written?"""
    pkg = key[4:].rpartition("#")[0]
    facts = _facts(model)
    if pkg in facts["mocks"]:
        return True
    for rel, fn, obj, prop in facts["writes"]:
        if prop is not None and prop not in names:
            continue
        if not isinstance(obj, dict):
            continue
        for o in origins(model, rel, obj, fn):
            if o.kind in ("npm", "module") and o.key.startswith(f"npm:{pkg}#"):
                return True
            made = o.base if o.base is not None else o
            if instance is not None and made.site is instance.site:
                return True
    return False


class _Analysis:
    """The hooks flow.py calls while it follows the paths of a function (`Env.guard`)."""

    def __init__(self, model, mode: str, sensitive: frozenset, response: tuple):
        self.model, self.mode, self.sensitive = model, mode, sensitive
        self.response = response  # (file, function id, name) of the response parameter
        self.key = (mode, sensitive)
        # nothing seen is kept here: a helper's result is cached, so it is recorded on the Result

    # -- getters ------------------------------------------------------------------------

    def lookup(self, f, call):
        """(getter, its symbol, its instance origin) for a call every origin of whose callee is a
        getter of the same shape, else None."""
        callee = call.get("callee") or {}
        found = origins(self.model, f.rel, callee, f.scope.fn)
        hits = []
        for o in found:
            if o.kind == "npm":
                got, key, instance = _lookup(tables.GETTERS, o.key), o.key, None
            elif o.kind == "prop" and o.base is not None and o.base.key.startswith("npm:") \
                    and o.base.kind in ("call", "new"):
                got = next((g for (b, m), g in tables.METHOD_GETTERS.items()
                            if m == o.key and _in({b}, o.base.key)), None)
                key, instance = o.base.key, o.base
            else:
                return None
            if got is None:
                return None
            hits.append((got, key, instance, o))
        if not hits or len({h[0] for h in hits}) != 1:
            return None
        return hits[0]

    def getter(self, f, call) -> _Source | None:
        """The session source of a getter call in its plain form, else None (with a note)."""
        hit = self.lookup(f, call)
        if hit is None:
            return None
        f.res.evidence.add(("getter", ""))
        got, key, instance, origin = hit
        if instance is not None:
            f.res.evidence.add(("file", instance.file))
        name = text(call.get("callee"))
        why = self._refused(f, call, key, origin, instance)
        if why:
            f.res.evidence.add(("note", f"{name}: {why}"))
            return None
        return _Source(got, f"{name}()")

    def _refused(self, f, call, key, origin, instance) -> str | None:
        args = call.get("args") or []
        if any(a.get("k") == "spread" for a in args) or call.get("optional"):
            return "the arguments cannot be read"
        method = origin.key if instance is not None else key.rpartition("#")[2]
        if _replaced(self.model, key, set(method.split(".")), instance):
            return "it is replaced or mocked somewhere in the project"
        if instance is None:
            kind = key.rpartition("#")[2]
            if kind == "getServerSession":
                if len(args) not in (1, 3):
                    return "only getServerSession(options) and (req, res, options) are read"
                return self._auth_options(f.rel, f.scope.fn, args[-1])
            if kind == "getToken":
                return self._token(f, args)
            if kind == "getSession":  # auth0
                return None if len(args) in (0, 2) else "it is called with arguments that are not read"
            if kind == "getAuth":
                return None if len(args) == 1 and self._from_request(f, args[0]) else "it needs the request"
            return "it is only read without arguments" if args else None
        made = instance.site.get("args") or []
        top = self.model.ir[instance.file].function(self.model.ir[instance.file].top)
        if method == "auth":
            if args:
                return "auth(...) with an argument is not the session"
            return self._auth_options(instance.file, top, made[0]) if len(made) == 1 else "its options cannot be read"
        if method == "api.getSession":
            opts = args[0] if len(args) == 1 else {}
            props = opts.get("props") if opts.get("k") == "obj" else None
            if props is None or any(p.get("spread") or p.get("key") not in _SESSION_OPTIONS for p in props):
                return "only getSession({ headers, query }) is read"
            return self._anonymous_plugin(instance.file, top, made)
        if method == "auth.getUser":
            if _facts(self.model)["anonymous"]:
                return "the project signs users in anonymously"
            if not args:
                return None
        if len(args) != 1:
            return "it is called with arguments that are not read"
        return "the token or session id does not come from the request" if self._fixed(f, args[0]) else None

    def _auth_options(self, rel, fn, expr) -> str | None:
        """next-auth options must be read in full and must not replace the token check."""
        sets = option_sets(self.model, rel, expr, fn)
        if not sets or any(s is None or UNREADABLE in s for s in sets):
            return "its options cannot be read"
        for s in sets:
            if "jwt" not in s:
                continue
            inner = option_sets(self.model, rel, s["jwt"], fn)
            if not inner or any(j is None or UNREADABLE in j for j in inner):
                return "its jwt options cannot be read"
            if any("decode" in j for j in inner):
                return "jwt.decode replaces the token check"
        return None

    def _token(self, f, args) -> str | None:
        opts = args[0] if len(args) == 1 else {}
        props = opts.get("props") if opts.get("k") == "obj" else None
        if props is None or any(p.get("spread") or p.get("key") not in _TOKEN_OPTIONS for p in props):
            return "only getToken({ req, secret, cookieName, secureCookie, salt }) is read"
        given = {p["key"]: p.get("value") for p in props}
        if "req" not in given or not self._from_request(f, given["req"]):
            return "it needs the request"
        secret = given.get("secret")
        if secret is None:
            return None
        if secret.get("k") == "bin" or f.pr.request_reaches(secret):
            return "the secret has a fallback or comes from the request"
        ok, reason = keys.accepted(self.model, f.rel, f.scope.fn, secret)
        if reason:
            f.res.refused.add(reason)
        return None if ok else reason or "the secret is empty or cannot be read"

    def _anonymous_plugin(self, rel, fn, made) -> str | None:
        unreadable = "its plugins cannot be read"
        sets = option_sets(self.model, rel, made[0], fn) if len(made) == 1 else None
        if not sets or any(s is None or UNREADABLE in s for s in sets):
            return "its options cannot be read"
        for s in sets:
            if "plugins" not in s:
                continue
            got = resolve_value(self.model, rel, s["plugins"], fn)
            if got is None or got[0].get("k") != "arr":
                return unreadable
            for item in got[0].get("items") or []:
                found = origins(self.model, got[1], item, got[2])
                if not found or any(o.kind not in ("call", "npm") or not o.key.startswith("npm:") for o in found):
                    return unreadable
                if any("anonymous" in o.key.lower() for o in found):
                    return "the anonymous plugin gives a session to anyone"
        return None

    def _fixed(self, f, e, depth=0) -> bool:
        """A value that is the same for every request: a literal, the environment or a module value."""
        e, _ = unwrap_await(e)
        if not isinstance(e, dict) or depth > 4:
            return False
        if e.get("k") in ("str", "num", "null", "tpl") or _env(e):
            return e.get("k") != "tpl" or all(isinstance(p, str) for p in e.get("parts") or [])
        if e.get("k") == "bin":
            return self._fixed(f, e.get("l"), depth + 1) or self._fixed(f, e.get("r"), depth + 1)
        if e.get("k") != "name":
            return False
        if self._kind_of_name(f, e) == "module":
            return True
        d = f.locals.definition(e)
        return d is not None and self._fixed(f, d, depth + 1)

    def _from_request(self, f, e) -> bool:
        base, _ = chain(e)
        return is_name(base) and base.get("id") in f.scope.req

    # -- session values ---------------------------------------------------------------------

    def source(self, f, e, awaited=False, seen=(), allow_call=True) -> _Source | None:
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "await":
            return self.source(f, e.get("e"), True, seen, allow_call)
        if k == "member":
            got = self.source(f, e.get("obj"), False, seen, allow_call)
            if got is not None:
                got.path += (prop_of(e),)
                got.optional = got.optional or bool(e.get("optional"))
            return got
        if k == "name":
            sym = e.get("sym")
            d = f.locals.definition(e)
            if d is None or sym in seen:
                return None
            got = self.source(f, d, awaited, seen + (sym,), allow_call)
            if got is not None:
                got.roots += (e.get("id", ""),)
            return got
        if k == "call":
            got = self.getter(f, e)
            if got is not None:
                got.awaited = awaited
                return got
            if allow_call:
                desc = f.pr.helper_term(e, awaited)
                if desc:
                    return _Source(tables.Getter(((),), is_async=False), desc, awaited=awaited, helper=True)
        return None

    def _written(self, f, got: _Source) -> bool:
        """May the value read at `got.path` have been put there by the function itself? Only through a
        variable it was read through, or a copy of one."""
        if not got.path or not got.roots:
            return False
        roots = set(got.roots)
        found = list(f._tree(f.top_fn))
        for n in found:
            if n.get("k") == "var" and n.get("name") and is_name(chain(unwrap_await(n.get("init"))[0])[0]) \
                    and chain(unwrap_await(n["init"])[0])[0].get("id") in roots:
                roots.add(n["name"])
        for n in found:
            k = n.get("k")
            if k in ("assign", "assignx"):
                t = n.get("target") or {}
                if t.get("k") == "member" and is_name(chain(t)[0]) and chain(t)[0].get("id") in roots:
                    return True
            elif k == "call" and is_name((n.get("callee") or {}).get("obj"), "Object"):
                args = n.get("args") or []
                if args and is_name(args[0]) and args[0].get("id") in roots:
                    return True
        return False

    def term(self, pr, e, awaited, seen, allow_call):
        """`Prover.term_info` for session values."""
        f = pr.f
        if e.get("k") == "bin" and e.get("op") in ("||", "??") and falsy_literal(e.get("r")) and allow_call:
            return pr.term_info(e.get("l"), False, seen)  # `user ?? null` is truthy only when `user` is
        if e.get("k") not in ("name", "member", "call"):
            return None
        base, _ = chain(e)
        if is_name(base) and base.get("id") not in f.scope.terms and self._kind_of_name(f, base) == "module":
            return False  # read once when the module loads, or imported: not this request's
        got = self.source(f, e, awaited, seen, allow_call)
        if got is None or None in got.path or any("guest" in p.lower() or "anonymous" in p.lower() for p in got.path):
            return None
        for path in got.getter.paths:
            if got.path[:len(path)] != path:
                continue
            if got.getter.is_async and not got.awaited:
                f.res.evidence.add(("note", f"{got.desc} is not awaited, and a promise is always truthy"))
                return None
            if self._written(f, got):
                return None
            depth = len(got.path) - len(path)
            return got.desc, depth, got.helper and depth == 0, got.path[-1] if got.path else None
        return None

    def strict_null(self, f, e) -> str | None:
        """What `e === null` being false proves."""
        base, _ = chain(e)
        rec = f.locals.by_sym.get(base.get("sym") or "") if is_name(base) else None
        if rec is not None and rec[2] is None:
            return None
        got = self.source(f, e, allow_call=False)
        if got is None or got.optional or got.path not in got.getter.nulls or self._written(f, got) \
                or (got.getter.is_async and not got.awaited):
            return None
        return got.desc

    def verification(self, f, call, awaited) -> str | None:
        found = origins(self.model, f.rel, call.get("callee") or {}, f.scope.fn)
        if awaited and found and all(o.kind == "npm" and _in(tables.SELF_DENYING, o.key) for o in found) \
                and not any(_replaced(self.model, o.key, {"protect"}, None) for o in found):
            f.res.evidence.add(("getter", ""))
            return f"await {text(call.get('callee'))}()"
        return None

    def ends(self, f, e) -> bool:
        call, _ = unwrap_await(e)
        if not isinstance(call, dict) or call.get("k") != "call":
            return False
        found = origins(self.model, f.rel, call.get("callee") or {}, f.scope.fn)
        return bool(found) and all(o.kind == "npm" and _in(tables.TERMINATORS, o.key) for o in found)

    # -- completions ---------------------------------------------------------------------------

    def completion(self, f, e, p) -> bool:
        """True when the completion was dealt with here."""
        if f.depth:
            call, awaited = unwrap_await(e)
            if not p and not awaited and isinstance(call, dict) and call.get("k") == "call":
                got = self.source(f, call, True)
                if got is not None and () in got.getter.paths and got.getter.is_async:
                    f.res.completes = f.res.term_completion = f.res.returns_promise = True
                    return True
            return False
        line = (e or {}).get("line") or f.top_fn.end_line
        if p:
            f.res.proofs.append(p)
            f.res.sink_lines.append(line)
        elif self.mode == "middleware":
            if self._passes(f, e):
                f.res.unproven.append((line, f"the request is passed on at line {line} without proof of a session"))
            elif e.get("k") == "cond":  # a branch that passes on does so only with the session
                proof = f.pr.imp(e.get("test"), True) or f.pr.imp(e.get("test"), False)
                if proof:
                    self._proven(f, e, proof)
        return False

    def _passes(self, f, e, depth=0) -> bool:
        """May the unproven completion `e` pass the request on?"""
        if isinstance(e, dict) and e.get("k") == "cond" and depth < 4:
            return any(not f.pr.imp(e.get("test"), want) and self._passes(f, e.get(side), depth + 1)
                       for side, want in (("then", True), ("else", False)))
        return not self._denies(f, e)

    def _sign_in(self, found) -> bool:
        return bool(found) and all(o.kind == "prop" and o.base is not None and any(
            o.key == m and _in({s}, o.base.key) for s, m in tables.SIGN_IN_REDIRECTS) for o in found)

    def _denies(self, f, e, depth=0) -> bool:
        if not isinstance(e, dict) or depth > 4:
            return False
        k = e.get("k")
        if k == "await":
            return self._denies(f, e.get("e"), depth + 1)
        if k == "name":
            d = f.locals.definition(e)
            return d is not None and self._denies(f, d, depth + 1)
        if k not in ("call", "new"):
            return False
        callee, args = e.get("callee") or {}, e.get("args") or []
        if self.ends(f, e) or self._sign_in(origins(self.model, f.rel, callee, f.scope.fn)):
            return True
        if not self._response(f, callee):
            return False
        if k == "call" and prop_of(callee) == "redirect":
            return True
        if k == "call" and prop_of(callee) != "json":
            return False
        opts = args[1] if len(args) == 2 else {}
        status = None
        for pr in opts.get("props") or []:
            if pr.get("spread") or pr.get("key") is None:
                status = None
            elif pr["key"] == "status":
                status = pr.get("value")
        return bool(status) and status.get("k") == "num" and status.get("v") in (401, 403)

    def _response(self, f, callee) -> bool:
        """Is this `Response` or `NextResponse` or a member of one?"""
        base, _ = chain(callee)
        if is_name(base, "Response") and self._kind_of_name(f, base) == "global":
            return True
        found = origins(self.model, f.rel, callee, f.scope.fn)
        return bool(found) and all(o.kind == "npm" and (o.key == tables.NEXT_RESPONSE
                                                        or o.key.startswith(tables.NEXT_RESPONSE + "."))
                                   for o in found)

    # -- names and values ------------------------------------------------------------------------

    def _declared(self, f) -> set:
        cache = self.model.cache.setdefault("jsguard_declared", {})
        key = (f.rel, f.top_fn.id)
        if key not in cache:
            out = _param_names(f.top_fn) | declared_names(f.top_fn.body)
            for n in f._tree(f.top_fn):
                g = f.file.function(n.get("ref")) if n.get("k") == "func" else None
                if g is not None:
                    out |= _param_names(g) | declared_names(g.body)
            cache[key] = out
        return cache[key]

    def _module_names(self, f) -> set:
        cache = self.model.cache.setdefault("jsguard_module", {})
        if f.rel not in cache:
            out = {n.get("local") for imp in f.file.imports for n in imp.names}
            for g in f.file.functions:
                out |= declared_names(g.body) | {g.name}
            cache[f.rel] = out | {c.name for c in f.file.classes}
        return cache[f.rel]

    def _kind_of_name(self, f, e) -> str:
        """local | module | global"""
        ident = e.get("id")
        if ident in self._declared(f):
            return "local"
        if ident in self._module_names(f) or str(e.get("sym") or "").startswith("npm:"):
            return "module"
        return "global"

    def _constant(self, f, e) -> bool:
        """A module value that is a literal in the code and is never changed."""
        got = resolve_value(self.model, f.rel, e, f.scope.fn, deep=True)
        if got is None:
            return False
        value, rel, _ = got
        k = value.get("k")
        if k in ("str", "num", "bool", "null") or k == "tpl" and not value.get("tag") \
                and all(isinstance(p, str) for p in value.get("parts") or []):
            return True
        if k not in ("obj", "arr") or rel != f.rel or not _literal(value) \
                or any(x.sym == e.get("sym") or x.local == e.get("id") for x in f.file.exports):
            return False
        for g, n, anc in objuse.refs(self.model, rel).get(e.get("id"), []):
            if objuse._writes(anc, n):
                return False
            cur, i = n, len(anc) - 1
            while i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
                cur, i = anc[i], i - 1
            parent = anc[i] if i >= 0 else {}
            if parent.get("k") == "call" and parent.get("callee") is cur:
                return False
            if parent.get("k") == "unary" and parent.get("op") in ("delete", "++", "--"):
                return False
            if cur is n and not (parent.get("k") in (None, "return", "spread")  # else it may be aliased
                                 or parent.get("k") == "call" and self._response(f, parent.get("callee") or {})):
                return False
        return True

    def _kind(self, f, e, seen=()) -> str | None:
        """What a method may be called on: "request", "response", "holder", "data", "global:<name>",
        "zod", "next"; None for anything else (a client, a database, an unknown value)."""
        if not isinstance(e, dict) or len(seen) > 30:
            return None
        k = e.get("k")
        if k in ("str", "num", "bool", "null", "tpl", "regex", "bin", "unary"):
            return None if k == "tpl" and e.get("tag") else "data"
        if k in ("arr", "obj", "spread"):
            held = e.get("items") or [] if k == "arr" else [e.get("e")] if k == "spread" \
                else [p.get("value") for p in e.get("props") or []]
            return "data" if all(self._kind(f, v, seen) is not None for v in held) else None
        if k == "await":
            return self._kind(f, e.get("e"), seen)
        if k == "cond":
            a, b = self._kind(f, e.get("then"), seen), self._kind(f, e.get("else"), seen)
            return a if a == b else None
        if k == "name":
            return self._kind_name_value(f, e, seen)
        if k == "member":
            base = self._kind(f, e.get("obj"), seen)
            prop = prop_of(e)
            if base in ("request", "response"):
                return "holder" if prop in _HOLDERS else "data" if prop in _PAYLOAD else None
            if base == "holder":
                return "holder" if prop in _HOLDERS else "data"
            if base in ("zod", "next"):
                return base
            return "data" if base == "data" else None
        if k == "new":
            base = e.get("callee") or {}
            if is_name(base) and self._kind_of_name(f, base) == "global" and base.get("id") in _GLOBAL_NEW:
                return "data"
            return "holder" if self._response(f, base) else None
        if k == "call":
            return self._kind_call(f, e, seen)
        return None

    def _kind_name_value(self, f, e, seen) -> str | None:
        ident = e.get("id")
        where = self._kind_of_name(f, e)
        if where == "local":
            if ident in f.scope.req:
                return "request"
            if ident in f.scope.derived:
                return "data"
            if (f.rel, f.top_fn.id, ident) == self.response:
                return "response"
            got = f.locals.values(e)
            if got is None:
                if ident in _param_names(f.top_fn):
                    return self._kind_destructured(f, ident)
                return "data"  # a parameter of a callback, or a catch parameter
            vals, complete = got
            sym = e.get("sym")
            if not complete or not vals or sym in seen:
                return None
            # memoised: a chain of locals that each read the one before would otherwise double at every step
            memo = self.model.cache.setdefault("jsguard_kinds", {})
            key = (self.key, f.rel, f.top_fn.id, sym, f.scope.req, f.scope.derived)
            if key not in memo:
                memo[key] = None
                kinds = {self._kind(f, v, seen + (sym,)) for v in vals}
                memo[key] = kinds.pop() if len(kinds) == 1 else None
            return memo[key]
        if where == "global":
            return f"global:{ident}"
        found = origins(self.model, f.rel, e, f.scope.fn)
        if found and all(o.kind == "npm" and o.key.startswith("npm:zod#") for o in found):
            return "zod"
        if self._response(f, e):
            return "next"
        return "data" if self._constant(f, e) else None

    def _kind_destructured(self, f, ident) -> str | None:
        for i, p in enumerate(f.top_fn.params):
            for nm, path, _ in pattern_names(p.pattern):
                if nm.get("id") != ident:
                    continue
                if path and path[0] in ("params", "searchParams"):
                    return "data"
                return "request" if i == 0 and path in (("request",), ("req",)) else None
        return None  # a parameter nothing is known about

    def _kind_call(self, f, e, seen) -> str | None:
        if not self.harmless(f, e, seen):
            return None
        callee = e.get("callee") or {}
        found = origins(self.model, f.rel, callee, f.scope.fn)
        if found and all(o.kind == "npm" and _in(tables.HARMLESS, o.key) for o in found):
            return "holder"
        if self._response(f, callee):
            return "holder"
        if found and any(o.kind == "func" for o in found) or self._factory(found):
            return None
        if callee.get("k") == "member":
            base = self._kind(f, callee.get("obj"), seen)
            if base == "response":
                return base  # `res.status(401).end()`
            return "zod" if base == "zod" and prop_of(callee) not in _PARSERS else "data"
        return "data"

    def _factory(self, found) -> bool:
        return bool(found) and all(o.kind == "npm" and _in(tables.FACTORIES, o.key) for o in found)

    # -- harmless calls ---------------------------------------------------------------------------

    def harmless(self, f, e, seen=()) -> bool:
        """Does this `call` or `new` do nothing that needs a session? Its arguments are judged apart."""
        callee = e.get("callee") or {}
        base, _ = chain(callee)
        name = prop_of(callee) if callee.get("k") == "member" else callee.get("id")
        if name in self.sensitive or is_name(base) and base.get("id") in self.sensitive:
            return False
        found = origins(self.model, f.rel, callee, f.scope.fn)
        if e.get("k") == "new":
            if self._factory(found) or self._response(f, callee):
                return True
            if is_name(callee) and callee.get("id") in _GLOBAL_NEW and self._kind_of_name(f, callee) == "global":
                return True
            return bool(name) and name.endswith("Error")
        if self.lookup(f, e) or self._factory(found) or self._response(f, callee) or self._sign_in(found):
            return True
        if found and all(o.kind == "npm" and any(_in(t, o.key) for t in (
                tables.TERMINATORS, tables.HARMLESS, tables.SELF_DENYING, verifiers.TIMING_SAFE))
                         for o in found):
            return True
        if verifiers.spec_of(self.model, f.rel, f.scope.fn, e) is not None:
            return True
        if found and all(o.kind == "npm" and o.key.startswith("npm:zod#") for o in found):
            return True
        if found and all(o.kind == "func" for o in found):
            if is_name(callee) and self._kind_of_name(f, callee) == "local":
                return all(self._kind(f, a, seen) is not None for a in e.get("args") or [])
            runs = f.helper_runs(e)
            return bool(runs) and all(not res.unproven for _, res in runs)
        if callee.get("k") == "name":
            return self._kind_of_name(f, callee) == "global" and name in _GLOBAL_CALLS
        if callee.get("k") != "member":
            return False
        if name in _PARSERS:
            return not any(a.get("k") == "func" for a in e.get("args") or [])
        kind = self._kind(f, callee.get("obj"), seen)
        if kind is None:
            return False
        if kind in ("zod", "next"):
            return True
        if kind.startswith("global:"):
            allowed = _GLOBAL_METHODS.get(kind[7:], set())
            return allowed is None or name in allowed
        allowed = {"request": _REQUEST_METHODS, "response": _RESPONSE_METHODS, "holder": _HOLDER_METHODS,
                   "data": _DATA_METHODS}[kind]
        return name in allowed

    # -- sinks ------------------------------------------------------------------------------------

    def _sink(self, f, e, what: str) -> None:
        line = e.get("line", 0)
        f.res.sink_lines.append(line)
        f.res.unproven.append((line, f"{what} at line {line} can be reached without proof of a session"))

    def visit(self, f, e, p) -> bool:
        """Called for every expression with the state in force; True when it was dealt with here."""
        if self.mode != "handler":
            return False
        k = e.get("k")
        if p:  # count the sensitive work that the proof covers
            if k in ("call", "new") and not self.harmless(f, e) or k == "jsx" and e["items"][0].get("k") != "str":
                self._proven(f, e, p)
            return False
        if k in ("call", "new"):
            self._visit_call(f, e, p)
            return True
        if k == "tpl" and e.get("tag"):
            self._sink(f, e, "a tagged template")
            return True
        if k == "jsx" and (e.get("items") or [{}])[0].get("k") != "str":
            self._sink(f, e, f"the component <{text(e['items'][0])}>")
            return True
        if k == "name":
            where = self._kind_of_name(f, e)
            if where == "global" and e.get("id") not in _GLOBAL_VALUES \
                    or where == "module" and not (self._constant(f, e) or self._response(f, e)):
                self._sink(f, e, f"the value {e.get('id')}")
            return True
        if k == "member" and _public_env(e):
            return True
        if k == "bin" and e.get("op") == "instanceof":
            f.ev(e.get("l"), p)
            return True
        if k == "bin" and e.get("op") in ("==", "===", "!=", "!=="):
            for side in (e.get("l"), e.get("r")):
                if not _env(side):
                    f.ev(side, p)
            return True
        if k == "unary" and e.get("op") == "delete":
            self.write(f, e.get("e"), p, e.get("line", 0))
        return False

    def _proven(self, f, e, p) -> None:
        f.res.proofs.append(p)
        f.res.sink_lines.append(e.get("line", 0))

    def _visit_call(self, f, e, p) -> None:
        if not self.harmless(f, e):
            self._sink(f, e, f"{text(e.get('callee'))}()")
            return
        callee, args = e.get("callee") or {}, e.get("args") or []
        cur = callee
        while isinstance(cur, dict):  # calls inside the receiver, such as `(await cookies()).get(..)`
            k = cur.get("k")
            if k == "member":
                f.ev(cur.get("computed"), p)
                cur = cur.get("obj")
            elif k == "await":
                cur = cur.get("e")
            else:
                if k in ("call", "new", "func"):
                    f.ev(cur, p)
                break
        found = origins(self.model, f.rel, callee, f.scope.fn)
        if found and all(o.kind == "func" for o in found):
            # work that the function does behind its own guard is guarded work of this one
            for _, res in f.helper_runs(e) or []:
                if res.proofs:
                    self._proven(f, e, res.proofs[0])
        if self.lookup(f, e) or self._factory(found) or verifiers.spec_of(self.model, f.rel, f.scope.fn, e):
            # the options of a getter or a verifier are read by the library, not handed out
            for n in nodes(args):
                if n.get("k") in ("call", "new", "func"):
                    f.ev(n, p)
            return
        url = e.get("k") == "new" and is_name(callee, "URL")
        for a in args:
            if not (url and _env(a)):
                f.ev(a, p)

    def write(self, f, target, p, line) -> None:
        """An assignment or `delete`: writing anything but the function's own data is sensitive."""
        if p or self.mode != "handler" or not isinstance(target, dict):
            return
        if target.get("k") == "member":
            base, _ = chain(target)
            ok = is_name(base) and self._kind_of_name(f, base) == "local" \
                and self._kind(f, base) in ("request", "response", "holder", "data")
            if not ok:
                self._sink(f, {"line": line}, f"a write to {text(target)}")
            return
        for nm, _, _ in pattern_names(target):
            if self._kind_of_name(f, nm) != "local":
                self._sink(f, {"line": line}, f"a write to {nm.get('id')}")


def _env(e) -> bool:
    base, props = chain(e)
    return is_name(base, "process") and len(props) == 2 and props[0] == "env"


def _public_env(e) -> bool:
    return _env(e) and str(chain(e)[1][1]).startswith(("NEXT_PUBLIC_", "NODE_ENV"))


def _literal(e) -> bool:
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k in ("str", "num", "bool", "null"):
        return True
    if k == "arr":
        return all(_literal(i) for i in e.get("items") or [])
    if k == "obj":
        return all(not p.get("spread") and p.get("key") is not None and _literal(p.get("value"))
                   for p in e.get("props") or [])
    return False


# -- entry points -------------------------------------------------------------------------------

def _run(model, file: str, fn: FunctionIR, mode: str, sensitive: frozenset, request):
    params = fn.params
    if request is None:
        request = frozenset({params[0].name}) if params and params[0].name else frozenset()
    second = params[1].name if len(params) > 1 else None
    hooks = _Analysis(model, mode, sensitive, (file, fn.id, second))
    env = flow.Env(style="context", req=frozenset(request), res=frozenset(), guard=hooks)
    return hooks, flow.run(model, file, fn, sinks=frozenset(), env=env)


def only_harmless(model, file: str, fn: FunctionIR) -> bool:
    """No sensitive operation anywhere in `fn`."""
    with proving(model):
        if hidden_writes(model, file):
            return False
        try:
            hooks, res = _run(model, file, fn, "handler", frozenset(), None)
        except RecursionError:
            return False
        return not res.unproven and not any(n.get("k") == "jump" for n in flow.tree(model.ir[file], fn))


def analyze(model, file: str, fn: FunctionIR, *, mode: Literal["handler", "middleware"] = "handler",
            sensitive: frozenset[str] = frozenset(), request: frozenset[str] | None = None) -> Guard:
    """`request`: the parameter names that hold the request; the first parameter by default."""
    with proving(model):
        try:
            return _analyze(model, file, fn, mode, sensitive, request)
        except RecursionError:
            return Guard("unknown", "the code is nested too deeply to evaluate", fn.line, [file])


def _analyze(model, file, fn, mode, sensitive, request) -> Guard:
    if hidden_writes(model, file):
        return Guard("unknown", f"{file} is nested too deeply to read in full", fn.line, [file])
    f = model.ir[file]
    if any(n.get("k") == "jump" for n in flow.tree(f, fn)):
        return Guard("unknown", "a labelled break or continue can skip a check", fn.line, [file])
    hooks, res = _run(model, file, fn, mode, sensitive, request)
    files = list(dict.fromkeys(res.files + sorted(v for k, v in res.evidence if k == "file")))
    notes = sorted(v for k, v in res.evidence if k == "note")
    seen_getter = ("getter", "") in res.evidence
    mocked = _mocked(model, files)
    lines = [line for line, _ in res.unproven if line]
    if not res.unproven and res.proofs:
        if mocked:
            return Guard("unknown", f"{mocked} is mocked in a file the app loads", fn.line, files)
        why = ", ".join(dict.fromkeys(res.proofs))
        what = "every way of passing the request on" if mode == "middleware" else "every sensitive operation"
        return Guard("guarded", f"{what} requires {why}", min(res.sink_lines, default=fn.line), files)
    line = min(lines, default=fn.line)
    hint = seen_getter or res.proofs or res.refused or _auth_like(model, file, fn, request)
    if not hint:
        if _cookie_test(model, file, fn):
            return Guard("unknown", COOKIE_REASON, line, files)
        return Guard("none", "no session check was found", line, files)
    why = notes + sorted(res.refused)
    if not seen_getter and _cookie_test(model, file, fn):
        why.insert(0, COOKIE_REASON)
    elif mode == "middleware" and res.unproven and _depends_on_request(f, fn):
        why.insert(0, SOME_REQUESTS_REASON)
    if res.unproven:
        why.append(res.unproven[0][1])
    return Guard("unknown", "; ".join(why) or "a session check was seen that proves nothing", line, files)


def _auth_like(model, file, fn, request) -> bool:
    """A call with an auth-like name, or one that cannot be resolved and receives the request."""
    f = model.ir[file]
    names = set(request or ()) | ({fn.params[0].name} if fn.params and fn.params[0].name else set())
    scopes = [fn] + [g for g in (f.function(n.get("ref")) for n in flow.tree(f, fn) if n.get("k") == "func") if g]
    for g in scopes:
        for c in iter_calls(g):
            callee = c.get("callee") or {}
            if any(n.get("k") in ("name", "member") and AUTH_NAME_HINT.search(str(n.get("id") or prop_of(n) or ""))
                   for n in nodes(callee)):
                return True
            base, _ = chain(callee)
            if is_name(base) and base.get("id") in names:
                continue
            if any(n.get("k") == "name" and n.get("id") in names or n.get("k") == "member"
                   and prop_of(n) in ("headers", "cookies") for n in nodes(c.get("args") or [])) \
                    and any(o.kind in ("unknown", "param") for o in origins(model, file, callee, g)):
                return True
    return False


def _tests(f, fn):
    """The conditions of `fn`, with the values of the locals they read."""
    values = {}
    for n in flow.tree(f, fn):
        if n.get("k") == "var" and n.get("init") is not None:
            for name in [n.get("name")] + [nm.get("id") for nm, _, _ in pattern_names(n.get("pattern"))]:
                values[name] = n["init"]
    for n in flow.tree(f, fn):
        k = n.get("k")
        test = n.get("cond") if k == "if" else n.get("test") if k == "cond" else n.get("e") if k == "switch" else None
        todo, seen = [test], set()
        while todo:
            for x in nodes(todo.pop()):
                if x.get("k") == "name" and x.get("id") in values and x["id"] not in seen:
                    seen.add(x["id"])
                    todo.append(values[x["id"]])
                yield x


def _cookie_test(model, file, fn) -> bool:
    return any(x.get("k") == "member" and prop_of(x) == "cookies"
               or x.get("k") == "call" and is_name(x.get("callee"), "cookies") for x in _tests(model.ir[file], fn))


def _depends_on_request(f, fn) -> bool:
    return any(x.get("k") == "member" and prop_of(x) in ("nextUrl", "pathname", "url", "method", "headers")
               for x in _tests(f, fn))
