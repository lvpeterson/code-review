"""Is the work a handler (or a middleware) does reached only with a session?

The path analysis is flow.py; this module only says what matters on a path and what proves one:

* handler mode: every SENSITIVE operation must be reached proven. Anything is sensitive unless it is
  known to be harmless: reading the request, a few globals, validation, building a response from such
  values, a session getter, or a first-party function that does only such things.
* middleware mode: every way of PASSING the request on must be reached proven: any completion that is
  not shown to be a redirect or a 401/403 response.
* a session value is what a library getter of session_tables.py returns, found by the getter's origin,
  never by a name, and only in the plain form of the call. It stops counting when the function changes
  it, or hands it to code the engine does not follow before the check.
* the client's address (`req.ip`, `req.socket.remoteAddress`) is a string, unless the app writes those
  members. A helper may copy the request's headers, and a schema may be handed to a helper that only
  parses with it.
* everything is evaluated: a value is "data" only after each of its parts was judged. Names are resolved
  by their declaration, never by spelling. A list or an object is data only when all it holds is, and
  `||`, `??`, `&&` and `?:` only when each value they can give is.
* a session value read from a name of the module is not this request's.
* the request, its headers or a cookie store handed to a function that may write to it: what a getter
  reads afterwards proves nothing.
* a schema's `parse` is harmless only when all of its declaration can be read, every function in it
  is as harmless as the handler's own code, and nothing changes what it is made of.

Limits, all of which give `unknown` or `none`, never `guarded`:
* `const [session] = await Promise.all([auth(), ..])`;
* `getServerSession()` without arguments;
* work before the check, such as `await dbConnect()`;
* middleware that returns a first-party `updateSession(request)`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from checks.jsengine import flow, objuse, session_tables as tables, verifiers
from checks.jsengine.auth_tables import AUTH_NAME_HINT, _variants
from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.common import unrun
from checks.jsengine.exprs import (chain, declared_names, falsy_literal, hidden_writes, is_name, is_null, nodes,
                                   default_values, pattern_names, prop_of, proving, text, unwrap_await)
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.localdefs import find_class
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
# other ways to run a zod schema; on other receivers these are ordinary names (`TextEncoder.encode`)
_SCHEMA_RUNNERS = {"spa", "decode", "encode", "decodeAsync", "encodeAsync", "safeDecode", "safeEncode",
                   "safeDecodeAsync", "safeEncodeAsync"}
_INDIRECT = {"call", "apply", "bind"}
_TYPE_ARGUMENTS = {"nativeEnum", "enum", "instanceof"}  # zod reads these arguments, it calls none of them
# globals whose result holds what they were given
_CONTAINERS = {"Object": {"values", "entries", "fromEntries", "freeze"}, "Array": {"from", "of"},
               "Promise": {"all", "allSettled", "resolve", "reject"}}
_CONTAINER_NEW = {"Set", "Map"}
_KEEPERS = {"concat", "push", "unshift", "splice", "reduce", "add", "set"}  # keep or pass on an argument
_STORE_WRITES = {"set", "append", "delete"}
_STORES = {"npm:next/headers#headers", "npm:next/headers#cookies"}
_PLANTED = "!planted"  # in `Env.client`: the caller set a cookie or header before the call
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
    "reduce", "find", "push", "encode", "add", "sort", "flatten", "format", "getTime", "toISOString", "localeCompare",
    "addIssue"}
_TOKEN_OPTIONS = {"req", "secret", "cookieName", "secureCookie", "salt"}
_SESSION_OPTIONS = {"headers", "query"}
_MOCKS = {"mock", "doMock", "unstable_mockModule", "setMock", "module"}
# plain reads and string methods: what may stand between the request and a credential
_CLIENT_METHODS = {"get", "header", "cookie", "json", "formData", "text", "split", "slice", "substring", "substr",
                   "trim", "trimStart", "trimEnd", "toString", "toLowerCase", "toUpperCase", "at", "replace"}
_CLIENT_WRAPPERS = {"String", "decodeURIComponent", "atob"}
_REQUEST_PARTS = _HOLDERS | _PAYLOAD | {"ip", "geo", "referrer", "mode", "redirect", "credentials"}
_MUTATORS = {"delete", "set", "add"}  # on a member of request data these may be a client's
_WRITERS = {"set", "append", "delete", "push", "unshift", "splice"}  # put something into their receiver
# methods that hand their receiver to nothing that could change it
_READ_METHODS = {"includes", "indexOf", "has", "get", "toString", "startsWith", "endsWith", "trim", "toLowerCase",
                 "toUpperCase", "split", "join", "slice", "match", "getTime", "toISOString", "localeCompare"}
_READING_GLOBALS = {"console": None, "JSON": {"stringify"}, "Object": {"keys", "values", "entries", "fromEntries"},
                    "Array": {"isArray"}, "Boolean": None, "String": None, "Number": None}
_HANDED = "!handed"  # in `Env.client`: the caller handed the request to a function that may write to it
_CREDENTIALS = {"headers", "cookies", "req", "request"}  # members that hold what a getter reads
_LOGICAL = {"||", "??", "&&"}  # the result is one of the operands
_ARITHMETIC = {"+", "-", "*", "/", "%", "**", "<<", ">>"}
_PLAIN_GLOBALS = _GLOBAL_VALUES | _GLOBAL_CALLS | _GLOBAL_NEW | {"Reflect", "Request", "fetch"}
_ARRAY_READS = _READ_METHODS | {"map", "filter", "some", "every", "find", "reduce", "concat", "entries", "keys",
                                "values", "flatMap", "forEach"}
_ADAPTERS = {"set", "setAll", "remove"}  # a cookie adapter in an object literal: the library calls these
# the address of the client: `req.ip` and `req.socket.remoteAddress`, strings the server read off the connection
_SOCKETS = {"socket", "connection"}
_ADDRESS_PARTS = _SOCKETS | {"ip", "remoteAddress"}
_REQUEST_NAMES = {"req", "request"}
_STRING_METHODS = {"toString", "split", "trim", "slice", "substring", "startsWith", "endsWith", "includes", "replace",
                   "replaceAll", "toLowerCase", "toUpperCase", "match", "indexOf", "concat", "localeCompare"}
# what may be called on a header name or value while it is copied: each gives a string or a test of one. A rest
# parameter cannot be told from a plain one, so none that would give back an element of a list
_COPY_STRING_METHODS = _STRING_METHODS - {"slice", "concat"} | {"join"}
_MERGES = {"assign", "defineProperties", "merge", "mergeWith", "extend", "defaults", "defaultsDeep"}
# the only libraries a helper may give a schema to
_SCHEMA_READERS = ("npm:@hookform/resolvers/zod#",)
_FILLS = {"set", "append", "push"}
_COPY_TARGETS = {"Headers", "Map"}
_NOTHING = (frozenset(), frozenset())  # no parameter is known to be the request or its headers
_SCHEMA_STEPS = 20_000  # parts of declarations read for one question; past it, nothing is known
_SCHEMA_DEPTH = 120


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


def _zod(found) -> bool:
    """Is every origin in `found` made by zod?"""
    for o in found:
        while o.base is not None:
            o = o.base
        if not o.key.startswith("npm:zod#"):
            return False
    return bool(found)


def _is_data(kind) -> bool:
    """A kind that may be put into a list or an object, or handed to a function of this one: not the
    request or response object, nothing unknown, and no global but the language's own."""
    if kind is None or kind in ("request", "response"):
        return False
    return not kind.startswith("global:") or kind[7:] in _GLOBAL_VALUES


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


def _holds_package(model, rel, obj, fn, pkg: str) -> bool:
    """Is `obj` a member of an object literal that holds the module `pkg` itself (`m.na` of
    `const m = { na: require(pkg) }`)?"""
    base, props = chain(obj)
    got = resolve_value(model, rel, base, fn) if props and is_name(base) else None
    value = got[0] if got else None
    for prop in props:
        entries = value.get("props") or [] if isinstance(value, dict) and value.get("k") == "obj" else []
        value = next((p.get("value") for p in entries if p.get("key") == prop), None)
    if not isinstance(value, dict):
        return False
    if value.get("k") == "name":
        return str(value.get("sym") or "").startswith(f"npm:{pkg}#")
    args = value.get("args") or []
    return value.get("k") == "call" and is_name(value.get("callee"), "require") and len(args) == 1 \
        and args[0].get("v") == pkg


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
        if obj.get("k") == "member" and _holds_package(model, rel, obj, fn, pkg):
            return True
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
        self._open: set = set()  # schema declarations being read
        self._cycles = self._steps = 0
        # nothing seen is kept here: a helper's result is cached, so it is recorded on the Result

    # -- getters ------------------------------------------------------------------------

    def lookup(self, f, call):
        """(getter, its symbol, its instance origin) for a call every origin of whose callee is a
        getter of the same shape, else None."""
        return self._getters(self.callees(f, call.get("callee") or {}))

    def _getters(self, found):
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

    def unwrap(self, found, depth=0) -> list:
        """`found` with `cache(fn)` from React replaced by the origins of `fn`."""
        out = []
        for o in found:
            args = (o.site or {}).get("args") or []
            if depth < 4 and o.kind == "call" and _in({tables.REACT_CACHE}, o.key) and len(args) == 1 \
                    and not _replaced(self.model, o.key, {"cache"}, None):
                file = self.model.ir[o.file]
                inner = origins(self.model, o.file, args[0], file.function(file.top))
                if inner:
                    out.extend(self.unwrap(inner, depth + 1))
                    continue
            out.append(o)
        return out

    def callees(self, f, callee) -> list:
        return self.unwrap(origins(self.model, f.rel, callee, f.scope.fn))

    def getter(self, f, call) -> _Source | None:
        """The session source of a getter call in its plain form, else None (with a note)."""
        hit = self.lookup(f, call)
        if hit is None:
            return self._wrapper(f, call)
        f.res.evidence.add(("getter", ""))
        got, key, instance, origin = hit
        if instance is not None:
            f.res.evidence.add(("file", instance.file))
        name = text(call.get("callee"))
        why = self._refused(f, call, key, origin, instance) or self._handed_why(f, call)
        if why:
            f.res.evidence.add(("note", f"{name}: {why}"))
            return None
        return _Source(got, f"{name}()")

    def _wrapper(self, f, call) -> _Source | None:
        """next-auth v5 `auth()` behind a first-party function that only returns it: `() => auth()`."""
        if call.get("args") or call.get("optional"):
            return None
        found = self.callees(f, call.get("callee") or {})
        if not found or any(o.kind != "func" for o in found):
            return None
        for o in found:
            file = self.model.ir.get(o.file)
            h = file.function(o.key) if file else None
            if h is None or h.params or h.generator or len(h.body) != 1 or h.body[0].get("k") != "return":
                return None
            inner, _ = unwrap_await(h.body[0].get("e"))
            if not isinstance(inner, dict) or inner.get("k") != "call" or inner.get("args") or inner.get("optional"):
                return None
            hit = self._getters(self.unwrap(origins(self.model, o.file, inner.get("callee") or {}, h)))
            if hit is None:
                return None
            got, key, instance, origin = hit
            if got != tables.METHOD_GETTERS[("npm:next-auth#default", "auth")] or instance is None \
                    or self._refused(f, inner, key, origin, instance):
                return None
            f.res.evidence.update({("getter", ""), ("file", o.file), ("file", instance.file)})
        why = self._handed_why(f, call)
        if why:
            f.res.evidence.add(("note", f"{text(call.get('callee'))}: {why}"))
            return None
        return _Source(got, f"{text(call.get('callee'))}()")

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
        if method == "getSession":  # auth0 v4
            if not args or len(args) == 1 and self._from_request(f, args[0]):
                return None
            return "only getSession() and getSession(req) are read"
        if method in ("auth.getUser", "auth.getClaims"):
            if _facts(self.model)["anonymous"]:
                return "the project signs users in anonymously"
            if not args:
                return None
            if method == "auth.getClaims":
                return "only getClaims() is read"
        if len(args) != 1:
            return "it is called with arguments that are not read"
        if self._planted(f, call):
            return "a cookie or header is set before it, so what it is given may be the code's own"
        return None if self.from_client(f, args[0]) else "the token or session id does not come from the request"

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
        written = "the project assigns the environment variable that holds the secret"
        if secret is None:
            return written if self._env_written({"NEXTAUTH_SECRET", "AUTH_SECRET"}) else None
        # the library answers null, or throws, when the variable is not set
        got = resolve_value(self.model, f.rel, secret, f.scope.fn) if secret.get("k") == "name" else None
        value = got[0] if got else secret
        if _env(value) and not _public_env(value):
            return written if self._env_written({chain(value)[1][1]}) else None
        return "the secret is not read from an environment variable alone"

    def _env_written(self, names: set) -> bool:
        for rel, fn, obj, prop in _facts(self.model)["writes"]:
            if is_name(obj):  # `const env = process.env`
                got = resolve_value(self.model, rel, obj, fn)
                obj = got[0] if got else obj
            base, props = chain(obj)
            if not is_name(base, "process"):
                continue
            if props == ("env",) and (prop is None or prop in names) or not props and prop == "env":
                return True
        return False

    def _planted(self, f, call) -> bool:
        """Is a cookie or a header of `next/headers` set, in the code that may have run before `call`?"""
        if _PLANTED in f.env.client:
            return True
        cache = self.model.cache.setdefault("jsguard_stored", {})
        key = (f.rel, f.top_fn.id)
        if key not in cache:
            events = self._events(f)
            later = set()  # functions kept in an object: the library calls those, such as `setAll`
            for n, _ in events:
                if n.get("k") == "obj":
                    for pr in n.get("props") or []:
                        value = pr.get("value") or {}
                        h = f.file.function(value.get("ref")) if value.get("k") == "func" else None
                        if h is not None:
                            later.update(id(x) for x in nodes(h.body))
            cache[key] = [(i, anytime, n) for i, (n, anytime) in enumerate(events)
                          if n.get("k") == "call" and id(n) not in later]
        stop = next((i for i, (n, _) in enumerate(self._events(f)) if n is call), None)
        return any((anytime or stop is None or i < stop) and self._may_store(f.rel, f.scope.fn, n)
                   for i, anytime, n in cache[key])

    def _may_store(self, rel, fn, call) -> bool:
        """`_stores`, worked out once for each call."""
        cache = self.model.cache.setdefault("jsguard_stores", {})
        # what resolves while proving is less than what resolves while reading routes
        key = (rel, fn.id, id(call), bool(self.model.cache.get("js_proving")), hidden_writes(self.model))
        if key not in cache:
            # the call is kept too, so that its id is never that of another one
            cache[key] = call, self._stores(rel, fn, call, set())
        return cache[key][1]

    def _stores(self, rel, fn, call, seen) -> bool:
        """Does `call` set a cookie or a header, itself or in a first-party function it runs?"""
        callee = call.get("callee") or {}
        if callee.get("k") == "member" and prop_of(callee) in _STORE_WRITES:
            for o in origins(self.model, rel, callee.get("obj"), fn):
                while o.base is not None:
                    o = o.base
                if _in(_STORES, o.key):
                    return True
        for o in self.unwrap(origins(self.model, rel, callee, fn)):
            file = self.model.ir.get(o.file) if o.kind == "func" else None
            h = file.function(o.key) if file else None
            if h is None or (o.file, h.id) in seen:
                continue
            seen.add((o.file, h.id))
            todo = [h]
            while todo:
                for n in iter_calls(todo.pop()):
                    if n.get("k") != "call":
                        continue
                    if self._stores(o.file, h, n, seen):
                        return True
                    todo.extend(x for x in (file.function(a.get("ref")) for a in n.get("args") or []
                                            if a.get("k") == "func") if x is not None)
        return False

    def _handed_why(self, f, call) -> str | None:
        if self._handed(f, call):
            return "the request or a cookie store is handed, before it, to code that may set the credential"
        return None

    def _handed(self, f, call) -> bool:
        """Is the request, its headers or a cookie store handed to a function that may write to it, or
        is a write method taken from one, in the code that may have run before `call`?"""
        if _HANDED in f.env.client:
            return True
        names = frozenset(f.scope.req | (f.env.derived if f.depth else frozenset()))
        requests = frozenset(f.scope.req)
        cache = self.model.cache.setdefault("jsguard_handed", {})
        key = (f.rel, f.top_fn.id, names, requests)
        events = self._events(f)
        if key not in cache:
            held = self._held(f.rel, f.top_fn, [n for n, _ in events], names)
            seen: set = set()
            logged = _logged([n for n, _ in events])
            roles = (requests - f.lost(f.top_fn.id, f.top_fn.body), frozenset())
            cache[key] = [(i, anytime) for i, (n, anytime) in enumerate(events)
                          if self._takes_writer(f.rel, f.top_fn, n, names, held)
                          or n.get("k") in ("call", "new")
                          and self._may_write(f.rel, f.top_fn, n, names, held, seen, roles, logged)]
        if not cache[key]:
            return False
        stop = next((i for i, (n, _) in enumerate(events) if n is call), None)
        return any(anytime or stop is None or i < stop for i, anytime in cache[key])

    def _holds(self, rel, fn, v, names, held, copied=frozenset(), depth=0) -> bool:
        """Is `v`, or does it contain, the request, its headers or a cookie store? `copied`: the nodes
        that stand for headers whose entries are only copied there."""
        if not isinstance(v, dict) or id(v) in copied:
            return False
        if depth > 30:
            return True

        def holds(x):
            return self._holds(rel, fn, x, names, held, copied, depth + 1)

        k = v.get("k")
        if k == "name":
            return v.get("id") in names or _key(v) in held
        if k == "member":
            return (prop_of(v) is None or prop_of(v) in _CREDENTIALS) and holds(v.get("obj"))
        if k in ("await", "spread"):
            return holds(v.get("e"))
        if k == "assignx":
            return holds(v.get("value"))
        if k == "cond":
            return holds(v.get("then")) or holds(v.get("else"))
        if k == "bin":
            return v.get("op") in _LOGICAL and (holds(v.get("l")) or holds(v.get("r")))
        if k == "obj":
            return any(holds(p.get("value")) for p in v.get("props") or [])
        if k in ("arr", "seq"):
            return any(map(holds, v.get("items") or []))
        if k == "call":
            found = origins(self.model, rel, v.get("callee") or {}, fn)
            return bool(found) and all(o.kind == "npm" and _in(_STORES, o.key) for o in found)
        return False

    def _held(self, rel, fn, body, names, copied=frozenset()) -> set:
        """The variables of the nodes `body` that hold the request, its headers or a cookie store."""
        held: set = set()
        size = None
        while size != len(held):
            size = len(held)
            for n in body:
                k = n.get("k")
                if k == "var" and self._holds(rel, fn, n.get("init"), names, held, copied):
                    if n.get("name"):
                        held.add(n.get("sym") or n["name"])
                    held.update(_key(nm) for nm, path, _ in pattern_names(n.get("pattern"))
                                if all(p is None or p in _CREDENTIALS for p in path))
                elif k in ("assign", "assignx") and self._holds(rel, fn, n.get("value"), names, held, copied):
                    target = n.get("target") or {}
                    if target.get("k") == "member":  # kept inside another object
                        base, _ = chain(target)
                        if is_name(base):
                            held.add(_key(base))
                    else:
                        held.update(_key(nm) for nm, _, _ in pattern_names(target))
        return held

    def _takes_writer(self, rel, fn, n, names, held) -> bool:
        """`const { set } = await cookies()`"""
        k = n.get("k")
        pattern, value = (n.get("pattern"), n.get("init")) if k == "var" else \
            (n.get("target"), n.get("value")) if k in ("assign", "assignx") else (None, None)
        return bool(pattern) and any(path and path[-1] in _STORE_WRITES for _, path, _ in pattern_names(pattern)) \
            and self._holds(rel, fn, value, names, held)

    def _may_write(self, rel, fn, call, names, held, seen, roles=_NOTHING, logged=frozenset()) -> bool:
        """Is what `call` is given of the request written by it, or may it be? `roles`: the names in `fn`
        that are the request itself and its headers; `logged`: the calls whose result goes nowhere."""
        args = call.get("args") or []
        given = [i for i, a in enumerate(args) if self._holds(rel, fn, a, names, held)]
        if not given:
            return False
        callee = call.get("callee") or {}
        base, _ = chain(callee)
        if is_name(base) and not base.get("sym") and base.get("id") in _PLAIN_GLOBALS:
            return base["id"] in ("Object", "Reflect") and 0 in given \
                and prop_of(callee) in ("assign", "defineProperty", "defineProperties", "set", "deleteProperty")
        found = self.unwrap(origins(self.model, rel, callee, fn))
        if found and all(map(_library, found)):
            return False
        if not found or any(o.kind != "func" for o in found):
            return True
        spread = any(a.get("k") == "spread" for a in args)
        for o in found:
            file = self.model.ir.get(o.file)
            h = file.function(o.key) if file else None
            if h is None:
                return True
            params = set()
            for i, q in enumerate(h.params):
                if not (spread or i in given):
                    continue
                if q.name:
                    params.add(q.name)
                for nm, path, _ in pattern_names(q.pattern):
                    if path and path[-1] in _STORE_WRITES:
                        return True
                    if all(p is None or p in _CREDENTIALS for p in path):
                        params.add(nm.get("id"))
            requests, heads = set(), set()
            for q, a in zip(h.params, [] if spread else args):
                if q.name and is_name(a) and a.get("id") in roles[0]:
                    requests.add(q.name)
                elif q.name and _headers_of(a, roles):
                    heads.add(q.name)
            inner = (frozenset(requests), frozenset(heads))
            dropped = id(call) in logged
            key = (o.file, h.id, frozenset(params), inner, dropped)
            if key not in seen:
                seen.add(key)
                if self._writes_given(o.file, file, h, frozenset(params), seen, inner, dropped):
                    seen.discard(key)
                    return True
        return False

    def _copied(self, rel, file, h, body, roles, dropped) -> tuple:
        """(nodes, parameters) of `h` through which it only copies the request's headers: the nodes that
        read the headers as entries, and the names and values a `forEach` of the headers gives. Empty when
        the headers or a copy of them go anywhere else: a copy may be filled, logged, and returned only
        when the caller does no more than log it (`dropped`)."""
        none = (frozenset(), {})
        functions, todo = {}, [h]
        while todo:
            g = todo.pop()
            if g.id in functions:
                continue
            functions[g.id] = g
            todo.extend(x for x in (file.function(n.get("ref")) for n in nodes(g.body) if n.get("k") == "func")
                        if x is not None)
        if "headers" in self._request_written():
            return none
        inside = [n for g in functions.values() for n in nodes(g.body)]
        assigned = set()
        for n in inside:
            if n.get("k") in ("assign", "assignx"):
                assigned.update(t.get("id") for t in _targets(n.get("target")) if is_name(t))
        roles = (roles[0] - assigned, roles[1] - assigned)
        copied: set = set()
        callbacks: dict = {}  # function id -> its (name, value) parameters
        strings: set = set()
        bindings: set = set()  # the names a loop declares
        sources: list = []  # literals that spread the headers
        for n in inside:
            k = n.get("k")
            callee, args = n.get("callee") or {}, n.get("args") or []
            if k == "call" and prop_of(callee) == "forEach" and _headers_of(callee.get("obj"), roles) \
                    and len(args) == 1 and args[0].get("k") == "func":
                g = functions.get(args[0].get("ref"))
                if g is None or any(q.pattern is not None for q in g.params):
                    return none
                callbacks[g.id] = {q.name for q in g.params[:2] if q.name}
                strings |= callbacks[g.id]
            elif k == "var" and n.get("pattern") and _headers_of(n.get("init"), roles):
                copied.add(id(n["init"]))  # `for (const [name, value] of r.headers)`
                for nm, _, _ in pattern_names(n["pattern"]):
                    strings.add(nm.get("id"))
                    bindings.add(id(nm))
            elif k in ("obj", "arr"):
                parts = [p.get("value") for p in n.get("props") or [] if p.get("spread")] if k == "obj" \
                    else [x.get("e") for x in n.get("items") or [] if x.get("k") == "spread"]
                if any(_headers_of(x, roles) for x in parts):
                    if len(parts) != 1 or len(n.get("props" if k == "obj" else "items")) != 1:
                        return none
                    sources.append(n)
                    copied.update(map(id, parts))
        if not (callbacks or sources or strings):
            return none
        if any(is_name(n, "arguments") for n in inside):
            return none
        # the copies: variables of the helper that begin empty or as a spread of the headers
        copies = set()
        for n in inside:
            init = n.get("init") if n.get("k") == "var" and n.get("name") else None
            if not isinstance(init, dict):
                continue
            k = init.get("k")
            if any(init is x for x in sources) \
                    or k == "obj" and not init.get("props") or k == "arr" and not init.get("items") \
                    or k == "new" and not init.get("args") and is_name(init.get("callee")) \
                    and init["callee"].get("id") in _COPY_TARGETS and not init["callee"].get("sym"):
                copies.add(n["name"])
        # every use of a copy, a name or a value must be one of these
        allowed: set = bindings
        returned = []

        def take(x, wanted):
            """Mark the names of `wanted` that `x` reads as used in an allowed place."""
            if not isinstance(x, dict):
                return
            k = x.get("k")
            if k == "name":
                if x.get("id") in wanted:
                    allowed.add(id(x))
            elif k == "bin":
                take(x.get("l"), wanted)
                take(x.get("r"), wanted)
            elif k == "unary" and x.get("op") in ("!", "typeof"):
                take(x.get("e"), wanted)
            elif k == "tpl" and not x.get("tag"):
                for p in x.get("parts") or []:
                    take(p, wanted)
            elif k == "arr":
                for item in x.get("items") or []:
                    take(item, wanted)
            elif k == "call" and prop_of(x.get("callee")) in _COPY_STRING_METHODS:
                take((x.get("callee") or {}).get("obj"), strings)
                for a in x.get("args") or []:
                    take(a, strings)

        both = strings | copies
        logged = _logged(inside)
        for n in inside:
            k = n.get("k")
            callee, args = n.get("callee") or {}, n.get("args") or []
            if k == "assign":
                t = n.get("target") or {}
                if t.get("k") == "member" and t.get("computed") is not None and is_name(t.get("obj")) \
                        and t["obj"].get("id") in copies:
                    allowed.add(id(t["obj"]))
                    take(t["computed"], strings)
                    take(n.get("value"), strings)
            elif k == "call" and callee.get("k") == "member":
                owner = callee.get("obj") or {}
                if is_name(owner) and owner.get("id") in copies and prop_of(callee) in _FILLS:
                    allowed.add(id(owner))
                    for a in args:
                        take(a, strings)
                elif _logs(callee) and (is_name(callee.get("obj"), "console") or id(n) in logged):
                    for a in args:
                        take(a, both)
                        for x in sources:
                            if a is x:
                                allowed.add(id(x))
                elif prop_of(callee) in _COPY_STRING_METHODS:
                    take(n, strings)
            elif k == "call" and is_name(callee, "String"):
                for a in args:
                    take(a, strings)
            elif k == "if":
                take(n.get("cond"), both)
            elif k == "var" and n.get("name") in copies:
                allowed.update(id(x) for x in sources if n.get("init") is x)
            elif k == "return" and isinstance(n.get("e"), dict):
                e = n["e"]
                if any(e is x for x in sources) or is_name(e) and e.get("id") in copies:
                    returned.append(e)
                    allowed.add(id(e))
        if returned and not dropped:
            return none
        if any(n.get("k") == "name" and n.get("id") in both and id(n) not in allowed for n in inside) \
                or any(id(x) not in allowed for x in sources):
            return none
        return frozenset(copied), callbacks

    def _writes_given(self, rel, file, h, names, seen, roles=_NOTHING, dropped=False) -> bool:
        """Does the function `h` do more than read what its parameters `names` hold?"""
        adapters, body, todo = set(), [], [h]
        done = {h.id}
        while todo:
            for n in nodes(todo.pop().body):
                body.append(n)
                if n.get("k") == "obj":
                    adapters.update((p.get("value") or {}).get("ref") for p in n.get("props") or []
                                    if p.get("key") in _ADAPTERS)
                g = file.function(n.get("ref")) if n.get("k") == "func" and n.get("ref") not in adapters else None
                if g is not None and g.id not in done:
                    done.add(g.id)
                    todo.append(g)
        copied, callbacks = self._copied(rel, file, h, body, roles, dropped)
        held = self._held(rel, h, body, names, copied)

        def holds(x):
            return self._holds(rel, h, x, names, held, copied)

        # the parameters of a callback that a method of a held value is given hold it too
        for n in body:
            callee = n.get("callee") or {}
            if n.get("k") == "call" and callee.get("k") == "member" and holds(callee.get("obj")):
                for a in n.get("args") or []:
                    g = file.function(a.get("ref")) if a.get("k") == "func" else None
                    if g is not None:
                        names = names | (_param_names(g) - callbacks.get(g.id, set()))
        held = self._held(rel, h, body, names, copied)

        def rooted(t):
            if not isinstance(t, dict) or t.get("k") != "member":
                return False
            base, _ = chain(t)
            return is_name(base) and holds(base)

        logged = _logged(body)
        for n in body:
            k = n.get("k")
            if self._takes_writer(rel, h, n, names, held):
                return True
            if k == "member" and prop_of(n) in _STORE_WRITES and holds(n.get("obj")):
                return True
            if k in ("assign", "assignx"):
                if any(map(rooted, _targets(n.get("target")))):
                    return True
            elif k == "unary" and n.get("op") in ("delete", "++", "--") and rooted(n.get("e")):
                return True
            elif k == "return" and holds(n.get("e")):
                return True  # the caller has it under a name of its own
            elif k == "tpl" and n.get("tag") and any(map(holds, n.get("parts") or [])):
                return True
            elif k in ("call", "new"):
                callee = n.get("callee") or {}
                if callee.get("k") == "member" and holds(callee.get("obj")) \
                        and prop_of(callee) not in _REQUEST_METHODS | _ARRAY_READS:
                    return True
                if self._may_write(rel, h, n, names, held, seen, roles, logged):
                    return True
        return False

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

    def client_params(self, f, h, call) -> frozenset:
        """The parameters of the helper `h` that receive only what the client sent."""
        out = {_HANDED} if self._handed(f, call) else set()
        if self._planted(f, call):
            return frozenset(out | {_PLANTED})
        for q, a in zip(h.params, call.get("args") or []):
            if a.get("k") == "spread":
                break
            if q.name and self.from_client(f, a):
                out.add(q.name)
        return frozenset(out)

    def from_client(self, f, e) -> bool:
        """Is `e` shown to be what the client sent: the request, `cookies()` or `headers()` through
        reads and plain string methods? A variable must hold nothing else."""
        if not isinstance(e, dict):
            return False
        if e.get("k") != "name":
            return self._from_client(f, e)
        # once per variable and scope; one that is defined by itself is not the client's
        memo = f.__dict__.setdefault("_client_memo", {})
        key = (_key(e), f.scope.fn.id, f.scope.req, f.env.client)
        if key not in memo:
            memo[key] = False
            memo[key] = self._from_client(f, e)
        return memo[key]

    def _split_part(self, f, e) -> bool:
        """`const [, token] = header.split(' ')` of a header the client sent."""
        rec = f.locals.by_sym.get(e.get("sym") or "")
        if rec is None:
            return False
        fid, name, init, path, dflt = rec
        return not dflt and path == (None,) and f.locals.total(fid, name) == 1 and isinstance(init, dict) \
            and init.get("k") == "call" and prop_of(init.get("callee")) == "split" \
            and self.from_client(f, init["callee"].get("obj"))

    def _from_client(self, f, e) -> bool:
        k = e.get("k")

        def rest(x):  # what a fallback may be: nothing, or the client's again
            return falsy_literal(x) or x.get("k") == "str" and x.get("v") == "" or self.from_client(f, x)

        if k == "await":
            return self.from_client(f, e.get("e"))
        if k == "name":
            sym = e.get("sym")
            if e.get("id") in f.scope.req | f.env.client and sym not in self._scopes(f)[0]:
                return self._as_received(f, e)
            if self._changed(f, _Source(None, "", roots=(_key(e),)), e, handed=False):
                return False
            got = f.locals.values(e)
            if got is None:
                return False
            vals, complete = got
            if not complete:
                return self._split_part(f, e)
            return bool(vals) and all(falsy_literal(v) or self.from_client(f, v) for v in vals)
        if k == "member":
            computed = e.get("computed")
            return (computed is None or computed.get("k") in ("str", "num")) \
                and self.from_client(f, e.get("obj"))
        if k == "bin" and e.get("op") in ("||", "??"):
            return self.from_client(f, e.get("l")) and rest(e.get("r") or {})
        if k == "cond":
            return all(rest(e.get(side) or {}) for side in ("then", "else"))
        callee, args = e.get("callee") or {}, e.get("args") or []
        if k == "new":
            return is_name(callee) and callee.get("id") in ("URL", "URLSearchParams") and len(args) == 1 \
                and self._kind_of_name(f, callee) == "global" and self.from_client(f, args[0])
        if k != "call":
            return False
        if is_name(callee) and callee.get("id") in _CLIENT_WRAPPERS and self._kind_of_name(f, callee) == "global":
            return bool(args) and self.from_client(f, args[0])
        found = origins(self.model, f.rel, callee, f.scope.fn)
        if found and all(o.kind == "npm" and _in({"npm:next/headers#headers", "npm:next/headers#cookies"}, o.key)
                         for o in found):
            return True
        prop = prop_of(callee)
        if callee.get("k") != "member" or prop not in _CLIENT_METHODS:
            return False
        if prop == "replace" and not (len(args) == 2 and args[1].get("k") == "str" and args[1].get("v") == ""):
            return False  # a replacement text can put in anything
        return self.from_client(f, callee.get("obj"))

    def _as_received(self, f, e) -> bool:
        """Is the parameter `e` of the analysed function still what it was given: not assigned, not
        another function's parameter of that name, and nothing put into it?"""
        ident, line = e.get("id"), str(e.get("sym") or "").rpartition("@")[2]
        if ident in f.lost(f.top_fn.id, f.top_fn.body):
            return False
        if line.isdigit() and any(ident in ps and a <= int(line) <= b for ps, a, b in self._scopes(f)[1][1:]):
            return False
        return not self._changed(f, _Source(None, "", roots=(_key(e),)), e, handed=False)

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
            if d is None or sym in seen or self._kind_of_name(f, e) == "module":
                return None  # a value of the module is not this request's, by any name for it
            got = self.source(f, d, awaited, seen + (sym,), allow_call)
            if got is not None:
                got.roots += (_key(e),)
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

    def _events(self, f) -> list:
        """(node, whether it may run at any time) for every node of the function, in source order.
        A function declaration may be called before the line it is written on."""
        cache = self.model.cache.setdefault("jsguard_events", {})
        key = (f.rel, f.top_fn.id)
        if key not in cache:
            out, todo, seen = [], [(f.top_fn.body, False)], set()
            while todo:
                x, anytime = todo.pop()
                if isinstance(x, list):
                    todo.extend((v, anytime) for v in reversed(x))
                    continue
                if not isinstance(x, dict):
                    continue
                out.append((x, anytime))
                k = x.get("k")
                children = [v for v in x.values() if isinstance(v, (dict, list))]
                ref = x.get("ref") if k == "func" else (x.get("init") or {}).get("ref") if k == "var" else None
                g = f.file.function(ref) if ref else None
                if k == "var" and g is not None and g.arrow is not True:
                    anytime = True
                if k == "func" and g is not None and g.id not in seen:
                    seen.add(g.id)
                    children = [[q.pattern for q in g.params], g.body]
                elif k == "class":
                    c = find_class(f.file, x.get("ref"))
                    for g in (f.file.function(fid) for fid in (c.methods if c else [])):
                        if g is not None:
                            children.append(g.body)
                todo.extend((v, anytime) for v in reversed(children))
            cache[key] = out
        return cache[key]

    def _changed(self, f, got: _Source, at, handed=True) -> bool:
        """May the session value checked at the node `at` be something the function put there: it, or
        an object it was read from, is written, directly or through an alias, or is handed to code the
        engine does not follow before the check? `handed=False` asks about writes only."""
        if not got.roots:
            return False
        events = self._events(f)
        stop = next((i for i, (n, _) in enumerate(events) if n is at), len(events))
        early = [anytime or i < stop for i, (_, anytime) in enumerate(events)]
        held = set(got.roots)

        def holds(v, depth=0) -> bool:
            """Is `v` (or does it contain) a reference to one of the held objects?"""
            if not isinstance(v, dict):
                return False
            if depth > 30:
                return True
            k = v.get("k")
            if k == "name":
                return _key(v) in held
            parts = {"member": ("obj",), "await": ("e",), "spread": ("e",), "assignx": ("value",),
                     "cond": ("then", "else")}.get(k)
            if k == "bin" and v.get("op") in ("||", "&&", "??"):
                parts = ("l", "r")
            if parts:
                return any(holds(v.get(p), depth + 1) for p in parts)
            items = [p.get("value") for p in v.get("props") or []] if k == "obj" \
                else v.get("items") or [] if k in ("arr", "seq") else []
            return any(holds(x, depth + 1) for x in items)

        size = None
        while size != len(held):
            size = len(held)
            for i, (n, _) in enumerate(events):
                k = n.get("k")
                if k == "var" and holds(n.get("init")):
                    if n.get("name"):
                        held.add(n.get("sym") or n["name"])
                    held.update(_key(nm) for nm, _, _ in pattern_names(n.get("pattern")))
                elif k in ("assign", "assignx") and holds(n.get("value")):
                    held.update(_key(nm) for nm, _, _ in pattern_names(n.get("target")))
                    if early[i]:  # kept inside another object
                        for t in f._member_targets(n.get("target")):
                            base, _ = chain(t)
                            if is_name(base):
                                held.add(_key(base))

        def rooted(t) -> bool:
            base, _ = chain(t)
            return is_name(base) and _key(base) in held

        binds = any(n.get("k") == "try" and n.get("catch") is not None
                    and (n.get("param") or any(s.get("k") == "var" and s.get("init") is None
                                               for s in n["catch"][:1])) for n, _ in events)
        for i, (n, _) in enumerate(events):
            k = n.get("k")
            if k == "throw" and binds and early[i] and holds(n.get("e")):
                return True  # the `catch` that binds it has it under another name
            elif k in ("assign", "assignx"):
                if any(rooted(t) for t in f._member_targets(n.get("target"))):
                    return True
            elif k == "unary" and n.get("op") in ("++", "--", "delete"):
                if (n.get("e") or {}).get("k") == "member" and rooted(n["e"]):
                    return True
            elif k == "call" and prop_of(n.get("callee")) in _WRITERS and rooted(n["callee"]):
                return True
            elif not (handed and early[i]):
                continue
            elif k in ("call", "new"):
                callee = n.get("callee") or {}
                if self.lookup(f, n) or self._reads_only(f, callee):
                    continue
                if any(holds(a) for a in n.get("args") or []):
                    return True
                if callee.get("k") == "member" and prop_of(callee) not in _READ_METHODS and holds(callee.get("obj")):
                    return True
            elif k == "tpl" and n.get("tag") and any(holds(p) for p in n.get("parts") or []):
                return True
        return False

    def _reads_only(self, f, callee) -> bool:
        """A global that only reads what it is given, or a response."""
        base, _ = chain(callee)
        if is_name(base) and base.get("id") in _READING_GLOBALS and self._kind_of_name(f, base) == "global":
            allowed = _READING_GLOBALS[base["id"]]
            return allowed is None or prop_of(callee) in allowed
        return self._response(f, callee)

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
            if self._changed(f, got, e):
                f.res.evidence.add(("note", f"what {got.desc} returned may be changed before it is checked"))
                return None
            depth = len(got.path) - len(path)
            return got.desc, depth, got.helper and depth == 0, got.path[-1] if got.path else None
        if got.getter.note and not got.path:
            f.res.evidence.add(("note", f"{got.desc}: {got.getter.note}"))
        return None

    def strict_null(self, f, e) -> str | None:
        """What `e === null` being false proves."""
        base, _ = chain(e)
        rec = f.locals.by_sym.get(base.get("sym") or "") if is_name(base) else None
        if rec is not None and rec[2] is None:
            return None
        got = self.source(f, e, allow_call=False)
        if got is None or got.optional or got.path not in got.getter.nulls or self._changed(f, got, e) \
                or ((got.getter.is_async or got.getter.awaited_null) and not got.awaited):
            return None
        return got.desc

    def verification(self, f, call, awaited) -> str | None:
        found = origins(self.model, f.rel, call.get("callee") or {}, f.scope.fn)
        if awaited and not call.get("optional") and found and all(o.kind == "npm" and _in(tables.SELF_DENYING, o.key) for o in found) \
                and not any(_replaced(self.model, o.key, {"protect"}, None) for o in found) \
                and not self._handed(f, call):
            f.res.evidence.add(("getter", ""))
            return f"await {text(call.get('callee'))}()"
        return None

    def ends(self, f, e) -> bool:
        call, _ = unwrap_await(e)
        if not isinstance(call, dict) or call.get("k") != "call":
            return False
        if call.get("optional"):
            return False
        found = origins(self.model, f.rel, call.get("callee") or {}, f.scope.fn)
        return bool(found) and all(o.kind == "npm" and _in(tables.TERMINATORS, o.key)
                                   and not _replaced(self.model, o.key, {o.key.rpartition("#")[2]}, None)
                                   for o in found)

    # -- completions ---------------------------------------------------------------------------

    def completion(self, f, e, p) -> bool:
        """True when the completion was dealt with here."""
        if not p and not f.depth and self.mode == "handler":
            self._handed_out(f, e, p)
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

    def _handed_out(self, f, e, p, depth=0) -> None:
        """What goes into a response from the request is what the client sent; any other property of
        the request object may be a client, a database or somebody's record."""
        if p or not isinstance(e, dict):
            return
        called = set()
        for n in nodes(e):
            cur = n.get("callee") if n.get("k") == "call" else None
            while isinstance(cur, dict) and cur.get("k") == "member":
                called.add(id(cur))
                cur = cur.get("obj")
        for n in nodes(e):
            if n.get("k") == "name" and depth < 3:
                d = f.locals.definition(n)
                if d is not None and d.get("k") == "member":
                    self._handed_out(f, d, p, depth + 1)
            if n.get("k") != "member" or id(n) in called:
                continue
            base, props = chain(n)
            if is_name(base) and props[0] not in _REQUEST_PARTS \
                    and (base.get("id") in f.scope.req or self._kind(f, base) == "request"):
                self._sink(f, n, f"the value {text(n)}")

    def _denies(self, f, e, depth=0) -> bool:
        if not isinstance(e, dict) or depth > 4:
            return False
        k = e.get("k")
        if k == "await":
            return self._denies(f, e.get("e"), depth + 1)
        if k == "name":
            return self._denial_variable(f, e, depth)
        if k not in ("call", "new"):
            return False
        callee, args = e.get("callee") or {}, e.get("args") or []
        if self.ends(f, e) or self._sign_in(origins(self.model, f.rel, callee, f.scope.fn)):
            return True
        if not self._response(f, callee) or len(args) > 2:
            return False
        opts = args[1] if len(args) == 2 else {}
        if k == "call" and prop_of(callee) == "redirect":
            return opts.get("k") == "num" or not opts or self._plain_options(f, opts) is not None
        if k == "call" and prop_of(callee) != "json":
            return False
        props = self._plain_options(f, opts) if opts else None
        status = (props or {}).get("status")
        return bool(status) and status.get("k") == "num" and status.get("v") in (401, 403)

    def _literal_object(self, f, e) -> dict | None:
        """The entries of an object literal all of whose keys can be read, or of a constant one."""
        if isinstance(e, dict) and e.get("k") == "name":
            got = resolve_value(self.model, f.rel, e, f.scope.fn, deep=True) if self._constant(f, e) else None
            e = got[0] if got else None
        if not isinstance(e, dict) or e.get("k") != "obj":
            return None
        props = e.get("props") or []
        if any(p.get("spread") or p.get("key") is None or p.get("computed") is not None for p in props):
            return None
        return {p["key"]: p.get("value") for p in props}

    def _plain_options(self, f, opts) -> dict | None:
        """Response options that cannot tell Next.js to go on: no `x-middleware-*` header."""
        props = self._literal_object(f, opts)
        if props is None:
            return None
        if "headers" in props:
            headers = self._literal_object(f, props["headers"])
            if headers is None or any(h.lower().startswith("x-middleware-") for h in headers):
                return None
        return props

    def _denial_variable(self, f, e, depth) -> bool:
        """A returned variable is a denial only when it is declared with one, once, on the way to this
        return, and nothing else is done with it but setting ordinary headers and cookies."""
        sym = e.get("sym")
        rec = f.locals.by_sym.get(sym or "")
        if rec is None or rec[2] is None or f.locals.definition(e) is None:
            return False
        if not _reaches(f.top_fn.body, sym, e):
            return False
        allowed = set()
        for n, _ in self._events(f):
            if n.get("k") == "return" and isinstance(n.get("e"), dict):
                allowed.add(id(n["e"]))
            elif n.get("k") == "call":
                callee, args = n.get("callee") or {}, n.get("args") or []
                base, props = chain(callee)
                if not is_name(base):
                    continue
                if len(props) == 2 and props[0] == "cookies" and props[1] in ("set", "delete", "get"):
                    allowed.add(id(base))
                elif len(props) == 2 and props[0] == "headers" and props[1] in ("set", "append") and args \
                        and args[0].get("k") == "str" and not args[0]["v"].lower().startswith("x-middleware-"):
                    allowed.add(id(base))
        if any(n.get("k") == "name" and n.get("sym") == sym and id(n) not in allowed for n, _ in self._events(f)):
            return False
        return self._denies(f, rec[2], depth + 1)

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

    def _scopes(self, f) -> tuple:
        """What the function declares, nested functions included: (the symbols of its variables,
        (parameter names, first line, last line) of each function and `catch`)."""
        cache = self.model.cache.setdefault("jsguard_scopes", {})
        key = (f.rel, f.top_fn.id)
        if key not in cache:
            syms, params = set(), []
            top = f.top_fn
            todo = [top]
            done = {top.id}
            while todo:
                g = todo.pop()
                params.append((_param_names(g), g.line, g.end_line))
                for n in nodes(g.body):
                    k = n.get("k")
                    if k == "var":
                        syms.add(n.get("sym"))
                        syms.update(nm.get("sym") for nm, _, _ in pattern_names(n.get("pattern")))
                    elif k == "try" and n.get("param"):
                        params.append(({n["param"]}, n.get("line", 0), top.end_line))
                    refs = [n.get("ref")] if k == "func" else []
                    if k == "class":
                        c = find_class(f.file, n.get("ref"))
                        refs = c.methods if c else []
                    for ref in refs:
                        h = f.file.function(ref)
                        if h is not None and h.id not in done:
                            done.add(h.id)
                            todo.append(h)
            cache[key] = (syms - {None}, params)
        return cache[key]

    def _module_level(self, f) -> tuple:
        """(names, symbols) declared by the module body, its imports and classes."""
        cache = self.model.cache.setdefault("jsguard_module", {})
        if f.rel not in cache:
            body = f.file.function(f.file.top).body
            names = declared_names(body) | {n.get("local") for imp in f.file.imports for n in imp.names} \
                | {c.name for c in f.file.classes}
            syms = {c.sym for c in f.file.classes}
            for n in nodes(body):
                if n.get("k") == "var":
                    syms.add(n.get("sym"))
                    syms.update(nm.get("sym") for nm, _, _ in pattern_names(n.get("pattern")))
            cache[f.rel] = (names, syms - {None})
        return cache[f.rel]

    def _kind_of_name(self, f, e) -> str:
        """local | module | global, by the declaration the name refers to. A name that cannot be
        told apart from a module or imported one is that one."""
        ident, sym = e.get("id"), str(e.get("sym") or "")
        names, module_syms = self._module_level(f)
        if not sym:
            return "module" if ident in names else "global"
        if not sym.startswith("npm:") and sym not in module_syms:
            where, _, line = sym.rpartition("@")
            if where == f"{f.rel}#{ident}" and line.isdigit():
                syms, params = self._scopes(f)
                if sym in syms or any(ident in ps and a <= int(line) <= b for ps, a, b in params):
                    return "local"
        return "module"

    def _constant(self, f, e) -> bool:
        """A module value that is a literal in the code and is never changed."""
        got = resolve_value(self.model, f.rel, e, f.scope.fn, deep=True)
        if got is None:
            return False
        value, rel, _ = got
        k = value.get("k")
        if k in ("str", "num", "bool", "null", "regex") or k == "tpl" and not value.get("tag") \
                and all(isinstance(p, str) for p in value.get("parts") or []):
            return True
        if k in ("bin", "unary"):
            return self._arithmetic(*got)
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
                if k == "arr" and cur.get("obj") is n and prop_of(cur) in ("includes", "indexOf") \
                        and all(x.get("k") in ("str", "num", "bool", "null") for x in value.get("items") or []):
                    continue
                return False
            if parent.get("k") == "unary" and parent.get("op") in ("delete", "++", "--"):
                return False
            if cur is n and not (parent.get("k") in (None, "return", "spread")  # else it may be aliased
                                 or parent.get("k") == "call" and self._response(f, parent.get("callee") or {})):
                return False
        return True

    def _arithmetic(self, e, rel, fn, depth=0) -> bool:
        """Arithmetic on literal numbers and strings, and on constants made of them."""
        if not isinstance(e, dict) or depth > 8:
            return False
        k = e.get("k")
        if k in ("num", "str"):
            return True
        if k == "bin":
            return e.get("op") in _ARITHMETIC \
                and all(self._arithmetic(e.get(x), rel, fn, depth + 1) for x in ("l", "r"))
        if k == "unary":
            return e.get("op") in ("-", "+") and self._arithmetic(e.get("e"), rel, fn, depth + 1)
        got = resolve_value(self.model, rel, e, fn, deep=True) if k == "name" else None
        return got is not None and got[0] is not e and self._arithmetic(*got, depth + 1)

    def _once(self, f, tag: str, e, unknown, compute):
        """`compute()` once per node in the scope it is read in: a chain of calls would otherwise be
        judged again at every level."""
        memo = f.__dict__.setdefault("_guard_memo", {})
        key = (tag, id(e), f.scope.fn.id, f.scope.req, f.scope.derived)
        got = memo.get(key)
        if got is None or got[0] is not e:
            memo[key] = (e, unknown)  # a cycle finds nothing
            got = memo[key] = (e, compute())
        return got[1]

    def _kind(self, f, e, seen=()) -> str | None:
        return self._once(f, "kind", e, None, lambda: self._kind_of(f, e, seen)) if isinstance(e, dict) else None

    def _kind_of(self, f, e, seen) -> str | None:
        """What a method may be called on: "request", "response", "holder", "data", "global:<name>",
        "zod", "next"; None for anything else (a client, a database, an unknown value)."""
        if not isinstance(e, dict) or len(seen) > 30:
            return None
        k = e.get("k")
        if k == "bin" and e.get("op") in _LOGICAL:
            a, b = ("data" if _env(x) else self._kind(f, x, seen) for x in (e.get("l"), e.get("r")))
            return a if a == b else _joined({a, b}) if _is_data(a) and _is_data(b) else None
        if k in ("str", "num", "bool", "null", "tpl", "regex", "bin", "unary"):
            return None if k == "tpl" and e.get("tag") else "data"
        if k in ("arr", "obj", "spread"):
            held = e.get("items") or [] if k == "arr" else [e.get("e")] if k == "spread" \
                else [p.get("value") for p in e.get("props") or []]
            return "data" if all(_is_data(self._kind(f, v, seen)) for v in held) else None
        if k == "await":
            return self._kind(f, e.get("e"), seen)
        if k == "cond":
            a, b = self._kind(f, e.get("then"), seen), self._kind(f, e.get("else"), seen)
            return a if a == b else "address" if "address" in (a, b) and _is_data(a) and _is_data(b) else None
        if k == "name":
            return self._kind_name_value(f, e, seen)
        if k == "member":
            base = self._kind(f, e.get("obj"), seen)
            prop = prop_of(e)
            if base == "request" and prop == "ip" and not self._request_written() & _ADDRESS_PARTS:
                return "address"
            if base in ("request", "response"):
                return "holder" if prop in _HOLDERS else "data" if prop in _PAYLOAD else None
            if prop == "remoteAddress" and self._socket_of_request(f, e.get("obj"), seen):
                return "address"
            if base == "address":  # a string: nothing is read from it but its length
                return "data" if prop == "length" else None
            if base == "holder":
                return "holder" if prop in _HOLDERS else "data"
            if base in ("zod", "next"):
                return base
            return "data" if base == "data" else None
        if k == "new":
            base = e.get("callee") or {}
            if is_name(base) and self._kind_of_name(f, base) == "global" and base.get("id") in _GLOBAL_NEW:
                if base.get("id") in _CONTAINER_NEW and not self._all_data(f, e.get("args"), seen):
                    return None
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
            if (f.rel, f.top_fn.id, ident) == self.response and e.get("sym") not in self._scopes(f)[0]:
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
                memo[key] = kinds.pop() if len(kinds) == 1 else \
                    _joined(kinds) if "address" in kinds and all(map(_is_data, kinds)) else None
            return memo[key]
        if where == "global":
            return f"global:{ident}"
        found = origins(self.model, f.rel, e, f.scope.fn)
        if found and all(o.kind == "npm" and o.key.startswith("npm:zod#") for o in found):
            return "zod"
        if self._schema_name(f, e, found):
            return "zod"
        if self._response(f, e):
            return "next"
        return "data" if self._constant(f, e) else None

    def _socket_of_request(self, f, e, seen) -> bool:
        """Is `e` `req.socket` or `req.connection`, and does the app write neither them nor their address?"""
        return isinstance(e, dict) and e.get("k") == "member" and prop_of(e) in _SOCKETS \
            and self._kind(f, e.get("obj"), seen) == "request" and not self._request_written() & _ADDRESS_PARTS

    def _request_written(self) -> frozenset:
        """Which of the client's address and `headers` some code of the app may write on a request. A
        computed key that cannot be read counts as each of them."""
        got = self.model.cache.get("jsguard_request_written")
        if got is not None:
            return got
        out: set = set()

        def write(g, params, obj, prop):
            base, props = chain(obj)
            named = is_name(base) and (base.get("id") in _REQUEST_NAMES or base.get("id") in params)
            if prop in _ADDRESS_PARTS and not (is_name(base, "this") and not props and g.class_ in own_classes):
                out.add(prop)
            elif prop == "headers" and named or prop == "forEach" and "prototype" in props:
                out.add("headers")
            elif prop is None and named and (not props or props[-1] in _SOCKETS):
                out.update(_ADDRESS_PARTS | {"headers"})

        for rel, f in self.model.ir.items():
            if unrun(self.model, rel):
                continue
            # a class that extends nothing is not a request, so its own `this.connection` is another thing
            own_classes = {c.name for c in f.classes if c.name and c.extends is None}
            for g in f.functions:
                # the request of a `(req, res, next)` middleware, whatever it is called there
                params = {g.params[0].name} if len(g.params) > 2 and g.params[2].name == "next" else set()
                for n in nodes(g.body):
                    k = n.get("k")
                    targets = []
                    if k in ("assign", "assignx"):
                        targets = list(_targets(n.get("target")))
                    elif k == "unary" and n.get("op") in ("delete", "++", "--"):
                        targets = [n.get("e")]
                    for t in targets:
                        if isinstance(t, dict) and t.get("k") == "member":
                            write(g, params, t.get("obj"), prop_of(t))
                    args = n.get("args") or []
                    if k != "call" or len(args) < 2:
                        continue
                    callee = n.get("callee") or {}
                    method, owner = prop_of(callee) or callee.get("id"), callee.get("obj")
                    onto = is_name(args[0]) and args[0].get("id") in _REQUEST_NAMES | params
                    builtin = is_name(owner, "Object") or is_name(owner, "Reflect")
                    if not (builtin and method in ("assign", "defineProperty", "defineProperties", "set")
                            or method == "__defineGetter__" or onto):
                        continue
                    target = owner if method == "__defineGetter__" else args[0]
                    given = args[0] if method == "__defineGetter__" else args[1]
                    if method in _MERGES:
                        for source in args[1:]:
                            if source.get("k") == "obj":
                                for p in source.get("props") or []:
                                    write(g, params, target, p.get("key") if p.get("computed") is None else None)
                            elif onto:
                                write(g, params, target, None)
                    elif method in ("defineProperty", "set", "__defineGetter__"):
                        write(g, params, target, given.get("v") if given.get("k") == "str" else None)
        got = self.model.cache["jsguard_request_written"] = frozenset(out)
        return got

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
        if self._container(f, callee) and not self._all_data(f, e.get("args"), seen):
            return None
        if any(self._hands_back_other(f, a, seen) for a in e.get("args") or []):
            return None  # `xs.map(() => req.db)`: what comes out of the result is not data
        if callee.get("k") == "member":
            base = self._kind(f, callee.get("obj"), seen)
            if base == "response":
                return base  # `res.status(401).end()`
            return "zod" if base == "zod" and prop_of(callee) not in _PARSERS | _SCHEMA_RUNNERS else "data"
        return "data"

    def _container(self, f, callee) -> bool:
        """Is this a global whose result holds what it is given (`Object.values`, `Array.from`)?"""
        if is_name(callee):
            return callee.get("id") in ("Array", "structuredClone") and self._kind_of_name(f, callee) == "global"
        base = callee.get("obj") or {}
        return is_name(base) and prop_of(callee) in _CONTAINERS.get(base.get("id"), ()) \
            and self._kind_of_name(f, base) == "global"

    def _all_data(self, f, args, seen=()) -> bool:
        return all(a.get("k") == "func" or _is_data(self._kind(f, a, seen)) for a in args or [])

    def _hands_back_other(self, f, arg, seen) -> bool:
        """Does the callback `arg` return something it only names, and that is not data?"""
        if arg.get("k") not in ("func", "name", "member"):
            return False
        for o in self.callees(f, arg):
            file = self.model.ir.get(o.file) if o.kind == "func" else None
            h = file.function(o.key) if file else None
            if h is None:
                continue
            todo = [h.body]
            while todo:
                for n in nodes(todo.pop()):
                    if n.get("k") == "return" and self._gives_other(f, n.get("e"), seen):
                        return True
        return False

    def _gives_other(self, f, e, seen=()) -> bool:
        """Is `e`, a value that is only named or chosen between, something that is not data?"""
        e, _ = unwrap_await(e)
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "cond":
            return self._gives_other(f, e.get("then"), seen) or self._gives_other(f, e.get("else"), seen)
        if k in ("name", "member", "obj", "arr") or k == "bin" and e.get("op") in _LOGICAL:
            return not _is_data(self._kind(f, e, seen))
        return False

    def _factory(self, found) -> bool:
        return bool(found) and all(o.kind == "npm" and _in(tables.FACTORIES, o.key) for o in found)

    # -- harmless calls ---------------------------------------------------------------------------

    def harmless(self, f, e, seen=()) -> bool:
        return self._once(f, "harmless", e, False, lambda: self._harmless(f, e, seen))

    def _harmless(self, f, e, seen) -> bool:
        """Does this `call` or `new` do nothing that needs a session? Its arguments are judged apart."""
        callee = e.get("callee") or {}
        base, _ = chain(callee)
        name = prop_of(callee) if callee.get("k") == "member" else callee.get("id")
        if name in self.sensitive or is_name(base) and base.get("id") in self.sensitive:
            return False
        found = self.callees(f, callee)
        if e.get("k") == "new":
            if self._factory(found) or self._response(f, callee):
                return True
            if is_name(callee) and callee.get("id") in _GLOBAL_NEW and self._kind_of_name(f, callee) == "global":
                return True
            return bool(name) and name.endswith("Error") and self._plain_error(f, callee, found)
        if self.lookup(f, e) or self._factory(found) or self._response(f, callee) or self._sign_in(found):
            return True
        if found and all(o.kind == "npm" and any(_in(t, o.key) for t in (
                tables.TERMINATORS, tables.HARMLESS, tables.SELF_DENYING, verifiers.TIMING_SAFE))
                         for o in found):
            return True
        if verifiers.spec_of(self.model, f.rel, f.scope.fn, e) is not None:
            return True
        if found and all(o.kind == "npm" and o.key.startswith("npm:zod#") for o in found):
            if name not in _PARSERS | _SCHEMA_RUNNERS:
                return True
            args = e.get("args") or []  # `z.parse(schema, data)`
            return bool(args) and self.schema_ok(f, f.rel, args[0], f.scope.fn)
        if found and all(o.kind == "func" for o in found):
            if is_name(callee) and self._kind_of_name(f, callee) == "local":
                return all(_is_data(self._kind(f, a, seen)) for a in e.get("args") or [])
            runs = f.helper_runs(e)
            return bool(runs) and all(not res.unproven for _, res in runs)
        if callee.get("k") == "name":
            return self._kind_of_name(f, callee) == "global" and name in _GLOBAL_CALLS \
                and (not self._container(f, callee) or self._all_data(f, e.get("args"), seen))
        if callee.get("k") != "member":
            return False
        if name in _PARSERS:
            return self._parser(f, callee.get("obj"))
        kind = self._kind(f, callee.get("obj"), seen)
        if kind is None:
            return False
        if kind == "zod":
            return name is not None and name not in _INDIRECT and (name not in _SCHEMA_RUNNERS or self._parser(f, callee.get("obj")))
        if kind == "next":
            return True
        if kind.startswith("global:"):
            allowed = _GLOBAL_METHODS.get(kind[7:], set())
            if name in ("from", "of") and self._container(f, callee) and not self._all_data(f, e.get("args"), seen):
                return False  # `Array.from(x, fn)` hands what is in `x` to `fn`
            return allowed is None or name in allowed
        allowed = {"request": _REQUEST_METHODS, "response": _RESPONSE_METHODS, "holder": _HOLDER_METHODS,
                   "data": _DATA_METHODS, "address": _STRING_METHODS}[kind]
        if kind == "data" and name in _MUTATORS and self._not_its_own(f, callee.get("obj")):
            return False
        if kind in ("data", "address") and name in _KEEPERS and not self._all_data(f, e.get("args"), seen):
            return False
        return name in allowed

    def _not_its_own(self, f, obj) -> bool:
        """A member of some value, or a parameter of an inner function: what was passed in."""
        if obj.get("k") == "member":
            return True
        return is_name(obj) and obj.get("sym") not in self._scopes(f)[0] \
            and obj.get("id") not in _param_names(f.top_fn) and self._kind_of_name(f, obj) == "local"

    def _parser(self, f, obj) -> bool:
        """`parse` only checks its input when it is zod's, or `JSON.parse` and `Date.parse`."""
        if is_name(obj) and obj.get("id") in ("JSON", "Date") and self._kind_of_name(f, obj) == "global":
            return True
        return self._zod_made(f.rel, obj, f.scope.fn) and self.schema_ok(f, f.rel, obj, f.scope.fn)

    # -- schemas ----------------------------------------------------------------------------------

    def _zod_made(self, rel, e, fn, depth=0) -> bool:
        """Is `e` made by zod? A long chain of named schemas is followed one declaration at a time,
        where `origins` gives up."""
        if not isinstance(e, dict) or depth > _SCHEMA_DEPTH:
            return False
        found = origins(self.model, rel, e, fn)
        if _zod(found):
            return True
        if any(o.kind != "unknown" and not _zod([o]) for o in found):
            return False
        if e.get("k") == "name":
            got = resolve_value(self.model, rel, e, fn, deep=True)
            return got is not None and got[0] is not e and self._zod_made(got[1], got[0], got[2], depth + 1)
        callee = e.get("callee") or {}
        return e.get("k") == "call" and callee.get("k") == "member" \
            and prop_of(callee) not in _PARSERS | _SCHEMA_RUNNERS | _INDIRECT \
            and self._zod_made(rel, callee.get("obj"), fn, depth + 1)

    def _schema_name(self, f, e, found=None) -> bool:
        """A name of a zod schema that can be read in full. A value that running a schema produced is
        not one: a transform can produce anything."""
        if found is None:
            found = origins(self.model, f.rel, e, f.scope.fn)
        if not _zod(found) and not self._zod_made(f.rel, e, f.scope.fn):
            return False
        if all(o.kind == "npm" for o in found):
            return True  # the library's own names, `z.ZodIssueCode`
        got = resolve_value(self.model, f.rel, e, f.scope.fn, deep=True)
        if got is None:
            return False
        made, _ = unwrap_await(got[0])
        if isinstance(made, dict) and made.get("k") == "call" \
                and prop_of(made.get("callee")) in _PARSERS | _SCHEMA_RUNNERS:
            return False
        return self.schema_ok(f, f.rel, e, f.scope.fn)

    def schema_ok(self, f, rel, e, fn) -> bool:
        """Can all of the declaration `e` be read, and is every function in it harmless?"""
        if not isinstance(e, dict) or len(self._open) > _SCHEMA_DEPTH:
            return False
        if not self._open:
            self._steps = 0
        memo = self.model.cache.setdefault("jsguard_schema", {})
        key = (self.key, f.rel, f.top_fn.id, rel, id(e))
        got = memo.get(key)
        if got is not None and got[0] is e:
            return got[1]
        if key in self._open:
            self._cycles += 1  # a schema that contains itself adds nothing
            return True
        before = self._cycles
        self._open.add(key)
        try:
            ok = self._schema(f, rel, e, fn)
        finally:
            self._open.discard(key)
        # inside a question that ran out of steps, an answer says nothing about the declaration
        if not self._open or self._steps <= _SCHEMA_STEPS and (not ok or self._cycles == before):
            memo[key] = (e, ok)
        return ok

    def _schema(self, f, rel, e, fn) -> bool:
        def ok(x):
            return self.schema_ok(f, rel, x, fn)

        self._steps += 1
        if self._steps > _SCHEMA_STEPS:
            return False
        k = e.get("k")
        if k in ("str", "num", "bool", "null", "regex"):
            return True
        if k == "tpl":
            return not e.get("tag") and all(isinstance(p, str) or ok(p) for p in e.get("parts") or [])
        if k in ("unary", "spread"):
            return ok(e.get("e"))
        if k in ("bin", "cond"):
            return all(ok(e[x]) for x in ("l", "r", "test", "then", "else") if x in e)
        if k == "arr":
            return all(map(ok, e.get("items") or []))
        if k == "obj":
            return all((p.get("computed") is None or ok(p["computed"])) and ok(p.get("value"))
                       for p in e.get("props") or [])
        if k == "func":
            return self._callback(f, rel, e.get("ref"))
        if k in ("name", "member"):
            return self._schema_part(f, rel, e, fn)
        callee, args = e.get("callee") or {}, e.get("args") or []
        if k == "new":
            return is_name(callee) and callee.get("id") in _GLOBAL_NEW | {"RegExp"} \
                and not callee.get("sym") and all(map(ok, args))
        if k != "call":
            return False
        name = prop_of(callee) if callee.get("k") == "member" else callee.get("id")
        made = origins(self.model, rel, callee, fn)
        if callee.get("k") == "name" and _zod(made) and all(o.kind == "npm" for o in made):
            pass  # `object(..)` of `import { object } from 'zod'`
        elif callee.get("k") == "member":
            if name in _INDIRECT or not ok(callee.get("obj")):
                return False
        elif not (is_name(callee) and not callee.get("sym") and name in _GLOBAL_CALLS):
            return False
        return all(name in _TYPE_ARGUMENTS and a.get("k") in ("name", "member") or ok(a) for a in args)

    def _schema_part(self, f, rel, e, fn) -> bool:
        """A name or a member inside a schema declaration."""
        base, _ = chain(e)
        if is_name(base, "process") and _env(e):
            return True
        if is_name(base) and not base.get("sym") and base.get("id") in _GLOBAL_CALLS | {"undefined"}:
            return True
        found = origins(self.model, rel, e, fn)
        if found and all(o.kind == "npm" and o.key.startswith("npm:zod#") for o in found):
            return True
        got = resolve_value(self.model, rel, e, fn, deep=True)
        if got is None or got[0] is e:
            return e.get("k") == "member" and self.schema_ok(f, rel, e.get("obj"), fn)
        value, where, scope = got
        made = ("obj", "arr", "call", "new")
        if value.get("k") in made:
            if self._declaration_changed(where, value):
                return False
            root = resolve_value(self.model, rel, base, fn, deep=True) if is_name(base) and base is not e else None
            if root is not None and root[0].get("k") in made and self._declaration_changed(root[1], root[0]):
                return False
        f.res.evidence.add(("file", where))
        return self.schema_ok(f, where, value, scope)

    def _declaration_changed(self, rel, value) -> bool:
        """May the variable of `rel` declared with `value` hold something else by the time it is used:
        written, extended, or handed to code that is not a library's, under any name for it?"""
        cache = self.model.cache.setdefault("jsguard_declared", {})
        if rel not in cache:
            cache[rel] = {id(n["init"]): n for g in self.model.ir[rel].functions for n in nodes(g.body)
                          if n.get("k") == "var" and n.get("init") is not None and n.get("name")}
        decl = cache[rel].get(id(value))
        if decl is None:
            return False
        memo = self.model.cache.setdefault("jsguard_changed", {})
        key = (rel, id(value))
        if key not in memo:
            memo[key] = self._name_changed(rel, decl["name"], decl.get("sym"), value.get("k") in ("obj", "arr"), set())
        return memo[key]

    def _name_changed(self, rel, name, sym, shape, seen) -> bool:
        if (rel, name, sym) in seen:
            return False
        seen.add((rel, name, sym))
        for g, n, anc in objuse.refs(self.model, rel).get(name, []):
            if (sym is None or n.get("sym") == sym) and self._use_changes(rel, g, n, anc, shape, seen):
                return True
        exported = {x.name for x in self.model.ir[rel].exports
                    if sym is not None and x.sym == sym or x.local == name}
        if not exported:
            return False
        names, spaces = objuse.aliases(self.model, rel, exported)
        if any(objuse.importers(self.model, r) for r, _ in spaces):
            return True
        for r, exp in names:
            for irel, imp in objuse.importers(self.model, r):
                if irel not in self.model.ir or unrun(self.model, irel):
                    continue
                for nm in imp.names:
                    local, imported = nm.get("local"), nm.get("imported")
                    if local and imported == exp and self._name_changed(irel, local, None, shape, seen):
                        return True
                    if local and imported == "*":
                        for g, n, anc in objuse.refs(self.model, irel).get(local, []):
                            parent = anc[-1] if anc else {}
                            if parent.get("k") == "member" and prop_of(parent) == exp \
                                    and self._use_changes(irel, g, parent, anc[:-1], shape, seen):
                                return True
        return False

    def _use_changes(self, rel, g, n, anc, shape, seen) -> bool:
        """May this reference to a part of a schema change it, or let other code do so?"""
        if objuse._writes(anc, n):
            return True
        cur, i, depth = n, len(anc) - 1, 0
        while i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
            cur, i, depth = anc[i], i - 1, depth + 1
        parent = anc[i] if i >= 0 else {}
        if parent.get("k") == "unary" and parent.get("op") in ("delete", "++", "--"):
            return True
        if parent.get("k") == "call" and parent.get("callee") is cur:
            if cur is n:
                return False
            method = prop_of(cur)
            return method in _WRITERS | {"fill", "sort", "reverse", "pop", "shift", "copyWithin"} \
                or shape and depth == 1 and method not in _ARRAY_READS
        # what holds it: a literal, or a choice between values
        while i >= 0 and (parent.get("k") in (None, "obj", "arr", "spread", "cond", "await", "seq")
                          or parent.get("k") == "bin" and parent.get("op") in _LOGICAL):
            cur, i = parent, i - 1
            parent = anc[i] if i >= 0 else {}
        k = parent.get("k")
        if k == "var":
            targets = [(parent.get("name"), parent.get("sym"))] if parent.get("name") else \
                [(nm.get("id"), nm.get("sym")) for nm, _, _ in pattern_names(parent.get("pattern"))]
            return any(self._name_changed(rel, name, sym, shape, seen) for name, sym in targets)
        if k in ("assign", "assignx"):
            target = parent.get("target") or {}
            if objuse._is_export_target(target):
                return False
            return not is_name(target) or self._name_changed(rel, target["id"], target.get("sym"), shape, seen)
        if k in ("call", "new"):
            args = parent.get("args") or []
            if not any(a is cur for a in args):
                return False
            callee = parent.get("callee") or {}
            base, _ = chain(callee)
            if is_name(base) and not base.get("sym") and base.get("id") in _PLAIN_GLOBALS:
                return args[0] is cur and base["id"] in ("Object", "Reflect") \
                    and prop_of(callee) not in ("keys", "values", "entries", "fromEntries", "freeze")
            found = origins(self.model, rel, callee, g)
            if found and all(map(_library, found)):
                return False
            if not shape and found and all(o.kind == "func" for o in found):
                return not self._only_parses(rel, g, parent, n, anc, set())
            while callee.get("k") in ("member", "call"):  # a method of what zod made
                callee = callee.get("obj" if callee["k"] == "member" else "callee") or {}
            return not _zod(origins(self.model, rel, callee, g))
        return False

    def _only_parses(self, rel, g, call, n, anc, seen) -> bool:
        """Is the schema `n`, an argument of `call` or a member of an object literal that is one, given
        only to first-party functions that parse with it, test it or hand it on to the same?"""
        path, cur, i = (), n, len(anc) - 1
        while i >= 2 and anc[i].get("k") is None and anc[i].get("value") is cur and anc[i - 1].get("k") == "obj":
            p = anc[i]
            if p.get("spread") or p.get("computed") is not None or p.get("key") is None:
                return False
            path, cur, i = (p["key"],) + path, anc[i - 1], i - 2
        args = call.get("args") or []
        if i < 0 or anc[i] is not call or any(a.get("k") == "spread" for a in args):
            return False
        at = next((j for j, a in enumerate(args) if a is cur), None)
        found = self.unwrap(origins(self.model, rel, call.get("callee") or {}, g))
        if at is None or not found or any(o.kind != "func" for o in found):
            return False
        return all(self._param_parses(o, at, path, seen) for o in found)

    def _param_parses(self, o, at, path, seen) -> bool:
        """Does the function `o` only parse with what its parameter `at` holds at the keys `path`?"""
        file = self.model.ir.get(o.file)
        h = file.function(o.key) if file else None
        if h is None or file.too_deep or len(seen) > _SCHEMA_DEPTH or _mocked(self.model, [o.file]):
            return False
        if (o.file, h.id, at, path) in seen:
            return True
        seen.add((o.file, h.id, at, path))
        functions, todo = {h.id}, [h]
        while todo:
            for n in nodes(todo.pop().body):
                if n.get("k") == "class":
                    return False
                x = file.function(n.get("ref")) if n.get("k") == "func" else None
                if x is not None and x.id not in functions:
                    functions.add(x.id)
                    todo.append(x)
        if any(r[0].id in functions for r in objuse.refs(self.model, o.file).get("arguments", [])):
            return False
        if at >= len(h.params):
            return False  # a rest parameter before it, which cannot be told from a plain one, would hold it
        param = h.params[at]
        if param.name:
            return self._name_parses(o.file, functions, param.name, path, seen)
        bound = _bound(param.pattern, path)
        return bound is not None and all(self._name_parses(o.file, functions, name, rest, seen)
                                         for name, rest in bound)

    def _name_parses(self, rel, functions, name, path, seen) -> bool:
        return all(self._use_parses(rel, functions, g, n, anc, path, seen)
                   for g, n, anc in objuse.refs(self.model, rel).get(name, []) if g.id in functions)

    def _use_parses(self, rel, functions, g, n, anc, path, seen) -> bool:
        """Is this use of a name that holds the schema at the keys `path` one that leaves it as it is?"""
        cur, i = n, len(anc) - 1
        while path and i >= 0 and anc[i].get("k") == "member" and anc[i].get("obj") is cur:
            if objuse._writes(anc[:i + 1], cur) or prop_of(anc[i]) is None:
                return False
            if prop_of(anc[i]) != path[0]:
                return not (i and anc[i - 1].get("k") in ("call", "unary") and anc[i - 1].get("callee") is anc[i])
            cur, i, path = anc[i], i - 1, path[1:]
        parent = anc[i] if i >= 0 else {}
        k = parent.get("k")
        if not path and k == "member" and parent.get("obj") is cur:  # `schema.parse(x)`
            call = anc[i - 1] if i else {}
            return prop_of(parent) in _PARSERS and call.get("k") == "call" and call.get("callee") is parent
        if k == "unary" and parent.get("op") in ("!", "typeof") or k == "if" and parent.get("cond") is cur \
                or k == "cond" and parent.get("test") is cur:
            return True
        if k == "var" and parent.get("pattern") and parent.get("init") is cur and path:
            bound = _bound(parent["pattern"], path)
            return bound is not None and all(self._name_parses(rel, functions, name, rest, seen)
                                             for name, rest in bound)
        j = i  # an argument, perhaps inside an object literal
        inner = cur
        while j >= 2 and anc[j].get("k") is None and anc[j].get("value") is inner and anc[j - 1].get("k") == "obj":
            inner, j = anc[j - 1], j - 2
        call = anc[j] if j >= 0 else {}
        if call.get("k") not in ("call", "new") or not any(a is inner for a in call.get("args") or []):
            return False
        callee = call.get("callee") or {}
        base, _ = chain(callee)
        if is_name(base) and not base.get("sym") and base.get("id") in _PLAIN_GLOBALS:
            return base["id"] == "console" or base["id"] == "JSON" and prop_of(callee) == "stringify"
        found = origins(self.model, rel, callee, g)
        if found and all(o.kind == "npm" and o.key.startswith(_SCHEMA_READERS) for o in found):
            return True  # `zodResolver(schema)`
        # inside the helper an object is read through `path`, so only the whole schema is handed on as one
        return not path and self._only_parses(rel, g, call, cur, anc[:i + 1], seen)

    def _callback(self, f, rel, ref) -> bool:
        """A function a schema runs, judged like the handler's own code."""
        file = self.model.ir[rel]
        h = file.function(ref)
        if h is None:
            return False
        if rel == f.rel and any(n.get("k") == "func" and n.get("ref") == ref for n, _ in self._events(f)):
            return True  # written inside the analysed function: already judged where it is created
        env = flow.Env(style="context", req=frozenset(), res=frozenset(), derived=frozenset(_param_names(h)),
                       guard=self)
        res = flow.run(self.model, rel, h, sinks=frozenset(), env=env)
        return not res.unproven and not any(n.get("k") == "jump" for n in flow.tree(file, h))

    def _plain_error(self, f, callee, found) -> bool:
        """An error class whose construction only stores what it is given."""
        if any(o.kind == "class" for o in found):
            return self._plain_classes(found, 0)
        if found and all(o.kind == "npm" for o in found):
            return True
        return is_name(callee) and self._kind_of_name(f, callee) == "global"

    def _plain_classes(self, found, depth) -> bool:
        for o in found:
            if o.kind == "npm":
                continue
            file = self.model.ir.get(o.file) if o.kind == "class" else None
            cls = next((c for c in file.classes if c.line == o.line), None) if file else None
            if cls is None or cls.static_block is not False or cls.decorators \
                    or any(x.get("init") is not None and x["init"].get("k") not in ("str", "num", "bool", "null")
                           for x in cls.fields) \
                    or cls.extends is not None and not self._plain_parent(o.file, cls.extends, depth):
                return False
            for fid in cls.methods:
                method = file.function(fid)
                if method is None or not all(map(_stores, method.body)) or any(
                        q.decorators or any(x is not None and not _literal(x) for x in default_values(q.pattern))
                        for q in method.params):
                    return False
        return True

    def _plain_parent(self, rel, extends, depth) -> bool:
        if not is_name(extends) or not extends["id"].endswith("Error"):
            return False
        file = self.model.ir[rel]
        found = origins(self.model, rel, extends, file.function(file.top))
        if not any(o.kind == "class" for o in found):
            return True  # `Error` itself or a library's
        return depth < 3 and self._plain_classes(found, depth + 1)

    def _own_instance_test(self, f, e, depth=0) -> bool:
        """May `x instanceof e` run code of this project: a `Symbol.hasInstance` of its own?"""
        if not isinstance(e, dict):
            return False
        got = resolve_value(self.model, f.rel, e, f.scope.fn, deep=True)
        value = got[0] if got else e
        if value.get("k") == "obj":
            return any(p.get("computed") is not None or p.get("spread") for p in value.get("props") or [])
        return self._has_instance(origins(self.model, f.rel, e, f.scope.fn), depth)

    def _has_instance(self, found, depth) -> bool:
        for o in found:
            file = self.model.ir.get(o.file) if o.kind == "class" else None
            cls = next((c for c in file.classes if c.line == o.line), None) if file else None
            if cls is None:
                continue
            members = [file.function(fid) for fid in cls.methods]
            if any(x.get("static") is not False and x.get("computed") is not False for x in cls.fields) \
                    or any(m is None or m.static is not False and m.computed is not False for m in members):
                return True
            if cls.extends is not None:
                top = file.function(file.top)
                if depth > 3 or self._has_instance(origins(self.model, o.file, cls.extends, top), depth + 1):
                    return True
        return False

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
        if k == "class":
            c = find_class(f.file, e.get("ref"))
            if c is None or c.static_block is not False:
                self._sink(f, e, "a static block")
                return True
            return False
        if k == "tpl" and e.get("tag"):
            self._sink(f, e, "a tagged template")
            return True
        if k == "jsx" and (e.get("items") or [{}])[0].get("k") != "str":
            self._sink(f, e, f"the component <{text(e['items'][0])}>")
            return True
        if k == "name":
            where = self._kind_of_name(f, e)
            if where == "global" and e.get("id") not in _GLOBAL_VALUES \
                    or where == "module" and not (self._constant(f, e) or self._response(f, e)
                                                  or self._schema_name(f, e)):
                self._sink(f, e, f"the value {e.get('id')}")
            return True
        if k == "member" and _public_env(e):
            return True
        if k == "bin" and e.get("op") == "instanceof":
            f.ev(e.get("l"), p)
            self._library_arg(f, e.get("r"), p)  # the class is only read
            if not p and self._own_instance_test(f, e.get("r")):
                self._sink(f, e, f"the instance test of {text(e.get('r'))}")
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
        while cur.get("k") in ("member", "await"):  # the receiver runs like any other expression
            if cur["k"] == "member":
                f.ev(cur.get("computed"), p)
            cur = cur.get("obj" if cur["k"] == "member" else "e") or {}
        if cur.get("k") != "name":
            f.ev(cur, p)
        found = self.callees(f, callee)
        if found and all(o.kind == "func" for o in found):
            # work that the function does behind its own guard is guarded work of this one
            for h, res in f.helper_runs(e) or []:
                if res.proofs and not h.generator:
                    self._proven(f, e, res.proofs[0])
        if self.lookup(f, e) or self._factory(found) or verifiers.spec_of(self.model, f.rel, f.scope.fn, e):
            for a in args:
                self._library_arg(f, a, p)
            return
        url = e.get("k") == "new" and is_name(callee, "URL")
        for i, a in enumerate(args):
            if not (url and i == 1 and _env(a)):  # the base address of a link
                f.ev(a, p)
        if self._response(f, callee) or callee.get("k") == "member" \
                and self._kind(f, callee.get("obj")) == "response":
            self._handed_out(f, {"k": "arr", "items": args}, p)

    def _library_arg(self, f, e, p) -> None:
        """What a getter or verifier is given: the library reads it and hands nothing to the client, so
        a value may be named; everything that runs is evaluated like anywhere else."""
        if not isinstance(e, dict):
            return
        k = e.get("k")
        if k in ("name", "member") and any(o.kind == "func" for o in self.callees(f, e)):
            f.ev(e, p)  # the library would run it
            return
        if k in ("name", "str", "num", "bool", "null", "regex"):
            return
        if k == "member":
            computed = e.get("computed")
            if computed is not None and computed.get("k") not in ("str", "num"):
                f.ev(computed, p)
            self._library_arg(f, e.get("obj"), p)
        elif k == "obj":
            for pr in e.get("props") or []:
                computed = pr.get("computed")
                if computed is not None and computed.get("k") != "str":
                    f.ev(computed, p)
                self._library_arg(f, pr.get("value"), p)
        elif k in ("arr", "spread"):
            for x in e.get("items") or [] if k == "arr" else [e.get("e")]:
                self._library_arg(f, x, p)
        else:
            f.ev(e, p)

    def write(self, f, target, p, line, value=None) -> None:
        """An assignment or `delete`: writing anything but the function's own data is sensitive, and so
        is putting something that is not data into it."""
        if p or self.mode != "handler" or not isinstance(target, dict):
            return
        if target.get("k") == "member":
            base, _ = chain(target)
            ok = is_name(base) and self._kind_of_name(f, base) == "local" \
                and self._kind(f, base) in ("request", "response", "holder", "data")
            if ok and isinstance(value, dict):
                ok = not self._gives_other(f, value)
            if not ok:
                self._sink(f, {"line": line}, f"a write to {text(target)}")
            return
        for nm, _, _ in pattern_names(target):
            if self._kind_of_name(f, nm) != "local":
                self._sink(f, {"line": line}, f"a write to {nm.get('id')}")


def _joined(kinds: set) -> str:
    """The kind of a value that may be any of these, all of them data: an address among them keeps the
    narrower reading."""
    return "address" if "address" in kinds else "data"


def _headers_of(e, roles) -> bool:
    """Is `e` the headers of the request: `r.headers` of a name that is the request, or a name that is them?"""
    if is_name(e):
        return e.get("id") in roles[1]
    return isinstance(e, dict) and e.get("k") == "member" and e.get("computed") is None \
        and prop_of(e) == "headers" and is_name(e.get("obj")) and e["obj"].get("id") in roles[0]


def _logs(callee) -> bool:
    """`console.log`, `JSON.stringify`, `Object.keys`: reads what it is given."""
    base = callee.get("obj") or {}
    if not is_name(base) or base.get("sym"):
        return False
    return base["id"] == "console" or base["id"] == "JSON" and prop_of(callee) == "stringify" \
        or base["id"] == "Object" and prop_of(callee) in ("keys", "values", "entries")


def _logged(body) -> frozenset:
    """The ids of the calls of `body` whose result is dropped or only given to `console`."""
    out, kept, uses, logged = set(), {}, {}, set()
    for n in body:
        k = n.get("k")
        if k == "expr":
            call, _ = unwrap_await(n.get("e"))
            out.add(id(call))
        elif k == "call" and _logs(n.get("callee") or {}) and is_name((n.get("callee") or {}).get("obj"), "console"):
            for a in n.get("args") or []:
                logged.add(id(a))
                call, _ = unwrap_await(a)
                out.add(id(call))
        elif k == "var" and n.get("name"):
            call, _ = unwrap_await(n.get("init"))
            if isinstance(call, dict) and call.get("k") == "call":
                kept[n.get("sym") or n["name"]] = call
        elif k == "name":
            uses.setdefault(n.get("sym") or n.get("id"), []).append(n)
    out.update(id(call) for key, call in kept.items() if all(id(u) in logged for u in uses.get(key, [])))
    return frozenset(out)


def _bound(pattern, path):
    """[(name, keys still to read)] for what the destructuring `pattern` takes of the value at the keys
    `path`; None when that cannot be told."""
    if not isinstance(pattern, dict) or not path:
        return None
    if pattern.get("k") == "assignx":
        pattern = pattern.get("target") or {}
    if pattern.get("k") != "obj":
        return None
    out, named = [], False
    for p in pattern.get("props") or []:
        value = p.get("value") or {}
        if value.get("k") == "assignx":
            value = value.get("target") or {}
        if p.get("computed") is not None:
            return None
        if p.get("spread"):
            if not named and is_name(value):
                out.append((value["id"], path))  # the rest still holds it
            elif not named:
                return None
            continue
        if p.get("key") != path[0]:
            continue
        named = True
        if is_name(value):
            out.append((value["id"], path[1:]))
        else:
            inner = _bound(value, path[1:])
            if inner is None:
                return None
            out.extend(inner)
    return out


def _key(n) -> str:
    """What tells a variable apart: its declaration, or its name when there is none."""
    return n.get("sym") or n.get("id") or ""


def _library(o) -> bool:
    """Is this origin a library's, or made by one?"""
    while o.base is not None:
        o = o.base
    return o.key.startswith("npm:")


def _targets(t):
    """What an assignment target writes, patterns included."""
    if not isinstance(t, dict):
        return
    k = t.get("k")
    if k in ("obj", "arr"):
        for x in [p.get("value") for p in t.get("props") or []] if k == "obj" else t.get("items") or []:
            yield from _targets(x)
    elif k in ("spread", "assignx"):
        yield from _targets(t.get("e" if k == "spread" else "target"))
    else:
        yield t


def _env(e) -> bool:
    base, props = chain(e)
    return is_name(base, "process") and len(props) == 2 and props[0] == "env" and props[1] is not None


def _stores(stmt) -> bool:
    """`super(a, 'b')` or `this.x = a`: a constructor that only stores."""
    plain = ("name", "str", "num", "bool", "null")
    if stmt.get("k") == "expr":
        call = stmt.get("e") or {}
        return call.get("k") == "call" and is_name(call.get("callee"), "super") \
            and all(a.get("k") in plain for a in call.get("args") or [])
    return stmt.get("k") == "assign" and is_name(chain(stmt.get("target"))[0], "this") \
        and (stmt.get("value") or {}).get("k") in plain


def _reaches(stmts, sym: str, use) -> bool:
    """Is `use` in a statement that follows the declaration of `sym` in the same block?"""
    for i, s in enumerate(stmts or []):
        if s.get("k") == "var" and s.get("sym") == sym:
            return any(n is use for n in nodes(stmts[i + 1:]))
        if any(_reaches(s.get(k), sym, use) for k in ("then", "else", "body", "catch", "finally")):
            return True
        if any(_reaches(c.get("body"), sym, use) for c in s.get("cases") or []):
            return True
    return False


def _public_env(e) -> bool:
    return _env(e) and str(chain(e)[1][1]).startswith(("NEXT_PUBLIC_", "NODE_ENV"))


def _literal(e) -> bool:
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k in ("str", "num", "bool", "null", "regex"):
        return True
    if k == "arr":
        return all(_literal(i) for i in e.get("items") or [])
    if k == "obj":
        return all(not p.get("spread") and p.get("key") is not None and _literal(p.get("value"))
                   for p in e.get("props") or [])
    return False


# -- entry points -------------------------------------------------------------------------------

def _run(model, file: str, fn: FunctionIR, mode: str, sensitive: frozenset, request: frozenset):
    params = fn.params
    # the second parameter of a `(req, res)` handler answers the request
    second = params[1].name if len(params) > 1 and params[0].name in request else None
    hooks = _Analysis(model, mode, sensitive, (file, fn.id, second))
    env = flow.Env(style="context", req=frozenset(request), res=frozenset(), guard=hooks)
    return hooks, flow.run(model, file, fn, sinks=frozenset(), env=env)


def only_harmless(model, file: str, fn: FunctionIR, *, request: frozenset[str]) -> bool:
    """No sensitive operation anywhere in `fn`."""
    with proving(model):
        if hidden_writes(model, file):
            return False
        try:
            hooks, res = _run(model, file, fn, "handler", frozenset(), request)
        except RecursionError:
            return False
        return not res.unproven and not any(n.get("k") == "jump" for n in flow.tree(model.ir[file], fn))


def analyze(model, file: str, fn: FunctionIR, *, mode: Literal["handler", "middleware"] = "handler",
            sensitive: frozenset[str] = frozenset(), request: frozenset[str]) -> Guard:
    """`request`: the parameter names that hold the request (empty when none does)."""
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
    undecided = _undecided(model, hooks, file, fn, request)
    hint = seen_getter or res.proofs or res.refused or undecided or _auth_like(model, file, fn, request)
    if not hint:
        if _cookie_test(model, file, fn):
            return Guard("unknown", COOKIE_REASON, line, files)
        return Guard("none", "no session check was found", line, files)
    why = notes + sorted(res.refused)
    if undecided:
        why.append(f"{undecided}() decides whether the handler goes on and could not be followed")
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
    names = set(request) | ({fn.params[0].name} if fn.params and fn.params[0].name else set())
    scopes = [fn] + [g for g in (f.function(n.get("ref")) for n in flow.tree(f, fn) if n.get("k") == "func") if g]
    for g in scopes:
        for c in iter_calls(g):
            callee = c.get("callee") or {}
            if any(n.get("k") in ("name", "member") and AUTH_NAME_HINT.search(str(n.get("id") or prop_of(n) or ""))
                   for n in nodes(callee)):
                return True
            base, _ = chain(callee)
            if is_name(base) and (base.get("id") in names
                                  or base.get("id") in _GLOBAL_VALUES and not base.get("sym")):
                continue
            if prop_of(callee) in _PARSERS | _SCHEMA_RUNNERS \
                    and _zod(origins(model, file, callee.get("obj"), g)):
                continue  # a schema is given the request to check it, not to authenticate it
            if any(n.get("k") == "name" and n.get("id") in names or n.get("k") == "member"
                   and prop_of(n) in ("headers", "cookies") for n in nodes(c.get("args") or [])) \
                    and any(o.kind in ("unknown", "param") for o in origins(model, file, callee, g)):
                return True
    return False


def _undecided(model, hooks, file, fn, request) -> str | None:
    """A call that cannot be followed and whose result a branch that leaves the handler depends on."""
    f = model.ir[file]
    values = {}
    for n in flow.tree(f, fn):
        if n.get("k") == "var" and n.get("init") is not None:
            for name in [n.get("name")] + [nm.get("id") for nm, _, _ in pattern_names(n.get("pattern"))]:
                values[name] = n["init"]
    for n in flow.tree(f, fn):
        if n.get("k") != "if" or not any(x.get("k") in ("return", "throw")
                                         for x in nodes([n.get("then"), n.get("else")])):
            continue
        todo, seen = [n.get("cond")], set()
        while todo:
            for x in nodes(todo.pop()):
                if x.get("k") == "name" and x.get("id") in values and x["id"] not in seen:
                    seen.add(x["id"])
                    todo.append(values[x["id"]])
                callee = x.get("callee") or {}
                if x.get("k") != "call" or callee.get("k") != "name" or callee.get("id") in request \
                        or callee.get("id") in _GLOBAL_CALLS:
                    continue
                found = hooks.unwrap(origins(model, file, callee, fn))
                if not found or any(o.kind not in ("func", "npm") for o in found):
                    return callee.get("id")
    return None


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
