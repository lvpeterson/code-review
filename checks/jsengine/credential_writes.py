"""A middleware that fills in the request's `authorization` header lets a request without a
credential pass the checks that read it, unless what it fills in comes from the request itself."""
from __future__ import annotations

import re

from checks.jsengine import classes
from checks.jsengine.bindings import origins, resolve_function, resolve_value
from checks.jsengine.common import is_generator, read_lines, unrun
from checks.jsengine.exprs import chain, hidden_writes, nodes
from checks.jsengine.options import walk_parents

_HEADERS = {"headers", "header"}
_HOLDERS = _HEADERS | {"cookies", "signedCookies", "query"}
_SCHEME = re.compile(r"(?i)(bearer|basic|token|jwt|apikey|api-key) ")
_ASSIGN = {"assign", "assignIn", "merge", "mergeWith", "extend", "defaults", "defaultsDeep"}
_GETTERS = {"get", "header"}
RESPONDERS = ("next", "nxt", "res", "response")  # parameters that stand beside a request
_MOUNTS = {"use", "all", "get", "post", "put", "patch", "delete", "del", "head", "options"}
# keys that lead to the headers when an object is assigned to a request or context
_LEADS = _HEADERS | {"rawHeaders", "request", "req", "ctx", "__proto__"}
_VALIDATE = {"validate", "validateAsync", "parse", "parseAsync", "attempt", "safeParse"}
_SAME_KEYS = {"prefs", "preferences", "options", "unknown", "required", "strict", "strip"}
# a TypeScript parameter property keeps what it is given
_PROPERTY = re.compile(r"\b(private|public|protected|readonly|override)\s+[\w$]|@")
_REQUEST = ((), ())  # a value: (the keys that lead into it, the properties of the request it then is)
_APPS = {"npm:express#default", "npm:koa#default"}
_LOGGING = {"trace", "debug", "info", "warn", "error", "fatal", "log", "verbose"}
_REWRITES = {"push", "pop", "shift", "unshift", "splice", "fill", "sort", "reverse", "copyWithin"}
_SETTERS = {"set", "setWith", "update"}
# a call that fills headers into what it is given
_HEADER_SETTER = re.compile(r"(?i)^(headers?|(set|add|append|put|apply|fill|inject|attach)\w*(header|authorization)\w*)$")
# `name: Type` of a parameter
_DECLARED = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\??\s*:\s*(?=([A-Za-z_$][\w$]*))")
# the hooks whose first parameter is the incoming request
_HOOKS = {"onRequest", "preParsing", "preValidation", "preHandler", "preSerialization", "onResponse"}
_MUTATORS = _ASSIGN | _SETTERS | {"defineProperty", "defineProperties", "setPrototypeOf"}


def _lower(p) -> str:
    return str(p).lower()


class _Project:
    """What the project's names hold of the incoming request, wherever it is handed, and which values
    of the request the project writes itself."""

    def __init__(self, model, contexts: dict, raw: dict):
        self.values: dict = {}  # {sym: the values it may hold}
        self.returns: dict = {}  # {(rel, function id): the values it may return}
        self.mixed: set = set()  # parameters that are also given something else
        self.nest = any(i.spec.startswith("@nestjs/") for f in model.ir.values() for i in f.imports)
        self.named_returns: dict = {}  # {name: what the functions of NestJS files with that name return}
        self.named_given: dict = {}  # {(name, position): what calls nothing resolves have given them}
        self.methods: dict = {}  # {(rel, class id): {name: its method}}
        self._by_name = None
        self.written: set = set()  # (holder, key or None) that no longer come from the client alone
        self.hits = False
        self.changed = False
        self.files = {rel: _File(self, model, rel, contexts[rel], rel in raw)
                      for rel in model.ir if not unrun(model, rel)}

    def by_name(self, name: str) -> list:
        """(file, function) of every function called `name`: a provider needs no import of NestJS."""
        if self._by_name is None:
            self._by_name = {}
            for rel, f in self.files.items():
                for g in f.model.ir[rel].functions:
                    if g.name:
                        self._by_name.setdefault(g.name, []).append((rel, g))
        return self._by_name.get(name, [])

    def add(self, table: dict, key, found) -> None:
        have = table.setdefault(key, set())
        new = {v for v in found if len(v[0]) <= 3} - have
        if new:
            have |= new
            self.changed = True

    def run(self) -> bool:
        for f in self.files.values():
            f.seed_servers()
        for _ in range(25):  # a value handed on again; it ends when nothing is new
            self.changed = False
            for f in self.files.values():
                f.flow()
            if not self.changed:
                break
        for _ in range(3):  # a written value copied into another
            before = len(self.written)
            self.hits = False
            for f in self.files.values():
                f.check()
            if len(self.written) == before:
                break
        return self.hits


class _File:
    def __init__(self, project, model, rel, contexts: set, raw: bool):
        self.project, self.model, self.rel, self.contexts = project, model, rel, contexts
        self.raw = raw  # is `request.raw` the request below it, as in Fastify?
        self.nest = any(i.spec.startswith("@nestjs/") for i in model.ir[rel].imports)
        self._defs = None
        self._syms = None
        self._members: dict = {}  # {sym: the assignments to its members, each with its function}
        self._read = None  # the syms used in another way than as a source of `Object.assign`
        self._targets: dict = {}  # {id of a call: what it runs}
        self._locals = None  # [(local name, file, imported name)] of the imports
        self._types: dict = {}  # {class id: {field: the types its constructor declares for it}}
        self._made: dict = {}  # {(class id, field): the class the field is declared as}
        self._new_fields: dict = {}  # {(class id, field, name): the method of what `new` gives the field}

    def path(self, e, fn) -> list | None:
        """The properties that lead from the incoming request or context to `e`; None when `e` is
        not part of it."""
        props = []
        while isinstance(e, dict) and e.get("k") == "member":
            if self._prototype(e, fn):
                return props[::-1]
            if e.get("prop") == "ctx":
                return props[::-1]
            props.append(self._key(e.get("computed"), fn) if e.get("prop") is None else e["prop"])
            e = e.get("obj")
        if isinstance(e, dict) and e.get("k") == "name" \
                and (e.get("id") in self.contexts or e.get("id") == "this" and is_generator(fn)):
            return props[-2::-1] if self.raw and props and props[-1] == "raw" else props[::-1]
        if isinstance(e, dict) and e.get("k") == "name" and e.get("sym") not in self.project.mixed:
            found = self.project.values.get(e.get("sym")) or set()
            given = self._definitions()[1].get(e.get("sym"))
            if len(found) == 1 and not given and not next(iter(found))[0]:
                lead = next(iter(found))[1]
                if self.raw and not lead and props and props[-1] == "raw":
                    props.pop()
                return [*lead, *props[::-1]]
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
                    if isinstance(target, dict) and target.get("k") == "member":
                        self._members.setdefault((target.get("obj") or {}).get("sym"), []).append((n, g))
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
            if base is None or not all(p in _HOLDERS | {"request", "req"} for p in base):
                return False
            args = e.get("args") or []
            holder = "cookies" if "cookies" in base else "headers"
            return not self._own(holder, self._key(args[0], fn) if args else None)
        p = self.path(e, fn)
        p = _strip(p) if p is not None else []
        return len(p) >= 2 and p[0] in _HOLDERS and not self._own(p[0], p[1])

    def _own(self, holder: str, key) -> bool:
        """Does the project itself write the value `key` of `holder`?"""
        holder = "headers" if holder == "header" else holder
        keys = {k for h, k in self.project.written if h == holder}
        return bool(keys) and (key is None or None in keys or _name(holder, key) in keys)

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
            return again(e.get("then")) and again(e.get("else"))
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
            key = next(p.get("key") for p in pattern["props"] if (p.get("value") or {}).get("sym") == sym)
            return base is not None and bool(_strip(base)) and _strip(base)[0] in _HOLDERS \
                and not self._own(_strip(base)[0], key)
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
            if self._sets_credential(e["sym"]):
                return False
            found = resolve_value(self.model, self.rel, e, fn)
            return found is not None and found[0] is not e and found[1] == self.rel \
                and found[0].get("k") == "obj" and self.client_headers(found[0], found[2], depth + 1)
        return False

    def _sets_credential(self, sym) -> bool:
        self._definitions()
        for n, fn in self._members.get(sym, ()):
            key = n["target"].get("prop") or self._key(n["target"].get("computed"), fn)
            if (key is None or _lower(key) == "authorization") and not self.client_value(n.get("value"), fn):
                return True
        return False

    # -- what `Object.assign` puts on a request ------------------------------------

    def _assigned(self, source, fn) -> list | None:
        """The (key, value) that `source` gives a request: a constant object of the file, or what a
        validation returns, its keys bounded by its input and schema. None when a key is not known or
        may lead to the headers."""
        sym = source.get("sym") if source.get("k") == "name" else None
        if not sym or self._used(sym) or any(x.sym == sym for x in self.model.ir[self.rel].exports):
            return None
        decls, given, unpacked = (d.get(sym, []) for d in self._definitions())
        if given or len(decls) + len(unpacked) != 1:
            return None
        init, taken = (decls[0].get("init"), None) if decls else (unpacked[0][1], unpacked[0][0])
        while init and init.get("k") == "await":
            init = init.get("e")
        if not init:
            return None
        if init.get("k") == "obj" and taken is None:
            props = init.get("props") or []
            if any(p.get("spread") or p.get("key") is None or p["key"] in _LEADS for p in props):
                return None
            return [(p["key"], p.get("value")) for p in props]
        callee, args = init.get("callee") or {}, init.get("args") or []
        method = callee.get("prop")
        wrapped = method in ("validate", "safeParse")  # the value is one member of the result
        if init.get("k") != "call" or method not in _VALIDATE or not args or wrapped != bool(taken) \
                or taken and not any((p.get("value") or {}).get("sym") == sym and p.get("key") in ("value", "data")
                                     for p in taken.get("props") or []):
            return None
        schema, inputs = self._schema_keys(callee.get("obj"), fn), self._keys(args[0], fn)
        if schema is None or inputs is None or (schema | inputs) & _LEADS:
            return None
        return [(key, None) for key in schema | inputs]

    def _used(self, sym) -> bool:
        if self._read is None:
            bodies = [list(nodes(g.body)) for g in self.model.ir[self.rel].functions]
            sources = {id(a) for g, body in zip(self.model.ir[self.rel].functions, bodies) for n in body
                       if n.get("k") == "call" and (c := n.get("callee") or {}) and (c.get("prop") or c.get("id")) in _ASSIGN
                       and self._outside(c, g, mutator=True) for a in (n.get("args") or [])[1:]}
            # the names a declaration binds are no use of them
            sources |= {id(m) for body in bodies for n in body if n.get("k") == "var"
                        for m in nodes(n.get("pattern"))}
            self._read = {n.get("sym") for body in bodies for n in body
                          if n.get("k") == "name" and id(n) not in sources}
        return sym in self._read

    def _init(self, e, fn) -> tuple:
        """The expression behind the name `e` and its function; `e` itself when it is no name."""
        if isinstance(e, dict) and e.get("k") == "name":
            found = resolve_value(self.model, self.rel, e, fn)
            if found is None or found[1] != self.rel or self._members.get(e.get("sym")):
                return None, fn
            return found[0], found[2]
        return e, fn

    def _schema_keys(self, e, fn, depth=0) -> set | None:
        """The keys a schema of a library allows: `Joi.object(..)`, `Joi.compile(..)`, `z.object(..)`."""
        e, fn = self._init(e, fn)
        if not isinstance(e, dict) or e.get("k") != "call" or depth > 4:
            return None
        callee, args = e.get("callee") or {}, e.get("args") or []
        if callee.get("prop") in _SAME_KEYS:
            return self._schema_keys(callee.get("obj"), fn, depth + 1)
        if callee.get("prop") in ("object", "compile") and args and self._outside(callee, fn):
            return self._keys(args[0], fn)
        return None

    def _keys(self, e, fn, depth=0) -> set | None:
        """The keys the object `e` may have: a literal, `pick(x, [..])` or `Object.keys` of one."""
        self._definitions()
        e, fn = self._init(e, fn)
        if not isinstance(e, dict) or depth > 4:
            return None
        if e.get("k") == "obj":
            props = e.get("props") or []
            if any(p.get("spread") or p.get("key") is None for p in props):
                return None
            return {p["key"] for p in props}
        callee, args = e.get("callee") or {}, e.get("args") or []
        if e.get("k") != "call" or len(args) != 2 or not self._is_pick(callee, fn):
            return None
        names, fn = self._init(args[1], fn)
        if names and names.get("k") == "call" and (names.get("callee") or {}).get("prop") == "keys" \
                and ((names["callee"].get("obj") or {}).get("id"), len(names.get("args") or [])) == ("Object", 1):
            return self._keys(names["args"][0], fn, depth + 1)
        if not names or names.get("k") != "arr" or any(x.get("k") != "str" for x in names.get("items") or []):
            return None
        return {x.get("v") for x in names.get("items") or []}

    def _is_pick(self, callee, fn) -> bool:
        """Is `callee` lodash `pick`, or a function of the project that copies the named keys:
        `(object, keys) => keys.reduce((out, key) => { out[key] = object[key]; return out }, {})`?"""
        hit = resolve_function(self.model, self.rel, callee, fn)
        if not hit:
            name = callee.get("prop") or callee.get("id")
            return name == "pick" and self._from_package(callee, fn)
        rel, g = hit
        returned = [n.get("e") or {} for n in nodes(g.body) if n.get("k") == "return"]
        if len(g.params) != 2 or len(returned) != 1:
            return False
        target, args = returned[0].get("callee") or {}, returned[0].get("args") or []
        if target.get("prop") != "reduce" or (target.get("obj") or {}).get("id") != g.params[1].name \
                or len(args) != 2 or args[0].get("k") != "func" or args[1].get("k") != "obj" or args[1].get("props"):
            return False
        step = self.model.ir[rel].function(args[0].get("ref"))
        writes = [n.get("target") or {} for n in nodes(step.body) if n.get("k") in ("assign", "assignx")]
        out, key = (p.name for p in step.params[:2])
        given = [a for n in nodes(step.body) if n.get("k") in ("call", "new") for a in n.get("args") or []]
        return not any(a.get("id") == out for a in given) and all(t.get("prop") is None and (t.get("obj") or {}).get("id") == out
                   and (t.get("computed") or {}).get("id") == key for t in writes)

    # -- what a call runs ----------------------------------------------------------

    def _target(self, call, fn) -> tuple | None:
        """(file, function) that `call` (or `new`) runs: a first-party function, or a constructor or
        method of a class of the project. () when a class takes what it is given nowhere."""
        if id(call) not in self._targets:
            self._targets[id(call)] = self._resolve_target(call, fn)
        return self._targets[id(call)]

    def _unfollowed(self, call, hit) -> str | None:
        """The name of the method call `call` of a NestJS file when what it runs is not known, or has
        no body: any method of that name may be the one. So it is for a method of a field: a provider
        may put another class in place of the declared one."""
        callee = call.get("callee") or {}
        name = callee.get("prop")
        injected = ((callee.get("obj") or {}).get("obj") or {}).get("id") == "this"
        if not self.nest or call.get("k") != "call" or not name or hit and hit[1].body and not injected:
            return None
        root = _root(callee)
        sym = root.get("sym") or ""
        if root.get("k") == "name" and root.get("id") not in ("this", "super") and (not sym or sym.startswith("npm:")):
            return None  # a global or a package
        return name

    def _hand_by_name(self, call, hit, found: list) -> None:
        """Give the arguments of a method call that nothing resolves to every function of its name."""
        name = self._unfollowed(call, hit)
        for i, values in enumerate(found if name else []):
            given = self.project.named_given.setdefault((name, i), set())
            new = values - given
            if new:
                given |= new
                for rel, g in self.project.by_name(name):
                    self._bind_param(rel, g, i, new)

    def _resolve_target(self, call, fn) -> tuple | None:
        callee = call.get("callee") or {}
        hit = resolve_function(self.model, self.rel, callee, fn)
        if hit:
            return hit
        if call.get("k") == "new":
            return self._constructor(callee, fn)
        obj, name = callee.get("obj") or {}, callee.get("prop")
        cls = classes._enclosing(self.model, self.rel, fn) if name else None
        if cls is None:
            return None
        if obj.get("k") == "name" and obj.get("id") == "this":
            # an arrow function in a field is bound to its object, however it is handed on
            bound = fn.arrow and any(x.get("name") == fn.name for x in cls.fields)
            own = self._nest_method(cls, name) if self.nest else None
            if own:
                return own
            found = classes.member(self.model, self.rel, cls, name) \
                if bound and not classes._overridden(self.model, self.rel, cls, name) \
                else classes.this_member(self.model, self.rel, cls, name, fn)
            if found[0] == "method":
                return found[1], found[2]
            if found[0] == "field" and found[2].get("k") == "func":
                return found[1], self.model.ir[found[1]].function(found[2].get("ref"))
        elif (obj.get("obj") or {}).get("id") == "this" and obj.get("prop"):
            return (self.nest and self._injected_method(cls, obj["prop"], name)) \
                or self._method_of_field(cls, obj["prop"], name)
        return None

    def _nest_method(self, cls, name) -> tuple | None:
        """The method `name` written in `cls`, decorated as its class is in NestJS or not: a write is
        looked for here, not a proof."""
        return self._method_in(self.rel, cls, name)

    def _injected_method(self, cls, field, name) -> tuple | None:
        """The method `name` of the class of the project that is declared as the type of the
        constructor parameter `field`: what the NestJS container gives."""
        key = (id(cls), field)
        if key not in self._made:
            self._made[key] = self._declared_class(cls, field)
        made = self._made[key]
        return self._method_in(*made, name) if made else None

    def _declared_class(self, cls, field) -> tuple | None:
        """(file, class) declared as the type of the constructor parameter `field`."""
        f = self.model.ir[self.rel]
        if self._locals is None:
            self._locals = [(n["local"], i.resolved, n.get("imported")) for i in f.imports
                            for n in i.names if n.get("local") and i.resolved in self.model.ir]
        kinds = self._field_types(cls).get(str(field), ())
        for local, rel, imported in self._locals:
            if local in kinds:
                for made in self.model.ir[rel].classes:
                    if made.name == imported:
                        return rel, made
        return next(((self.rel, made) for made in f.classes if made.name in kinds), None)

    def _field_types(self, cls) -> dict:
        """{name: the types written after it in the constructor of `cls`}."""
        if id(cls) not in self._types:
            types = self._types[id(cls)] = {}
            lines = read_lines(self.model, self.rel)
            for g in map(self.model.ir[self.rel].function, cls.methods):
                if g is not None and g.name in (None, "constructor") and g.line > 0:
                    for name, kind in _DECLARED.findall("\n".join(lines[g.line - 1:g.end_line or g.line])):
                        types.setdefault(name, set()).add(kind)
        return self._types[id(cls)]

    def _method_in(self, rel, cls, name) -> tuple | None:
        key = (rel, id(cls))
        if key not in self.project.methods:
            f = self.model.ir[rel]
            self.project.methods[key] = {g.name: g for m in cls.methods if (g := f.function(m)) is not None}
        found = self.project.methods[key].get(name)
        return (rel, found) if found else None

    def _class(self, callee, fn) -> tuple | None:
        found = origins(self.model, self.rel, callee, fn)
        return classes.find_class(self.model, found[0]) if len(found) == 1 else None

    def _plain_class(self, rel, cls) -> bool:
        return cls.extends is None and not cls.decorators and not hidden_writes(self.model) \
            and not classes._subclasses(self.model, rel, cls) \
            and classes._EVERY not in classes._self_writes(self.model, rel, cls) \
            and not self._hands_on_this(rel, cls)

    def _hands_on_this(self, rel, cls) -> bool:
        """Does a method of `cls` use `this` in another way than to reach a member: what it is given
        to, `Object.assign` among it, may replace one."""
        for g in self.model.ir[rel].functions:
            if classes._enclosing(self.model, rel, g) is cls:
                for n, parent, _ in walk_parents(g.body):
                    if n.get("k") == "name" and n.get("id") == "this" \
                            and not (parent and parent.get("k") == "member" and parent.get("obj") is n):
                        return True
        return False

    def _method_of_field(self, cls, field, name) -> tuple | None:
        """The method `name` of the class of `this.field`, when `new` in the declaration or the
        constructor of `cls` is all the field is ever given and only its members are called."""
        key = (id(cls), field, name)
        if key not in self._new_fields:
            self._new_fields[key] = self._made_by_new(cls, field, name)
        return self._new_fields[key]

    def _made_by_new(self, cls, field, name) -> tuple | None:
        f = self.model.ir[self.rel]
        values = [(x.get("init"), f.function(f.top)) for x in cls.fields if x.get("name") == field]
        for rel, other in self.model.ir.items():
            for g in other.functions:
                for n, parent, grand in walk_parents(g.body):
                    target = n.get("target") or {}
                    if n.get("k") in ("assign", "assignx") and target.get("prop") in (field, name):
                        if rel != self.rel or target["prop"] != field or g.name is not None or g.class_ != cls.name:
                            return None
                        values.append((n.get("value"), g))
                    elif n.get("k") == "member" and n.get("prop") == field \
                            and not (parent and parent.get("k") in ("assign", "assignx") and parent.get("target") is n) \
                            and not (grand and grand.get("k") == "call" and grand.get("callee") is parent):
                        return None
        if len(values) != 1 or not self._plain_class(self.rel, cls):
            return None
        value, g = values[0]
        hit = self._class(value.get("callee") or {}, g) if value and value.get("k") == "new" else None
        if not hit or not self._plain_class(*hit):
            return None
        rel, made = hit
        own = [m for m in (self.model.ir[rel].function(x) for x in made.methods) if m and m.name == name]
        return (rel, own[0]) if len(own) == 1 else None

    def _constructor(self, callee, fn) -> tuple | None:
        hit = self._class(callee, fn)
        if not hit:
            return None
        rel, cls = hit
        if cls.extends is not None or cls.decorators or hidden_writes(self.model):
            return None
        f = self.model.ir[rel]
        own = [g for g in (f.function(m) for m in cls.methods) if g and g.name is None]  # the constructor is unnamed
        if not own:
            return ()
        g = own[0]
        if len(own) > 1 or any(n.get("k") == "func" or n.get("id") == "arguments"
                               or n.get("k") == "return" and n.get("e") for n in nodes(g.body)):
            return None
        if rel.endswith(("ts", "tsx")):
            lines = (self.model.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            if _PROPERTY.search("\n".join(lines[g.line - 1:g.end_line or g.line])):
                return None
        return rel, g

    # -- where the request goes --------------------------------------------------

    def _prototype(self, e, fn) -> bool:
        """Is `e` the `request` or `context` of an app: the prototype of every request or context?"""
        base = e.get("obj") or {}
        if e.get("prop") == "request" and base.get("k") == "member" and base.get("prop") == "context":
            base = base.get("obj") or {}
        elif e.get("prop") not in ("request", "context"):
            return False
        if base.get("k") == "member":
            return base.get("prop") == "app"
        return base.get("k") == "name" and (base.get("id") == "app" or bool(base.get("sym")) and any(
            o.key in _APPS for o in origins(self.model, self.rel, base, fn)))

    def held(self, e, fn, depth=0) -> set:
        """The values of the request `e` may be, or hold."""
        if not isinstance(e, dict) or depth > 8:
            return set()
        again = lambda x: self.held(x, fn, depth + 1)  # noqa: E731
        k = e.get("k")
        if k == "name":
            found = set(self.project.values.get(e.get("sym")) or ())
            if e.get("id") in self.contexts or e.get("id") == "this" and is_generator(fn):
                found.add(_REQUEST)
            return found
        if k == "member":
            if e.get("prop") == "ctx" or self._prototype(e, fn):
                return {_REQUEST}
            base = again(e.get("obj"))
            if not base:
                return set()
            return _member(base, self._key(e.get("computed"), fn) if e.get("prop") is None else e["prop"], self.raw)
        if k == "await":
            return again(e.get("e"))
        if k == "bin" and e.get("op") in ("||", "??", "&&"):
            return again(e.get("r")) | (again(e.get("l")) if e["op"] != "&&" else set())
        if k == "cond":
            return again(e.get("then")) | again(e.get("else"))
        if k == "assignx":
            return again(e.get("value"))
        if k == "seq":
            return again((e.get("items") or [None])[-1])
        if k == "obj":
            props = e.get("props") or []
            own = {pr.get("key") for pr in props}
            found = set()
            for pr in props:
                inner = again(pr.get("value"))
                if pr.get("spread"):  # a copy, though what a copy of the request holds is the same
                    found |= {v for v in inner if v[0] or v == _REQUEST and not own & _HEADERS}
                elif pr.get("key") is not None:
                    found |= {((pr["key"], *box), path) for box, path in inner}
            return found
        if k == "call":
            callee, args = e.get("callee") or {}, e.get("args") or []
            if self.project.nest and self._of_context(callee, args, fn):
                return {_REQUEST}
            if self.nest and callee.get("prop") == "getArgs" and not args:
                return {(("0",), ())}
            if callee.get("prop") in _ASSIGN and args:
                return again(args[0])
            if self.project.returns:
                hit = self._target(e, fn)
                found = set(self.project.returns.get((hit[0], hit[1].id)) or ()) if hit else set()
                name = self._unfollowed(e, hit)
                return found | (self.project.named_returns.get(name) or set()) if name else found
        return set()

    def _sym(self, fn, name) -> str | None:
        """The sym of the parameter `name` of `fn`, as the names in its body carry it."""
        if self._syms is None:
            self._syms = {}
            for g in self.model.ir[self.rel].functions:
                for n in nodes(g.body):
                    if n.get("k") == "name" and n.get("sym"):
                        self._syms.setdefault(n.get("id"), set()).add(n["sym"])
        lines = [(int(s.rsplit("@", 1)[1]), s) for s in self._syms.get(name, ())
                 if s.startswith(f"{self.rel}#{name}@")]
        return min((x for x in lines if fn.line <= x[0] <= (fn.end_line or fn.line)), default=(0, None))[1]

    def _bind(self, target, found: set, fn) -> None:
        """Give the values `found` to the name or pattern `target`."""
        k = target.get("k") if isinstance(target, dict) else None
        if not found:
            return
        if k == "name" and target.get("sym"):
            self.project.add(self.project.values, target["sym"], found)
        elif k == "assignx":
            self._bind(target.get("target"), found, fn)
        elif k == "arr":  # `const [req] = context.getArgs()`
            for i, item in enumerate(target.get("items") or []):
                self._bind(item, _member(found, str(i), self.raw), fn)
        elif k == "obj":
            props = target.get("props") or []
            taken = {pr.get("key") for pr in props if not pr.get("spread")}
            for pr in props:
                value = pr.get("value") or {}
                if pr.get("spread"):
                    value = value.get("e") if value.get("k") == "spread" else value
                    self._bind(value, {v for v in found if v == _REQUEST and not taken & _HEADERS}, fn)
                else:
                    key = self._key(pr.get("computed"), fn) if pr.get("key") is None else pr["key"]
                    self._bind(value, _member(found, key, self.raw), fn)

    def _bind_param(self, rel, fn, i, found: set) -> None:
        """Give `found` to the parameter `i` of the function `fn` of the file `rel`."""
        other = self.project.files.get(rel)
        if other is None or i >= len(fn.params):
            return
        param = fn.params[i]
        if param.pattern:
            other._bind(param.pattern, found, fn)
        elif param.name:
            sym = other._sym(fn, param.name)
            if sym and found:
                self.project.add(self.project.values, sym, found)
            elif sym:
                self.project.mixed.add(sym)

    def seed_servers(self) -> None:
        """A middleware that takes its request apart, and what an HTTP server or an app, router or
        route is given to run, whatever its parameters are called."""
        for fn in self.model.ir[self.rel].functions:
            # a middleware class that takes its request apart, whatever stands beside it
            if fn.params and fn.params[0].pattern and (self.nest and fn.name == "use"
                                                       or any(p.name in RESPONDERS for p in fn.params[1:])):
                self._bind_param(self.rel, fn, 0, {_REQUEST})
            for n in nodes(fn.body):
                callee, args = n.get("callee") or {}, n.get("args") or []
                name = callee.get("prop") or callee.get("id")
                if n.get("k") != "call":
                    continue
                if self.nest:
                    self._seed_hooks(name, callee, args, fn)
                server = name == "createServer" or name == "on" and args and args[0].get("v") == "request"
                # `client.interceptors.request.use` is given what goes out
                outgoing = chain(callee)[1][-3:] in (("interceptors", "request", "use"),
                                                     ("interceptors", "response", "use"))
                if not (server or callee.get("prop") in _MOUNTS and not outgoing):
                    continue
                for a in args:
                    for rel, g in self._functions(a, fn):
                        if not server and name != "use" and len(g.params) < 2:
                            continue  # `https.get(url, (answer) => ..)`
                        # of four parameters given to `use` the first is the error
                        at = 1 if name == "use" and len(g.params) == 4 else 0
                        self._bind_param(rel, g, at, {_REQUEST})

    def _seed_hooks(self, name, callee, args: list, fn) -> None:
        """The first parameter of a function given to `addHook('onRequest', ..)` or to the
        `apply(..)` of a middleware consumer."""
        if name == "addHook" and len(args) > 1 and (args[0].get("k") != "str" or args[0].get("v") in _HOOKS):
            given = args[1:]
        elif name == "apply" and (callee.get("obj") or {}).get("k") == "name":
            given = args
        else:
            return
        for a in given:
            for rel, g in self._functions(a, fn):
                self._bind_param(rel, g, 0, {_REQUEST})

    def _functions(self, e, fn, depth=0):
        """(file, function) of every function `e` stands for: itself, by name, in an array, or
        returned by a factory."""
        if not isinstance(e, dict) or depth > 5:
            return
        k = e.get("k")
        if k == "func":
            yield self.rel, self.model.ir[self.rel].function(e.get("ref"))
            return
        parts = {"arr": e.get("items"), "spread": [e.get("e")], "cond": [e.get("then"), e.get("else")],
                 "bin": [e.get("l"), e.get("r")]}.get(k)
        if parts is not None:
            for part in parts or []:
                yield from self._functions(part, fn, depth + 1)
            return
        if k == "call":
            callee = e.get("callee") or {}
            if callee.get("prop") == "bind":
                yield from self._functions(callee.get("obj"), fn, depth + 1)
                return
            hit = resolve_function(self.model, self.rel, callee, fn)
            other = hit and self.project.files.get(hit[0])
            for n in nodes(hit[1].body) if other else ():
                if n.get("k") == "return":
                    yield from other._functions(n.get("e"), hit[1], depth + 1)
        elif k in ("name", "member"):
            hit = resolve_function(self.model, self.rel, e, fn)
            if hit:
                yield hit
                return
            found = resolve_value(self.model, self.rel, e, fn, deep=True)
            other = found and self.project.files.get(found[1])
            if other and found[0] is not e and found[0].get("k") in ("arr", "call", "cond", "bin"):
                yield from other._functions(found[0], found[2], depth + 1)

    def flow(self) -> None:
        """Follow the values through declarations, assignments, arguments and returns."""
        for fn in self.model.ir[self.rel].functions:
            for n in nodes(fn.body):
                k = n.get("k")
                if k == "var":
                    target = n.get("pattern") or {"k": "name", "sym": n.get("sym")}
                    self._bind(target, self.held(n.get("init"), fn), fn)
                elif k in ("assign", "assignx"):
                    target, found = n.get("target") or {}, self.held(n.get("value"), fn)
                    if target.get("k") != "member":
                        self._bind(target, found, fn)
                    elif self._local(target.get("obj")):  # an object built here holds it
                        key = target["prop"] if target.get("prop") is not None \
                            else self._key(target.get("computed"), fn)
                        self._bind(target["obj"], {((key, *box), path) for box, path in found}, fn)
                elif k == "return" and n.get("e"):
                    found = self.held(n["e"], fn)
                    if found:
                        self.project.add(self.project.returns, (self.rel, fn.id), found)
                        if self.nest and fn.name:
                            self.project.add(self.project.named_returns, fn.name, found)
                elif k in ("call", "new") and n.get("args"):
                    found = [self.held(a, fn) for a in n["args"]]
                    hit = self._target(n, fn) if any(found) or self.project.values else None
                    for i, values in enumerate(found if hit else []):
                        self._bind_param(*hit, i, values)
                    if any(found):
                        self._hand_by_name(n, hit, found)

    def _local(self, e) -> bool:
        """Is `e` an object that a variable of this file builds, and no part of the request?"""
        if not isinstance(e, dict) or e.get("k") != "name" or e.get("id") in self.contexts:
            return False
        decls = self._definitions()[0].get(e.get("sym"))
        return bool(decls) and all(self._new_object(d.get("init")) for d in decls)

    def _new_object(self, init) -> bool:
        """Is `init` nothing, a literal, or what a call or `new` gives: not a module, and not taken
        from the request or context?"""
        while init and init.get("k") == "await":
            init = init.get("e")
        if not init or init.get("k") in ("obj", "new"):
            return True
        root = init.get("callee") or {}
        while root.get("k") in ("member", "call"):
            root = root.get("obj") or root.get("callee") or {}
        return init.get("k") == "call" and root.get("id") not in self.contexts | {"require"}

    def _from_package(self, e, fn) -> bool:
        def library(o):
            return o is not None and (o.kind == "npm" or o.kind in ("call", "new") and o.key.startswith("npm:")
                                      or o.kind in ("method", "prop") and library(o.base))

        found = origins(self.model, self.rel, e, fn)
        return bool(found) and all(library(o) for o in found)

    def _outside(self, callee, fn, mutator=False) -> bool:
        """Is `callee` code of a package or a global, or a logger or the response: nothing that makes
        up a credential for this app? With `mutator`, a member of the request or response is not."""
        root = callee
        while isinstance(root, dict) and root.get("k") in ("member", "call", "new", "await"):
            root = root.get("obj") or root.get("callee") or root.get("e")
        if callee.get("prop") in _LOGGING or (root or {}).get("k") != "name":
            return True
        name, sym = root.get("id"), root.get("sym")
        if name in self.contexts | {"res", "response", "reply"}:
            return not mutator
        if not sym and name not in ("this", "super"):
            return True
        if (sym or "").startswith("npm:"):
            return True
        if mutator:  # a second name for `Object.assign` and the like
            decls, _, unpacked = (d.get(sym, []) for d in self._definitions())
            for init in [d.get("init") for d in decls] + [init for _, init in unpacked]:
                base = chain(init)[0] or {}
                if base.get("id") in ("Object", "Reflect") and not base.get("sym"):
                    return True
        return any(self._from_package(x, fn) for x in (callee.get("obj"), root) if x and x.get("id") != "this")

    def _of_context(self, callee, args, fn) -> bool:
        """May the call hand out the request of a NestJS execution context or socket, or the context
        of a resolver that holds it?"""
        prop = callee.get("prop") or callee.get("id")
        if prop == "getRequest":  # however the HTTP host is held or taken apart
            # a guard of passport gives it for the context it is handed
            return not args or (callee.get("obj") or {}).get("id") in ("this", "super")
        if callee.get("k") != "member":
            return False
        if prop == "getArgByIndex":
            index = self._init(args[0], fn)[0] if args else None
            return bool(args) and ((index or {}).get("k") != "num" or index.get("v") == 0)
        if prop == "getClient":
            host = self._init(callee.get("obj"), fn)[0] or {}
            return not args and (host.get("callee") or {}).get("prop") == "switchToWs"
        return prop == "getContext" and not args

    # -- writes ------------------------------------------------------------------

    def _write(self, path: tuple, value, fn) -> None:
        """`value` is written at `path` of the request."""
        p = _strip(list(path))
        if not p:
            return
        # does it give the request a credential it was not sent with?
        if p[0] == "rawHeaders" \
                or p[0] in _HEADERS and len(p) == 1 and not self.client_headers(value, fn) \
                or p[0] in _HEADERS and len(p) == 2 and (p[1] is None or _lower(p[1]) == "authorization") \
                and not self.client_value(value, fn):
            self.project.hits = True
        holder = "headers" if p[0] == "header" else p[0]
        if holder not in _HOLDERS or len(p) > 2:
            return
        if len(p) == 2:
            # `authorization` among the headers is judged above; in a NestJS project a cookie of that
            # name is a value like any other
            if not (p[1] and _lower(p[1]) == "authorization" and (holder == "headers" or not self.project.nest)) \
                    and not self.client_value(value, fn):
                self.project.written.add((holder, _name(holder, p[1])))
        elif isinstance(value, dict) and value.get("k") == "obj":
            for pr in value.get("props") or []:
                if not pr.get("spread") and not self.client_value(pr.get("value"), fn):
                    self.project.written.add((holder, _name(holder, pr.get("key"))))
        elif not (self.client_headers(value, fn) or value and value.get("k") == "call"
                  and self._outside(value.get("callee") or {}, fn)):
            self.project.written.add((holder, None))

    def _mutates(self, name, args, fn) -> None:
        """`Object.assign`, `Object.defineProperty`, a lodash `set` and the like."""
        for box, path in self.held(args[0], fn):
            p = tuple(_strip(list(path)))
            if box or p and p[0] not in _HOLDERS | {"rawHeaders"}:
                continue
            unsafe = False
            if name in _ASSIGN:
                for source in args[1:]:
                    if p:
                        self._write(p, source, fn)
                    elif source.get("k") != "obj":
                        pairs = self._assigned(source, fn)
                        unsafe = unsafe or pairs is None
                        for key, value in pairs or []:
                            self._write((key,), value, fn)
                    else:
                        for pr in source.get("props") or []:
                            if pr.get("spread") or pr.get("key") is None:
                                unsafe = True
                            else:
                                self._write((pr["key"],), pr.get("value"), fn)
            elif name in _SETTERS and len(args) > 2:
                key = args[1]
                parts = [x.get("v") for x in key.get("items") or []] if key.get("k") == "arr" \
                    else [self._key(key, fn)]
                if None in parts:
                    unsafe = not p or p[0] in _HEADERS
                else:
                    self._write((*p, *".".join(map(str, parts)).split(".")),
                                None if name == "update" else args[2], fn)
            elif name == "defineProperty" and len(args) > 2:
                self._write((*p, self._key(args[1], fn)), _described(args[2]), fn)
            elif name == "defineProperties":
                unsafe = args[1].get("k") != "obj"
                for pr in args[1].get("props") or []:
                    self._write((*p, pr.get("key")), _described(pr.get("value")), fn)
            elif name == "setPrototypeOf":
                unsafe = not p or p[0] in _HEADERS
            if unsafe:
                self.project.hits = True

    def _escapes(self, found: set) -> bool:
        """Do the values hold the headers object?"""
        return any(_strip(list(path)) in (["headers"], ["header"], ["rawHeaders"]) for _, path in found)

    def check(self) -> None:
        for fn in self.model.ir[self.rel].functions:
            for n, parent, _ in walk_parents(fn.body):
                k = n.get("k")
                if k in ("assign", "assignx"):
                    self._check_write(n, fn)
                elif k == "arr" and self._escapes(set().union(*(self.held(x, fn) for x in n.get("items") or []))):
                    if not (parent and parent.get("k") == "call" and self._outside(parent.get("callee") or {}, fn)
                            or parent and self.nest and _this_call(parent)):
                        self.project.hits = True
                elif k in ("call", "new"):
                    self._check_call(n, parent, fn)

    def _check_write(self, n, fn) -> None:
        target = n.get("target") or {}
        if target.get("k") != "member":
            return
        key = self._key(target.get("computed"), fn) if target.get("prop") is None else target["prop"]
        obj = target.get("obj") or {}
        if obj.get("prop") == "body" and _REQUEST in self.held(obj.get("obj"), fn) \
                and not self.client_value(n.get("value"), fn):
            self.project.written.add(("body", key))
        # all cookies swapped for other ones, whatever made them
        if key in ("cookies", "signedCookies") and _REQUEST in self.held(obj, fn) \
                and not self.client_headers(n.get("value"), fn):
            self.project.written.add(("replaced", key))
        headers = False  # is it the headers themselves that are replaced?
        for box, path in self.held(target.get("obj"), fn):
            if not box:
                self._write((*path, key), n.get("value"), fn)
                headers = headers or _strip([*path, key]) in (["headers"], ["header"])
        # the headers kept where they are not followed
        if not headers and key != "body" and not self._local(target.get("obj")) \
                and self._escapes(self.held(n.get("value"), fn)):
            self.project.hits = True

    def _names_headers(self, args: list, fn) -> bool:
        """Does an argument, or the value it is a name of, spell the headers as a key or at the start of a path?"""
        held = [resolve_value(self.model, self.rel, a, fn) for a in args if a.get("k") == "name"]
        return any(str(name).split(".")[0] in _HEADERS | {"rawHeaders"}
                   for n in nodes([args, [h[0] for h in held if h]])
                   for name in (n.get("key"), n.get("v") if n.get("k") == "str" else None))

    def _kept_by_project(self, call, parent, fn) -> bool:
        """In a file of NestJS: is what `call` is given kept by the project's own objects? That is a
        call of something reached from `this` that sets no header, or an object of a class of the
        project that only such calls are given. The project's methods are followed by their names."""
        if not self.nest:
            return False
        if call.get("k") == "call":
            return _this_call(call) and not _HEADER_SETTER.match((call.get("callee") or {}).get("prop") or "")
        if not parent or self._class(call.get("callee") or {}, fn) is None:
            return False
        if parent.get("k") == "return" or _this_call(parent):
            return True
        sym = parent.get("sym") if parent.get("k") == "var" else None
        if not sym:
            return False
        uses = [(n, above) for n, above, _ in walk_parents(fn.body) if n.get("k") == "name" and n.get("sym") == sym]
        return all(above and (above.get("k") == "return" or _this_call(above) and n is not above.get("callee"))
                   for n, above in uses)

    def _check_call(self, call, parent, fn) -> None:
        callee, args = call.get("callee") or {}, call.get("args") or []
        name = callee.get("prop") if callee.get("k") == "member" else callee.get("id")
        if name in _REWRITES and any(not box and _strip(list(path))[:1] == ["rawHeaders"]
                                     for box, path in self.held(callee.get("obj"), fn)):
            self.project.hits = True
        found = set()
        for a in args:
            found |= self.held(a.get("e") if a.get("k") == "spread" else a, fn)
        if not found or self._target(call, fn) is not None:
            return  # nothing of the request, or followed into the function
        # a setter that cannot be read counts when it is told about the headers
        if name in _MUTATORS and len(args) > 1 and (self._outside(callee, fn, mutator=True)
                                                    or self._names_headers(args[1:], fn)):
            self._mutates(name, args, fn)
            if name in _ASSIGN and args[0].get("id") == "this" and self._escapes(found):
                self.project.hits = True
            if self.held(args[0], fn):
                return
        if self._escapes(found) and not self._outside(callee, fn) and not self._kept_by_project(call, parent, fn):
            self.project.hits = True


def _root(e) -> dict:
    """What a chain of members and calls starts from."""
    while isinstance(e, dict) and e.get("k") in ("member", "call", "new", "await"):
        e = e.get("obj") or e.get("callee") or e.get("e")
    return e or {}


def _this_call(e) -> bool:
    """Is `e` a call of something reached from `this`?"""
    callee = e.get("callee") or {}
    root = _root(callee)
    return e.get("k") == "call" and callee.get("k") == "member" and root.get("id") == "this" and not root.get("sym")


def _member(found: set, key, raw: bool) -> set:
    """The member `key` (None: not known) of each of the values `found`."""
    out = set()
    for box, path in found:
        if box:
            if key is None or key == box[0]:
                out.add((box[1:], path))
        elif not path and (key in ("request", "req", "ctx") or raw and key == "raw"):
            out.add(_REQUEST)
        elif not path and key in _HOLDERS | {"rawHeaders"}:
            out.add(((), (key,)))
    return out


def _described(descriptor):
    """The value a property descriptor gives; None when it is not one that can be read."""
    for pr in (descriptor or {}).get("props") or []:
        if pr.get("key") == "value":
            return pr.get("value")
    return None


def _name(holder: str, key):
    return _lower(key) if key is not None and holder == "headers" else key


def _strip(path: list) -> list:
    """`path` without the leading `request` / `req` of a context."""
    i = 0
    while i < len(path) and path[i] in ("request", "req"):
        i += 1
    return path[i:]


def written(model, contexts: dict, raw: dict | None = None, seen: set | None = None) -> bool:
    """Does the project fill in the `authorization` header of an incoming request? `contexts`:
    {file: the names that are taken for a request or context there}; `raw`: {file: ..} of the files
    where the request also has a `raw` request. `seen` is given the (holder, key) of every header,
    cookie, query and body value of a request that the project writes itself."""
    project = _Project(model, contexts, raw or {})
    hits = project.run()
    if seen is not None:
        seen |= project.written
    return hits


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
