"""Three-state auth for NestJS routes (see `routes_nestjs` for the routes, apps and modules).

A route is covered by the `@UseGuards` guards of its method and classes, by the guards of `APP_GUARD`
providers in modules the app surely loads, and by `useGlobalGuards()` calls that surely run before the
app listens. All of them must let the request go on, so one guard that is proven to refuse is enough.

A guard is judged by what it is:

* `AuthGuard(..)` of `@nestjs/passport` and classes that extend it, by the passport strategies they name;
* any other first-party class, by its `canActivate`: the interpreter of `flow.py` reads it as a function
  that refuses by returning something falsy or by throwing, and every other way to end it must be proven.
  A skip on route metadata (`Reflector`) is decided for the route before the function is read;
* a guard from another package proves nothing.

`app.use()` middleware and `consumer.apply()` middleware run before every guard. Nothing here says a
route is protected on the word of a name: protection comes from proof only.
"""
from __future__ import annotations

import dataclasses
import re

from checks.jsengine import auth, classes, flow, inventory, keys, objuse, passport_reg, verifiers
from checks.jsengine.auth import AuthState, _Cls
from checks.jsengine.bindings import origins, resolve_objects, resolve_value
from checks.jsengine.classes import classes_of, find_class
from checks.jsengine.common import call_sites, read_lines, unrun
from checks.jsengine.exprs import (assigned_names, chain, declared_names, falsy_literal, hidden_writes, is_name,
                                   literal_bool, nodes, prop_of, proving, text, unwrap_await)
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.options import UNREADABLE, option_sets
from checks.jsengine.routes_nestjs import (_COMMON, _GUARDS, NestContext, _app_sites, _class_decos, _conditional,
                                           _Graph, _lineage, _methods, _mutated, _object, _origins, _returns,
                                           _started_before, _starts, _strings, _symbol, _top, _value, _Walker, NestApp,
                                           _scope, _adapter)
from core.models import Route

_CORE = "npm:@nestjs/core#"
_APP_GUARD = _CORE + "APP_GUARD"
_AUTH_GUARD = "npm:@nestjs/passport#AuthGuard"
_STRATEGY = "npm:@nestjs/passport#PassportStrategy"
_JWT_SERVICE = "npm:@nestjs/jwt#JwtService"
_CONFIG_SERVICE = "npm:@nestjs/config#ConfigService"
_JWT_MODULE = "npm:@nestjs/jwt#JwtModule."
_PASSPORT_MODULE = "npm:@nestjs/passport#PassportModule.register"
_SET_METADATA = _COMMON + "SetMetadata"
_METADATA_WRITES = {"defineMetadata", "deleteMetadata", "metadata"}
_THROTTLER = "npm:@nestjs/throttler#ThrottlerGuard"
_GUARD_NAMES = {"canActivate", "handleRequest", "getRequest", "getAuthenticateOptions"}
_STRATEGY_OWN = {"authenticate", "success", "fail", "error", "pass", "redirect"}
# decorators of these packages write metadata under keys of their own only
_QUIET_PACKAGES = ("@nestjs/", "class-validator", "class-transformer")
_FLAGS = ("decorator_unverified", "decorator_conflict", "base_unresolved", "method_dynamic", "router_unresolved")
_CREDENTIAL = re.compile(r"(?i)auth|token|key|secret|session|jwt|cookie|password|signature")
_PROVIDER_KEYS = {"provide", "useClass", "useExisting", "useValue", "useFactory"}
_FILLS = "the project writes a request's credentials itself, so they may be filled in"
_COOKIES = ("cookies", "signedCookies")
_JWT_MODULE_KEYS = {"secret", "publicKey", "privateKey", "signOptions", "verifyOptions", "global"}
_DEPTH = 6
_QUOTED_OR_COMMENT = re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`|/\*.*?\*/|//[^\n]*""", re.S)

_ABSENT = ("absent",)
_UNREAD = ("unread",)
_UNDEFINED = ("undefined",)  # stored, so no base class is asked, but no value of the target


def _unknown(why: str, files=()) -> _Cls:
    return _Cls("unknown", why, files=list(files))


# -- facts of the whole project ----------------------------------------------------

def _product(model):
    for rel, f in model.ir.items():
        if not unrun(model, rel):
            yield rel, f


class _Facts:
    """What the whole project does that changes what a guard can be trusted for."""

    def __init__(self, model):
        self.filled = None          # why the request may be filled in
        self.password_filled = False
        self.cookie_filled = False  # a cookie of the request is written
        self.guards_key = False     # the metadata that lists a route's guards is written
        self.rewritten_providers = False
        self.patched: set = set()   # names of classes that are written
        self.patched_members = False
        self.jwt_fields: set = set()  # property names written on something other than `this`
        self.imperative: list = []  # (key or None) of metadata written by calls
        self.provided: set = set()  # classes or tokens a provider object replaces
        self.hybrid = False
        self.jwt_regs: list = []    # (rel, fn, call, method)
        self.default_strategy: list = []
        for rel, f in _product(model):
            for fn in f.functions:
                for n in nodes(fn.body):
                    self._node(model, rel, fn, n)
                for c in iter_calls(fn):
                    self._call(model, rel, fn, c)
            for cls in f.classes:
                for d in [*cls.decorators, *(x for fid in cls.methods for x in (f.function(fid).decorators
                                                                                if f.function(fid) else []))]:
                    top = _scope(model, rel, cls.line)
                    if d.get("args") and self._is_set_metadata(model, rel, top, d.get("callee") or {}) \
                            and self._guards_key(model, rel, top, d["args"][0]):
                        self.guards_key = True
                    for n in nodes([d.get("args") or []]):
                        if n.get("k") == "obj":
                            self._provider(model, rel, _scope(model, rel, cls.line), n)
                        elif n.get("k") == "call":
                            self._call(model, rel, _scope(model, rel, cls.line), n)
        if auth._fallback_credential(model):
            self.filled = auth._FILLED
        for holder, key in model.cache.get("jsauth_written", ()):
            # whatever it is called, a guard that reads cookies may read it
            self.cookie_filled = self.cookie_filled or holder in ("cookies", "signedCookies", "replaced")
            if key is None or not _CREDENTIAL.search(str(key)):
                continue
            if holder == "body" and "password" in str(key).lower():
                self.password_filled = True  # no credential of a token guard
            else:
                self.filled = self.filled or _FILLS

    def _node(self, model, rel, fn, n):
        k = n.get("k")
        if k in ("assign", "assignx"):
            target = n.get("target") or {}
            if target.get("k") == "name":
                self.patched.add(target.get("id"))
            if target.get("k") != "member":
                return
            if prop_of(target) in _PROVIDER_KEYS:
                self.rewritten_providers = True
            obj = target.get("obj") or {}
            if not is_name(obj, "this"):
                if prop_of(target) in _GUARD_NAMES:
                    self.patched_members = True
                self.jwt_fields.add(prop_of(target))
        elif k == "member" and prop_of(n) == "prototype" and is_name(n.get("obj")):
            self.patched.add(n["obj"].get("id"))
        elif k == "obj":
            self._provider(model, rel, fn, n)

    def _is_set_metadata(self, model, rel, fn, callee) -> bool:
        found = _origins(model, rel, callee, fn)
        return len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _SET_METADATA

    def _guards_key(self, model, rel, fn, e) -> bool:
        found = _origins(model, rel, e, fn)
        return _strings(model, rel, e, fn) == ["__guards__"] \
            or any(o.kind == "npm" and o.key.endswith("#GUARDS_METADATA") for o in found)

    def _provider(self, model, rel, fn, e):
        for p in e.get("props") or []:
            if p.get("key") != "provide":
                continue
            found = _origins(model, rel, p["value"], fn)
            if len(found) != 1:
                continue
            o = found[0]
            if o.kind == "npm":
                self.provided.add(_symbol(o.key))
            elif o.kind == "class" and (hit := find_class(model, o)):
                self.provided.add(id(hit[1]))

    def _call(self, model, rel, fn, c):
        callee, args = c.get("callee") or {}, c.get("args") or []
        prop = prop_of(callee)
        if prop == "connectMicroservice":
            self.hybrid = True
        if args and (prop in _METADATA_WRITES and is_name(callee.get("obj"), "Reflect")
                     or self._is_set_metadata(model, rel, fn, callee)) and self._guards_key(model, rel, fn, args[0]):
            self.guards_key = True
        if prop == "defineMetadata" and args:
            got = _strings(model, rel, args[0], fn)
            self.imperative.append(got[0] if len(got) == 1 else None)
        if callee.get("k") == "call":
            found = _origins(model, rel, callee.get("callee") or {}, fn)
            if len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _SET_METADATA:
                inner = callee.get("args") or []
                got = _strings(model, rel, inner[0], fn) if inner else [None]
                self.imperative.append(got[0] if len(got) == 1 else None)
        if prop in ("register", "registerAsync", "forRoot", "forRootAsync"):
            found = _origins(model, rel, callee, fn)
            if len(found) == 1 and found[0].kind == "npm":
                sym = _symbol(found[0].key)
                if sym.startswith(_JWT_MODULE):
                    self.jwt_regs.append((rel, fn, c, prop))
                elif sym.startswith(_PASSPORT_MODULE):
                    self.default_strategy.append((rel, fn, c, prop))


def _facts(model) -> _Facts:
    if "jsauth_nest_facts" not in model.cache:
        model.cache["jsauth_nest_facts"] = _Facts(model)
    return model.cache["jsauth_nest_facts"]


def _reads_cookie(model, files) -> bool:
    """May the code of `files`, or what they import of the project, read a cookie of a request?"""
    cache = model.cache.setdefault("jsauth_nest_cookies", {})
    todo, done = list(files), set()
    while todo:
        rel = todo.pop()
        if rel in done or rel not in model.ir:
            continue
        done.add(rel)
        if rel not in cache:
            f = model.ir[rel]
            found = [n for fn in f.functions for n in nodes([fn.body, [p.pattern for p in fn.params]])]
            written = set()  # the members an assignment writes are no read
            for n in found:
                t = n.get("target") if n.get("k") in ("assign", "assignx") else None
                while isinstance(t, dict) and t.get("k") == "member":
                    written.add(id(t))
                    t = t.get("obj")
            cache[rel] = any(n.get("prop") in _COOKIES or n.get("key") in _COOKIES or n.get("v") in _COOKIES
                             for n in found if id(n) not in written)
        if cache[rel]:
            return True
        todo += [i.resolved for i in model.ir[rel].imports if i.resolved]
    return False


# -- classes -----------------------------------------------------------------------

def _method(model, rel: str, cls, name: str):
    """The function `name` of one class, the later of two of a name."""
    f = model.ir[rel]
    found = [m for fid in cls.methods if (m := f.function(fid)) is not None and m.name == name and not m.static]
    return found[-1] if found else None


def _constructor(model, rel: str, cls):
    f = model.ir[rel]
    lines = read_lines(model, rel)
    for fid in cls.methods:
        m = f.function(fid)
        if m is None or m.name not in (None, "constructor"):
            continue
        if 0 < m.line <= len(lines) and re.search(r"\bconstructor\s*\(", "\n".join(lines[m.line - 1:m.line + 1])):
            return m
    return None


def _import_of(model, rel: str, local: str) -> str | None:
    for i in model.ir[rel].imports:
        for n in i.names:
            if n.get("local") == local:
                return f"npm:{i.spec}#{n.get('imported')}"
    return None


def _declared_type(model, rel: str, m: FunctionIR, name: str) -> str | None:
    lines = read_lines(model, rel)
    source = "\n".join(lines[m.line - 1:m.end_line or m.line])
    hit = re.search(r"\b%s\s*[?!]?\s*:\s*([A-Za-z_$][\w$]*)\s*(?=[,)=|&]|$)" % re.escape(name), source, re.M)
    return hit.group(1) if hit else None


def _param_token(model, rel: str, ctor: FunctionIR, p) -> str | None:
    """The package symbol the container gives the constructor parameter `p`."""
    token = None
    for d in p.decorators:
        found = _origins(model, rel, d.get("callee") or {}, _top(model, rel))
        if len(found) == 1 and _symbol(found[0].key) == _COMMON + "Inject" and d.get("args"):
            got = _origins(model, rel, d["args"][0], _top(model, rel))
            token = _symbol(got[0].key) if len(got) == 1 and got[0].kind == "npm" else "?"
    if token is None:
        kind = _declared_type(model, rel, ctor, p.name)
        token = _import_of(model, rel, kind) if kind else None
    return _symbol(token) if token else None


def _handed_up(model, subclasses: list, at: int, token: str | None) -> bool:
    """Does every `super(..)` of the constructors of `subclasses` pass, at position `at`, a parameter
    that the container gives `token`?"""
    for rel, cls in reversed(subclasses):
        ctor = _constructor(model, rel, cls)
        if ctor is None:
            continue
        supers = [c for c in iter_calls(ctor) if is_name(c.get("callee"), "super")]
        args = supers[0].get("args") or [] if len(supers) == 1 else []
        if at >= len(args) or any(a.get("k") == "spread" for a in args):
            return False
        found = next((i for i, p in enumerate(ctor.params) if p.name and is_name(args[at], p.name)), None)
        if found is None or _param_token(model, rel, ctor, ctor.params[found]) != token:
            return False
        at = found
    return True


def _injected(model, chain_: list, prop: str) -> str | None:
    """The package symbol of what `this.<prop>` is given by a constructor or a field of the classes
    `chain_`; None when it cannot be told, or when the code writes it."""
    symbols = set()
    for depth, (rel, cls) in enumerate(chain_):
        ctor = _constructor(model, rel, cls)
        for at, p in enumerate(ctor.params if ctor else []):
            if p.name != prop:
                continue
            token = _param_token(model, rel, ctor, p)
            if not _handed_up(model, chain_[:depth], at, token):
                return None
            symbols.add(token)
        for x in cls.fields:
            if x.get("name") == prop:
                if x.get("init") is not None:
                    return None
                token = None
                for d in x.get("decorators") or []:
                    if d.get("args"):
                        got = _origins(model, rel, d["args"][0], _top(model, rel))
                        token = _symbol(got[0].key) if len(got) == 1 and got[0].kind == "npm" else "?"
                symbols.add(token)
        for fid in cls.methods:
            g = model.ir[rel].function(fid)
            for n in flow.tree(model.ir[rel], g) if g else []:
                t = n.get("target") or {}
                if n.get("k") in ("assign", "assignx") and prop_of(t) == prop and is_name(t.get("obj"), "this") \
                        and not (is_name(n.get("value"), prop) and g is ctor):
                    return None
    return symbols.pop() if len(symbols) == 1 else None


# -- ConfigService -----------------------------------------------------------------

_ENV_NAME = re.compile(r"[A-Za-z_]\w*\Z")


def config_read(model, rel, fn: FunctionIR, e) -> dict | None:
    """What `<ConfigService>.get('X'[, default])` or `.getOrThrow('X'[, default])` reads, written as
    the environment: `process.env.X`, `process.env.X || default`. None for anything else, such as a
    nested name, and unless the receiver is shown to be the service of the package."""
    if e.get("k") != "call":
        return None
    callee, args = e.get("callee") or {}, e.get("args") or []
    if callee.get("k") != "member" or callee.get("prop") not in ("get", "getOrThrow") or not args \
            or args[0].get("k") != "str" or not _ENV_NAME.match(args[0].get("v") or "") \
            or any(a.get("k") == "spread" for a in args) \
            or not _is_config_service(model, rel, fn, callee.get("obj") or {}):
        return None
    facts = _facts(model)
    if "ConfigService" in facts.patched or facts.jwt_fields & {"get", "getOrThrow"} \
            or _CONFIG_SERVICE in facts.provided:
        return None
    line = e.get("line", 0)
    env = {"k": "member", "line": line, "prop": "env", "obj": {"k": "name", "line": line, "id": "process", "sym": None}}
    read = {"k": "member", "line": line, "prop": args[0]["v"], "obj": env}
    return {"k": "bin", "line": line, "op": "||", "l": read, "r": args[1]} if len(args) > 1 else read


def _is_config_service(model, rel, fn: FunctionIR, obj: dict) -> bool:
    """Is `obj` the ConfigService that the container gives: `this.<name>` of a class, a parameter of
    its constructor, or the parameter of a factory that `inject` gives it?"""
    f = model.ir[rel]
    if obj.get("k") == "member" and is_name(obj.get("obj"), "this"):
        held = [c for c in f.classes if c.line <= obj.get("line", 0) <= c.end_line]
        chain_ = classes.class_lineage(model, rel, max(held, key=lambda c: c.line)) if held else None
        return chain_ is not None and _injected(model, chain_, obj.get("prop")) == _CONFIG_SERVICE
    if obj.get("k") != "name":
        return False
    at = next((i for i, p in enumerate(fn.params) if p.name == obj.get("id")), None)
    if at is None or obj["id"] in assigned_names(fn.body) | declared_names(fn.body):
        return False
    if any(_constructor(model, rel, c) is fn for c in f.classes):
        return _param_token(model, rel, fn, fn.params[at]) == _CONFIG_SERVICE
    places = [(g.body, g) for g in f.functions]
    places += [([d.get("args") or []], _scope(model, rel, c.line))  # `@Module({ imports: [..] })`
               for c in f.classes for d in c.decorators]
    given = []
    for body, where in places:
        for n in nodes(body):
            props = {p.get("key"): p.get("value") for p in n.get("props") or []} if n.get("k") == "obj" else {}
            factory = props.get("useFactory") or {}
            if factory.get("k") != "func" or factory.get("ref") != fn.id:
                continue
            items = (props.get("inject") or {}).get("items") or []
            found = _origins(model, rel, items[at], where) if at < len(items) else []
            given.append(len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _CONFIG_SERVICE)
    return bool(given) and all(given)


# -- JwtService --------------------------------------------------------------------

def _aliased_part(model, rel, fn, e) -> bool:
    """May the object inside another that `e` reads (`K.jwt` of `K.jwt.secret`) be changed under
    another name?"""
    base, props = chain(e)
    if not is_name(base) or len(props) < 2 or None in props:
        return False
    return any(o.holder is not None and objuse.changed(model, o.holder, path=tuple(props[:-1]))
               for o, _ in resolve_objects(model, rel, base, fn))


def _literal_secret(model, rel, fn, e) -> tuple[bool, str | None]:
    """`keys.accepted`, with a member of a constant object that nothing changes read as its value."""
    if isinstance(e, dict) and e.get("k") == "member" and _aliased_part(model, rel, fn, e):
        return False, None
    if isinstance(e, dict) and e.get("k") == "member" and not keys._from_changed_object(model, rel, fn, e):
        got = resolve_value(model, rel, e, fn, deep=True)
        if got is not None and got[0].get("k") == "str" and got[0].get("v"):
            return True, None
    return keys.accepted(model, rel, fn, e)


def _verify_options(model, rel, fn, opts: dict) -> str | None:
    algorithms = opts.get("algorithms")
    if algorithms is not None:
        found = resolve_value(model, rel, algorithms, fn)
        items = found[0].get("items") if found and found[0].get("k") == "arr" else None
        if not items or any(i.get("k") != "str" or i.get("v", "").lower() == "none" for i in items):
            return "the algorithms option cannot be read or allows none"
    return None


def _module_options(model, rel, fn, call, method: str):
    """The options a `JwtModule.register*` call gives, as [(props, file, fn)]; None when unread."""
    args = call.get("args") or []
    if not args:
        return [({}, rel, fn)]
    obj = _object(model, rel, args[0], fn)
    if obj is None or obj[1]:
        return None
    props, _, orel, ofn = obj
    if not method.endswith("Async"):
        return [(props, orel, ofn)]
    factory = props.get("useFactory")
    if factory is None or set(props) - {"useFactory", "inject", "imports", "global", "extraProviders"}:
        return None
    found = origins(model, orel, factory, ofn)
    if len(found) != 1 or found[0].kind != "func":
        return None
    g = model.ir[found[0].file].function(found[0].key)
    out = []
    for r in _returns(g):
        got = _object(model, found[0].file, r, g)
        if got is None or got[1]:
            return None
        out.append((got[0], got[2], got[3]))
    return out or None


def _jwt_modules(model):
    """(every registration's options, why one cannot be accepted or None)."""
    if "jsauth_nest_jwt" not in model.cache:
        regs, why = [], None
        for rel, fn, call, method in _facts(model).jwt_regs:
            got = _module_options(model, rel, fn, call, method)
            if got is None:
                why = why or "a JwtModule registration cannot be read"
                continue
            for props, orel, ofn in got:
                if set(props) - _JWT_MODULE_KEYS:
                    why = why or f"the JwtModule option {sorted(set(props) - _JWT_MODULE_KEYS)[0]} is not read"
                elif "verifyOptions" in props:
                    why = why or _options_refusal(model, orel, ofn, props["verifyOptions"], verifiers.ALLOWED_OPTIONS)
                regs.append((props, orel, ofn))
        model.cache["jsauth_nest_jwt"] = (regs, why)
    return model.cache["jsauth_nest_jwt"]


def _options_refusal(model, rel, fn, e, allowed) -> str | None:
    for opts in option_sets(model, rel, e, fn) or [None]:
        if opts is None or UNREADABLE in opts or any(k not in allowed for k in opts):
            return "verify options cannot be read or widen what is accepted"
        why = _verify_options(model, rel, fn, opts)
        if why:
            return why
    return None


def _jwt_refusal(model, rel, fn, args: list, refused: set) -> str | None:
    """Why `jwtService.verify*(..)` with the arguments `args` (the token aside) verifies nothing."""
    facts = _facts(model)
    if "JwtService" in facts.patched or facts.jwt_fields & {"verify", "verifyAsync"}:
        return "the project writes JwtService or its methods"
    if _JWT_SERVICE in facts.provided:
        return "a provider replaces JwtService"
    regs, why = _jwt_modules(model)
    if why:
        return why
    given = {}
    if len(args) > 1:
        allowed = verifiers.ALLOWED_OPTIONS | {"secret", "publicKey"}
        sets = option_sets(model, rel, args[1], fn)
        if len(args) > 2 or not sets or len(sets) != 1 or sets[0] is None or UNREADABLE in sets[0] \
                or any(k not in allowed for k in sets[0]):
            return "the verify options cannot be read or widen what is accepted"
        given = sets[0]
        why = _verify_options(model, rel, fn, given)
        if why:
            return why
    used = [(given[k], rel, fn) for k in ("secret", "publicKey") if k in given]
    if "secret" not in given:
        of_modules = [(p[k], r, g) for p, r, g in regs for k in ("secret", "publicKey") if k in p]
        if not used and (not regs or any(not ("secret" in p or "publicKey" in p) for p, _, _ in regs)):
            return "JwtService is given no secret that can be read"
        used += of_modules
    for e, r, g in used:
        ok, reason = _literal_secret(model, r, g, e)
        if not ok:
            if reason:
                refused.add(reason)
            return reason or "the secret is empty, a function or cannot be read"
    return None


# -- one guard function ------------------------------------------------------------

class _NestGuard:
    """What `flow.run` needs to know about a `canActivate`, `handleRequest` or `validate`."""

    def __init__(self, model, fn: FunctionIR, chain_: list, parent: _Cls | None, mode: str, made_with: bool,
                 only_super: bool = False):
        self.fn, self.chain, self.parent, self.mode = fn, chain_, parent, mode
        self.only_super = only_super  # a passport guard: `canActivate` must go on through the base
        self.model, self.made_with = model, made_with
        self.unproven: list = []
        self.skipped = False
        self.proofs: list = []
        self.verified_jwt = False
        self.falsy = False  # a way out that does not refuse by throwing
        self.key = ("nest", tuple(id(c) for _, c in chain_), mode)

    def term(self, pr, e, awaited, seen, allow_call):
        """`await super.canActivate(c)` is what proves it when its result is read."""
        if awaited and allow_call and self.mode == "canActivate" and self._base_passes(e):
            return "super.canActivate()", 0, True, None
        return None

    def strict_null(self, *_):
        return None

    def client_params(self, *_):
        return frozenset()

    def unwrap(self, found):
        return found

    def derives(self, f, a) -> bool:
        return f.pr.derived(a, "token")

    def own_functions(self, rel, fn, callee) -> list:
        """[(file, method)] of `this.<method>` of the guard or its base, and of
        `this.<injected>.<method>` when the injected class is the project's."""
        obj = callee.get("obj") or {}
        if is_name(obj, "this"):
            hit = next(((r, m) for r, c in self.chain if (m := _method(self.model, r, c, callee.get("prop")))), None)
            return [hit] if hit else []
        if obj.get("k") != "member" or not is_name(obj.get("obj"), "this"):
            return []
        for crel, cls in self.chain:
            ctor = _constructor(self.model, crel, cls)
            if ctor is None or not any(p.name == obj.get("prop") for p in ctor.params):
                continue
            kind = _declared_type(self.model, crel, ctor, obj["prop"])
            if kind is None:
                break
            found = classes.find_class_named(self.model, crel, kind)
            hit = found and _method(self.model, found[0], found[1], callee.get("prop"))
            return [(found[0], hit)] if hit else []
        return []

    def write(self, *_):
        return None

    def visit(self, f, e, p) -> bool:
        return False

    def ends(self, f, e) -> bool:
        return False

    def _super(self, e, name: str) -> bool:
        callee = e.get("callee") or {}
        return e.get("k") == "call" and callee.get("k") == "member" and callee.get("prop") == name \
            and is_name(callee.get("obj"), "super")

    def _base_passes(self, call) -> bool:
        """Is `call` `super.canActivate(<own context>)` of a base that is proven to refuse?"""
        args = call.get("args") or []
        return self._super(call, "canActivate") and self.parent is not None and self.parent.cls == "protective" \
            and len(args) == 1 and bool(self.fn.params) and is_name(args[0], self.fn.params[0].name)

    def _jwt(self, f, call) -> str | None:
        callee = call.get("callee") or {}
        obj = callee.get("obj") or {}
        name = callee.get("prop")
        if name not in ("verify", "verifyAsync") or obj.get("k") != "member" or not is_name(obj.get("obj"), "this"):
            return None
        if not any(f.scope.fn.id in c.methods or f.top_fn.id in c.methods for _, c in self.chain):
            return None
        args = call.get("args") or []
        if not args or any(a.get("k") == "spread" for a in args) or not f.pr.token(args[0]):
            return None
        prop = obj.get("prop")
        if _injected(self.model, self.chain, prop) != _JWT_SERVICE or prop in _facts(self.model).jwt_fields \
                or self.made_with:
            return None
        if any(f.pr.request_reaches(a) for a in args[1:2]):
            return None
        if _jwt_refusal(self.model, f.rel, f.scope.fn, args, f.res.refused):
            return None
        self.verified_jwt = True
        return f"this.{prop}.{name}() completing without error"

    def verification(self, f, call, awaited):
        if self.mode == "canActivate" and awaited and self._super(call, "canActivate"):
            # a base that may return something falsy has refused when its result is dropped
            return "super.canActivate() completing without error" \
                if self._base_passes(call) and not self.parent.falsy else None
        if self.only_super or self.mode == "handleRequest":
            return None
        callee = call.get("callee") or {}
        if callee.get("prop") == "verifyAsync" and not awaited:
            return None
        return self._jwt(f, call) or self._own_method(f, call, awaited)

    def _own_method(self, f, call, awaited) -> str | None:
        """`this.<name>(..)` of a method of the guard or its base that ends only by proving or
        throwing, read with the same interpreter."""
        callee = call.get("callee") or {}
        name = callee.get("prop")
        if not name or not is_name(callee.get("obj"), "this") or name in _facts(self.model).jwt_fields:
            return None
        if any(x.get("name") == name or x.get("computed") for _, c in self.chain for x in c.fields):
            return None
        hit = next(((r, m) for r, c in self.chain if (m := _method(self.model, r, c, name)) is not None), None)
        if hit is None or hit[1].decorators or hit[1].generator or hidden_writes(self.model, hit[0]):
            return None
        # the IR has no default values, and one may stand in for a credential that is not sent
        args = call.get("args") or []
        defaulted = _defaulted(self.model, hit[0], hit[1])
        if defaulted and any(a.get("k") == "spread" for a in args) \
                or any(i < len(args) and (f.pr.request_reaches(args[i]) or f.pr.derived(args[i], "token"))
                       for i in defaulted):
            return None
        res = f._run_helper(hit[0], hit[1], call)
        if res is None or not res.completes or res.unproven_completion or res.falsy_completion \
                or res.term_completion or awaited != (hit[1].is_async or res.returns_promise):
            return None
        return f"this.{name}() completing without error"

    def _proof(self, f, e, p):
        if self.mode == "handleRequest":
            if e is not None and self._super(unwrap_await(e)[0], "handleRequest") and self.parent is not None \
                    and self.parent.cls == "protective" and self._same_params(unwrap_await(e)[0]):
                return "super.handleRequest()"
            return p
        if p or e is None:
            return p
        if self.mode == "canActivate" and self._base_passes(unwrap_await(e)[0]):
            return "super.canActivate()"
        if self.only_super:
            return None
        got = f.pr.imp(e, True)
        if got:
            return got
        v = f.verified(e, ret=True)
        if v:
            return v.desc
        call = unwrap_await(e)[0]
        return self._jwt(f, call) if call.get("k") == "call" else None

    def _same_params(self, call) -> bool:
        args = call.get("args") or []
        names = [p.name for p in self.fn.params]
        return len(args) >= 2 and all(is_name(a, n) for a, n in zip(args[:2], names[:2]))

    def completion(self, f, e, p) -> bool:
        if f.top_fn is not self.fn:
            return False
        if literal_bool(e) is not True and not (e is not None and self._base_passes(unwrap_await(e)[0])
                                                and not self.parent.falsy):
            self.falsy = True
        refuses = falsy_literal(e) or e.get("k") == "num" and not e.get("v") \
            or e.get("k") == "str" and not e.get("v")
        if self.mode == "handleRequest":
            refuses = False  # what it returns does not decide
        if refuses and not p:
            return True
        proof = self._proof(f, e, p)
        if proof:
            self.proofs.append(proof)
        elif e is not None and e.get("skip"):
            self.skipped = True
        else:
            line = (e or {}).get("line", self.fn.line)
            self.unproven.append(f"the request goes on without proof of authentication (line {line})")
        return True


def _context_kind(e, context: str, held: dict):
    """What part of the execution context `e` is: "ctx", "http", "gql", "gqlctx", "req" or None."""
    if not isinstance(e, dict):
        return None
    k = e.get("k")
    if k == "name":
        return "ctx" if e.get("id") == context else held.get(e.get("sym"))
    if k == "call":
        callee, args = e.get("callee") or {}, e.get("args") or []
        if callee.get("k") != "member":
            return None
        obj, prop = callee.get("obj") or {}, callee.get("prop")
        if prop == "create" and obj.get("sym") == "npm:@nestjs/graphql#GqlExecutionContext" and args \
                and _context_kind(args[0], context, held) == "ctx":
            return "gql"
        of = _context_kind(obj, context, held)
        if of == "ctx" and prop == "switchToHttp":
            return "http"
        if of == "ctx" and prop == "getArgByIndex" and args and args[0].get("v") == 0:
            return "req"
        if of == "ctx" and prop == "getArgs":
            return "args"
        if of == "http" and prop == "getRequest":
            return "req"
        if of == "gql" and prop == "getContext":
            return "gqlctx"
    if k == "member":
        of = _context_kind(e.get("obj"), context, held)
        computed = e.get("computed") or {}
        if of == "args" and computed.get("k") == "num" and computed.get("v") == 0:
            return "req"
        if of == "gqlctx" and e.get("prop") == "req":
            return "req"
    return None


_REQUEST = "$request"


def _rewritten(fn: FunctionIR, context: str) -> FunctionIR | None:
    """`fn` with every expression for the request of the execution context `context` replaced by one
    name, so that the interpreter reads it as a request parameter. None when the context is not the one
    name it is given as."""
    if context == "this" or context in assigned_names(nodes(fn.body)) | declared_names(fn.body):
        return None
    lost = assigned_names(nodes(fn.body))
    held: dict = {}  # {symbol of a constant: what part of the context it holds}

    def walk(node):
        if isinstance(node, list):
            out = []
            for x in node:
                got = walk(x)
                if got is not None:
                    out.append(got)
            return out
        if not isinstance(node, dict):
            return node
        if node.get("k") == "var" and node.get("init") is not None:
            of = _context_kind(node["init"], context, held)
            sym = node.get("sym")
            if of and sym and node.get("name") not in lost:
                held[sym] = of
                if of == "req":
                    return None
            pattern = node.get("pattern") or {}
            if of == "gqlctx" and pattern.get("k") == "obj":
                for p in pattern.get("props") or []:
                    value = p.get("value") or {}
                    if p.get("key") == "req" and value.get("sym") and value.get("id") not in lost:
                        held[value["sym"]] = "req"
        if node.get("k") in ("name", "call", "member") and _context_kind(node, context, held) == "req":
            return {"k": "name", "line": node.get("line", 0), "id": _REQUEST, "sym": None, "type": None}
        return {k: walk(v) if isinstance(v, (dict, list)) else v for k, v in node.items()}

    return dataclasses.replace(fn, body=walk(fn.body))


# -- metadata skips ----------------------------------------------------------------

def _reflector_reads(model, rel, fn: FunctionIR, chain_) -> dict:
    """{variable symbol: (method, key, targets)} of the `Reflector` reads of `fn` held in a constant."""
    out = {}
    names = fn.params[0].name if fn.params else None
    lost = assigned_names(nodes(fn.body))
    declared = [n.get("name") for n in nodes(fn.body) if n.get("k") == "var"]
    for n in nodes(fn.body):
        # a second declaration of the name may share its symbol
        if n.get("k") != "var" or not n.get("name") or n["name"] in lost or declared.count(n["name"]) > 1:
            continue
        call = n.get("init") or {}
        callee = call.get("callee") or {}
        obj = callee.get("obj") or {}
        args = call.get("args") or []
        if call.get("k") != "call" or callee.get("prop") not in ("get", "getAllAndOverride", "getAllAndMerge") \
                or obj.get("k") != "member" or not is_name(obj.get("obj"), "this") or len(args) != 2:
            continue
        if _injected(model, chain_, obj.get("prop")) != _CORE + "Reflector":
            continue
        targets = args[1].get("items") if callee["prop"] != "get" and args[1].get("k") == "arr" else \
            [args[1]] if callee["prop"] == "get" else None
        key = _metadata_key(model, rel, args[0], fn)
        read = []
        for t in targets or []:
            c = t.get("callee") or {}
            of = {"getHandler": "method", "getClass": "class"}.get(c.get("prop"))
            read.append(of if of and is_name(c.get("obj"), names) else None)
        if key is not None and read and None not in read and n.get("sym"):
            out[n["sym"]] = (callee["prop"], key, tuple(read))
    return out


def _created_key(model, site: dict, rel: str, fn):
    args = site.get("args") or []
    if args:
        obj = _object(model, rel, args[0], fn)
        if obj is None or obj[1] or "transform" in obj[0]:
            return None
        if "key" in obj[0]:
            got = _strings(model, obj[2], obj[0]["key"], obj[3])
            return ("str", got[0]) if len(got) == 1 and got[0] is not None else None
    return ("made", id(site))


def _metadata_key(model, rel, e, fn):
    found = _origins(model, rel, e, fn)
    if len(found) == 1 and found[0].kind == "call" and found[0].site is not None \
            and _symbol(found[0].key) == _CORE + "Reflector.createDecorator":
        return _created_key(model, found[0].site, found[0].file, _scope(model, found[0].file, found[0].line))
    got = _strings(model, rel, e, fn)
    return ("str", got[0]) if len(got) == 1 and got[0] is not None else None


def _literal_value(model, rel, e, fn, depth=0):
    if not isinstance(e, dict) or depth > _DEPTH:
        return _UNREAD
    k = e.get("k")
    if k in ("bool", "num", "str"):
        return ("lit", e.get("v"))
    if k == "null":
        return ("lit", None)
    if is_name(e, "undefined"):
        return _UNDEFINED
    if k == "arr":
        items = e.get("items") or []
        return _UNREAD if any(i.get("k") == "spread" for i in items) else ("list", len(items))
    if k == "obj":
        return ("obj",)
    if k in ("name", "member"):
        value, vrel, vfn = _value(model, rel, e, fn)
        if value is not e and value.get("k") in ("bool", "num", "str", "null"):
            return _literal_value(model, vrel, value, vfn, depth + 1)
    return _UNREAD


def _opaque(model, deco: dict) -> bool:
    """May the first-party decorator that applies nothing known write metadata itself?"""
    found = _origins(model, deco["file"], deco["callee"], deco["scope"])
    if len(found) != 1 or found[0].kind != "func":
        return True
    f = model.ir[found[0].file]
    g = f.function(found[0].key)
    return g is None or any(n.get("k") in ("call", "new", "assign", "assignx") for n in flow.tree(f, g))


def _set_on(model, decos: list, key) -> tuple:
    """The value the decorators `decos` of one target store under `key`."""
    value = _ABSENT
    for symbol, deco in decos:
        if symbol == _SET_METADATA:
            args = deco.get("args") or []
            got = _metadata_key(model, deco["file"], args[0], deco["scope"]) if args else None
            if got is None:
                return _UNREAD
            if got == key:
                value = _literal_value(model, deco["file"], args[1], deco["scope"]) if len(args) > 1 \
                    else _UNDEFINED
        elif symbol == _CORE + "Reflector.createDecorator":
            found = _origins(model, deco["file"], deco["callee"], deco["scope"])
            if len(found) != 1 or found[0].site is None:
                return _UNREAD
            made = _created_key(model, found[0].site, found[0].file, _scope(model, found[0].file, found[0].line))
            if made is None:
                return _UNREAD
            if made == key:
                args = deco.get("args") or []
                value = _literal_value(model, deco["file"], args[0], deco["scope"]) if args else ("obj",)
                value = ("obj",) if value == _UNDEFINED else value  # stored as `{}`, which is truthy
        elif not symbol:
            return _UNREAD
        elif symbol.startswith("npm:"):
            if not symbol[4:].startswith(_QUIET_PACKAGES):
                return _UNREAD
        elif _opaque(model, deco):
            return _UNREAD
    return value


def _merged(values: list) -> tuple:
    present = [v for v in values if v != _ABSENT and v != ("lit", None)]
    if _UNREAD in present:
        return _UNREAD
    if not present:
        return ("list", 0)
    if len(present) == 1:
        v = present[0]
        return v if v[0] in ("list", "obj") else ("list", 1)
    return ("list", sum(v[1] for v in present)) if all(v[0] == "list" for v in present) else _UNREAD


def _truthy(v) -> bool:
    return v[0] in ("list", "obj") or v[0] == "lit" and bool(v[1])


def _length(v):
    return v[1] if v[0] == "list" else len(v[1]) if v[0] == "lit" and isinstance(v[1], str) else None


def _test(cond: dict, values: dict):
    """True or False for a supported test on a metadata variable, else None."""
    k = cond.get("k")
    if k == "name":
        v = values.get(cond.get("sym"))
        return None if v is None else _truthy(v)
    if k == "unary" and cond.get("op") == "!":
        inner = cond.get("e") or {}
        v = values.get(inner.get("sym")) if inner.get("k") == "name" else None
        return None if v is None else not _truthy(v)
    if k != "bin":
        return None
    left, right = cond.get("l") or {}, cond.get("r") or {}
    if cond.get("op") == "===":
        v = values.get(left.get("sym")) if left.get("k") == "name" else None
        if v is None or literal_bool(right) is not True:
            return None
        return v == ("lit", True) and v[1] is True
    if cond.get("op") != "||" or left.get("k") != "unary" or left.get("op") != "!":
        return None
    name = (left.get("e") or {}).get("id")
    v = values.get((left.get("e") or {}).get("sym"))
    if v is None:
        return None
    if right.get("k") == "bin" and right.get("op") == "===":
        member, zero = right.get("l") or {}, right.get("r") or {}
        if member.get("k") == "member" and member.get("prop") == "length" and is_name(member.get("obj"), name) \
                and zero.get("k") == "num" and zero.get("v") == 0:
            return not _truthy(v) or _length(v) == 0
        return None
    member = right.get("e") or {}
    if right.get("k") == "unary" and right.get("op") == "!" and member.get("k") == "member" \
            and member.get("prop") == "length" and is_name(member.get("obj"), name):
        return not _truthy(v) or not _length(v)
    return None


def _type_test(cond: dict, context: str, kind: str):
    """True or False for `context.getType() === '..'` (or `!==`) on a route of `kind`, else None."""
    op = cond.get("op")
    if cond.get("k") != "bin" or op not in ("==", "===", "!=", "!=="):
        return None
    for a, b in ((cond.get("l") or {}, cond.get("r") or {}), (cond.get("r") or {}, cond.get("l") or {})):
        callee = a.get("callee") or {}
        if a.get("k") == "call" and callee.get("prop") == "getType" and is_name(callee.get("obj"), context) \
                and not a.get("args") and b.get("k") == "str":
            return (b.get("v") == kind) == (op in ("==", "==="))
    return None


def _decided(fn: FunctionIR, values: dict, kind: str) -> FunctionIR:
    """`fn` with the supported tests on the metadata and the context type of this route replaced by
    their results; the `return true` of a test that holds is marked as a skip."""
    def walk(node, skip):
        if isinstance(node, list):
            return [walk(x, skip) for x in node]
        if not isinstance(node, dict):
            return node
        if node.get("k") == "if":
            got = _test(node.get("cond") or {}, values)
            if got is None and fn.params:
                got = _type_test(node.get("cond") or {}, fn.params[0].name, kind)
            if got is not None:
                return {**node, "cond": {"k": "bool", "line": node.get("line", 0), "v": got},
                        "then": walk(node.get("then") or [], skip or got), "else": walk(node.get("else") or [], skip)}
        if skip and node.get("k") == "return" and literal_bool(node.get("e")) is True:
            return {**node, "e": {**node["e"], "skip": True}}
        return {k: walk(v, skip) if isinstance(v, (dict, list)) else v for k, v in node.items()}

    return dataclasses.replace(fn, body=walk(fn.body, False))


# -- guard classes -----------------------------------------------------------------

def _sets_itself(model, rel, cls) -> bool:
    """May the class give its instances a method of its own: by assigning it on `this`, by handing
    `this` to a call in the constructor, or by returning another object from it?"""
    f = model.ir[rel]
    ctor = _constructor(model, rel, cls)
    for fid in cls.methods:
        g = f.function(fid)
        for n in flow.tree(f, g) if g else []:
            t = n.get("target") or {}
            if n.get("k") in ("assign", "assignx") and is_name(t.get("obj"), "this") \
                    and (prop_of(t) is None or prop_of(t) in _GUARD_NAMES):
                return True
            if g is ctor and (n.get("k") == "call" and any(is_name(a, "this") for a in n.get("args") or [])
                              or n.get("k") == "return" and n.get("e")):
                return True
    return False


def _only_super(fn: FunctionIR) -> bool:
    """Is `return super.canActivate(<own context>)` all `fn` does?"""
    if len(fn.body) != 1 or fn.body[0].get("k") != "return" or not fn.params:
        return False
    call = unwrap_await(fn.body[0].get("e") or {})[0]
    callee, args = call.get("callee") or {}, call.get("args") or []
    return callee.get("prop") == "canActivate" and is_name(callee.get("obj"), "super") \
        and len(args) == 1 and is_name(args[0], fn.params[0].name)


def _never_denies(model, rel, fn: FunctionIR) -> bool:
    """Every way out is a literal `return true` and nothing can throw."""
    returns = 0
    for n in flow.tree(model.ir[rel], fn):
        k = n.get("k")
        if k == "throw":
            return False
        if k == "return":
            if literal_bool(n.get("e")) is not True:
                return False
            returns += 1
        if k in ("call", "new"):
            base, props = chain(n.get("callee"))
            if not is_name(base) or not (base.get("id") == "console" or base.get("id") == "this"
                                         and props[:1] == ("logger",)):
                return False
    return returns > 0 and not (fn.body and fn.body[-1].get("k") != "return")


def _spread(model, rel, fn: FunctionIR) -> bool:
    """May a parameter of `fn` be a rest parameter, which the IR does not mark?"""
    source = "\n".join(read_lines(model, rel)[fn.line - 1:fn.end_line or fn.line])
    return any(re.search(r"\.\.\.\s*%s\s*[,):]" % re.escape(p.name), source) for p in fn.params[:2])


def _defaulted(model, rel, fn: FunctionIR) -> set:
    """The positions of the parameters of the method `fn` that have a default value, read in the
    source; all of them when the list cannot be read."""
    source = "\n".join(read_lines(model, rel)[fn.line - 1:fn.end_line or fn.line])
    source = _QUOTED_OR_COMMENT.sub("''", source)
    every = set(range(len(fn.params)))
    start = re.search(r"(?<![\w$])%s\s*(?:<[^()]*>)?\s*\(" % re.escape(fn.name), source)
    if start is None:
        return every
    depth, parts = 0, [""]
    for c in source[start.end():].replace("=>", "->"):
        if c == ")" and not depth:
            return {i for i, part in enumerate(parts) if "=" in part}
        depth += 1 if c in "([{<" else -1 if c in ")]}>" and not (c == ">" and parts[-1].endswith("-")) else 0
        if c == "," and not depth:
            parts.append("")
        else:
            parts[-1] += c
    return every


def _truthiness_only(fn: FunctionIR) -> FunctionIR:
    """`fn` with every comparison against null or undefined made unreadable: passport hands a refused
    request the user `false`, which is neither."""
    def walk(node):
        if isinstance(node, list):
            return [walk(x) for x in node]
        if not isinstance(node, dict):
            return node
        if node.get("k") == "bin" and node.get("op") in ("==", "===", "!=", "!==") \
                and any(x.get("k") == "null" or is_name(x, "undefined")
                        for x in (node.get("l") or {}, node.get("r") or {})):
            return {"k": "unknown", "line": node.get("line", 0), "text": "comparison"}
        return {k: walk(v) if isinstance(v, (dict, list)) else v for k, v in node.items()}

    return dataclasses.replace(fn, body=walk(fn.body))


def _run(model, rel, fn: FunctionIR, chain_, parent, mode, made_with, only_super) -> tuple:
    guard = _NestGuard(model, fn, chain_, parent, mode, made_with, only_super)
    names = [p.name for p in fn.params]
    req, derived, terms, credentials = frozenset(), frozenset(), frozenset(), frozenset()
    if mode == "canActivate":
        req, derived = frozenset({_REQUEST}), frozenset(names[:1])
    elif mode == "handleRequest":
        terms = frozenset(names[1:2])
    elif mode == "validate-request":  # passport-custom hands `validate` the request
        req = frozenset(names[:1])
    else:  # the other strategies hand it what the client sent as a credential
        derived = credentials = frozenset(n for n in names if n)
    env = flow.Env(style="express", req=req, res=frozenset(), derived=derived, terms=terms,
                   credentials=credentials, guard=guard)
    res = flow.run(model, rel, fn, sinks=frozenset(), env=env)
    return guard, res


def _judged(model, rel, fn: FunctionIR, chain_, parent, mode, made_with, only_super=False) -> _Cls:
    """The class of one `canActivate`, `handleRequest` or `validate` as written."""
    where = f"{mode} ({rel}:{fn.line})"
    if hidden_writes(model, rel):
        return _unknown(f"{where}: {rel} is nested too deeply to read in full", [rel])
    if fn.generator or fn.accessor or fn.computed or fn.decorators:
        return _unknown(f"{where} is a generator, an accessor or decorated", [rel])
    if any(n.get("k") == "jump" for n in flow.tree(model.ir[rel], fn)):
        return _unknown(f"{where}: a labelled break or continue can skip a check", [rel])
    guard, res = _run(model, rel, fn, chain_, parent, mode, made_with, only_super)
    files = list(res.files)
    refused = sorted(res.refused)
    if guard.unproven or res.unproven:
        why = guard.unproven[0] if guard.unproven else res.unproven[0][1]
        return _unknown("; ".join([f"{where}: {why}", *refused]), files)
    if guard.skipped:
        return _Cls("not_auth", f"{where} lets this route through on its metadata", files=files)
    filled = _facts(model).filled
    if not filled and _facts(model).cookie_filled and _reads_cookie(model, [rel, *files]):
        filled = _FILLS
    if filled:
        return _unknown(f"{where}: {filled}", files)
    why = ", ".join(dict.fromkeys(guard.proofs)) or "no way to let the request go on without proof"
    return _Cls("protective", f"{where}: the request goes on only with {why}", files=files,
                falsy=mode == "canActivate" and guard.falsy)


class _Route:
    """What a guard needs to know about the route it is judged for."""

    def __init__(self, model, info):
        self.kind = info.kind
        self.controller_rel, self.controller = info.controller
        self.method_rel, self.method = info.method
        lineage, self.broken = _lineage(model, self.controller_rel, self.controller)
        self.classes = [(r, c, _class_decos(model, r, c)) for r, c in lineage]
        self.method_decos = None
        owner = next((c for c in model.ir[self.method_rel].classes if self.method.id in c.methods), None)
        if owner is not None:
            for m, decos in _methods(model, self.method_rel, owner).values():
                if m.id == self.method.id:
                    self.method_decos = decos

    def value(self, model, key, how: str, targets: tuple) -> tuple:
        values = []
        for t in targets:
            if t == "method":
                values.append(_UNREAD if self.method_decos is None else
                              _set_on(model, [(x.symbol, x.deco) if not x.maybe else ("", x.deco)
                                              for x in self.method_decos], key))
                continue
            found = _ABSENT
            for _, _, decos in self.classes:  # the nearest class that sets it wins
                found = _set_on(model, [(x.symbol, x.deco) if not x.maybe else ("", x.deco) for x in decos], key)
                if found != _ABSENT:
                    break
            values.append(_UNREAD if found == _ABSENT and self.broken else found)
        values = [_ABSENT if v == _UNDEFINED else v for v in values]
        if key[0] == "str" and any(k is None or k == key[1] for k in _facts(model).imperative):
            return _UNREAD
        if how == "getAllAndMerge":
            return _merged(values)
        for v in values:
            if v == _UNREAD or v != _ABSENT:
                return v
        return _ABSENT


# -- passport ----------------------------------------------------------------------

def _strategy_classes(model):
    """({name: [(rel, cls, package, super call args, ctor)]}, is a name unreadable)."""
    if "jsauth_nest_strategies" not in model.cache:
        out, unread = {}, False
        for rel, cls in classes_of(model):
            if unrun(model, rel):
                continue
            chain_, call, crel = _extends(model, rel, cls)
            if call is None or _call_symbol(model, crel, call) != _STRATEGY:
                continue
            args = call.get("args") or []
            found = _origins(model, crel, args[0], _top(model, crel)) if args else []
            spec = found[0].key[4:].rpartition("#")[0] if len(found) == 1 and found[0].kind == "npm" else None
            if len(args) > 1:
                got = _strings(model, crel, args[1], _top(model, crel))
                name = got[0] if len(got) == 1 and args[1].get("k") != "arr" else None
            else:
                name = passport_reg._VERIFYING.get(spec) or passport_reg._DECIDING.get(spec)
            if name is None:
                unread = True
                continue
            out.setdefault(name, []).append((chain_, spec))
        model.cache["jsauth_nest_strategies"] = (out, unread)
    return model.cache["jsauth_nest_strategies"]


def _call_symbol(model, rel, call) -> str:
    found = _origins(model, rel, call.get("callee") or {}, _top(model, rel))
    return _symbol(found[0].key) if len(found) == 1 and found[0].kind == "npm" else ""


def _extends(model, rel, cls):
    """([(file, class)] from `cls` up, the call or name the top one extends or None, its file)."""
    out, seen = [(rel, cls)], {id(cls)}
    while cls.extends is not None:
        base = cls.extends
        if base.get("k") != "call":
            found = _origins(model, rel, base, _top(model, rel))
            hit = find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
            if hit is not None and id(hit[1]) not in seen and len(out) <= _DEPTH:
                rel, cls = hit
                seen.add(id(cls))
                out.append(hit)
                continue
            value, vrel, _ = _value(model, rel, base, _top(model, rel))
            if hit is None and value.get("k") == "call":  # `const Jwt = AuthGuard('jwt')`
                return out, value, vrel
        return out, base, rel
    return out, None, rel


def _strategy_refusal(model, chain_, spec, app_providers) -> str | None:
    """Why the strategy class chain `chain_` may let a request through, else None."""
    rel, cls = chain_[0]
    where = f"{cls.name} ({rel}:{cls.line})"
    if len(chain_) > 1:
        return f"the strategy {where} extends another class of the project"
    if id(cls) not in app_providers:
        return f"the strategy {where} is not a provider of a module the app loads"
    facts = _facts(model)
    if cls.name in facts.patched or facts.patched_members or id(cls) in facts.provided:
        return f"the strategy {where} is written or replaced"
    f = model.ir[rel]
    if any((m := f.function(fid)) is not None and (m.name in _STRATEGY_OWN or m.computed) for fid in cls.methods) \
            or any(x.get("name") in _STRATEGY_OWN | {"validate"} or x.get("computed") for x in cls.fields):
        return f"the strategy {where} replaces part of the library"
    for fid in cls.methods:
        g = f.function(fid)
        for n in flow.tree(f, g) if g else []:
            callee = n.get("callee") or {}
            if n.get("k") == "call" and callee.get("prop") in ("success", "pass") \
                    and is_name(callee.get("obj"), "this"):
                return f"the strategy {where} calls this.{callee['prop']}()"
    if spec == "passport-anonymous":
        return f"the strategy {where} lets requests without credentials pass"
    ctor = _constructor(model, rel, cls)
    supers = [c for c in iter_calls(ctor) if is_name(c.get("callee"), "super")] if ctor else []
    if spec == "passport-jwt":
        if len(supers) != 1:
            return f"the options of the strategy {where} cannot be read"
        why = passport_reg._jwt_refusal(model, rel, ctor, supers[0].get("args") or [],
                                        accepted=_literal_secret)
        return f"the strategy {where}: {why}" if why else None
    if spec in passport_reg._VERIFYING:
        return None
    if spec not in passport_reg._DECIDING:
        return f"the strategy {where} is of a package that is not known"
    validate = _method(model, rel, cls, "validate")
    if validate is None or any(n.get("k") == "call" and is_name(n.get("callee"))
                               and n["callee"].get("id") in {p.name for p in validate.params}
                               for n in flow.tree(f, validate)):
        return f"the validate function of {where} cannot be judged"
    mode = "validate-request" if spec == "passport-custom" else "validate"
    got = _judged(model, rel, validate, chain_, None, mode, False)
    return None if got.cls == "protective" else f"the strategy {where}: {got.reason}"


def _passport(model, names, app_providers) -> _Cls:
    """The class of `AuthGuard(names)`; `names` None: the default strategy."""
    facts = _facts(model)
    if names is None:
        found = set()
        for rel, fn, call, method in facts.default_strategy:
            args = call.get("args") or []
            obj = _object(model, rel, args[0], fn) if args and method == "register" else None
            if obj is None or obj[1]:
                found.add(None)
            elif "defaultStrategy" in obj[0]:
                got = _strings(model, obj[2], obj[0]["defaultStrategy"], obj[3])
                found.add(got[0] if len(got) == 1 else None)
        if len(found) != 1 or None in found:
            return _unknown("AuthGuard() names no strategy and no default strategy can be read")
        names = [found.pop()]
    if not names or None in names:
        return _unknown("the strategy of AuthGuard cannot be read")
    if "anonymous" in names:
        return _unknown("the anonymous strategy lets requests without credentials pass")
    strategies, unread = _strategy_classes(model)
    if unread:
        return _unknown("a passport strategy of the project has a name that cannot be read")
    reg = passport_reg.registrations(model)
    for name in names:
        if reg.bad_all or name in reg.bad:
            return _unknown(f"the passport registrations of {name!r} cannot be accepted")
        found = strategies.get(name)
        if not found:
            return _unknown(f"no strategy class registers the name {name!r}")
        for chain_, spec in found:
            why = _strategy_refusal(model, chain_, spec, app_providers)
            if why:
                return _unknown(why)
    files = [r for n in names for chain_, _ in strategies[n] for r, _ in chain_]
    if facts.filled:
        return _unknown(facts.filled, files)
    if facts.cookie_filled and _reads_cookie(model, files):
        return _unknown(_FILLS, files)
    if facts.password_filled and any(spec in ("passport-local", "passport-custom")
                                     for name in names for _, spec in strategies[name]):
        return _unknown(_FILLS, files)
    return _Cls("protective", f"AuthGuard({', '.join(map(repr, names))}) refuses a request without a user",
                files=files)


def _passport_names(model, rel, call, fn):
    """The strategy names of an `AuthGuard(..)` call: None for the default, [None] when unread."""
    args = call.get("args") or []
    if not args:
        return None
    value, vrel, vfn = _value(model, rel, args[0], fn)
    if value.get("k") == "arr" and (id(value) in _mutated(model) or not value.get("items")):
        return [None]
    return _strings(model, vrel, value, vfn)


# -- guards ------------------------------------------------------------------------

class _Judge:
    def __init__(self, model, route: _Route, providers: frozenset):
        self.model, self.route, self.providers = model, route, providers
        self.injected: frozenset = frozenset()  # factory parameters that hold what the container gives

    def classify(self, rel, cls, made_with=False, ignore_metadata=False) -> _Cls:
        """The class of the guard class `cls` for this route."""
        model = self.model
        shapes = model.cache.setdefault("jsauth_nest_shape", {})
        if id(cls) not in shapes:
            chain_, base, brel = _extends(model, rel, cls)
            reads = [(r, _reflector_reads(model, r, m, chain_)) for r, c in chain_
                     if (m := _method(model, r, c, "canActivate")) is not None]
            shapes[id(cls)] = (chain_, base, brel, reads)
        chain_, base, brel, reads = shapes[id(cls)]
        values = {}
        for r, found in reads:
            for name, (how, key, targets) in found.items():
                value = _ABSENT if ignore_metadata else self.route.value(model, key, how, targets)
                if ignore_metadata and how == "getAllAndMerge":
                    value = ("list", 0)
                if value == _ABSENT and how == "getAllAndMerge":
                    value = ("list", 0)
                values[r, name] = value
        memo = model.cache.setdefault("jsauth_nest_guard", {})
        passport = base is not None and base.get("k") == "call"
        key = (id(cls), repr(sorted(values.items())), made_with, self.providers if passport else None,
               self.route.kind)
        if key not in memo:
            memo[key] = self._classify(rel, cls, chain_, base, brel, values, made_with)
        return memo[key]

    def _classify(self, rel, cls, chain_, base, brel, values, made_with) -> _Cls:
        model, facts = self.model, _facts(self.model)
        where = f"{cls.name} ({rel}:{cls.line})"
        files = [r for r, _ in chain_]
        for r, c in chain_:
            if any(x.symbol != _COMMON + "Injectable" for x in _class_decos(model, r, c)):
                return _unknown(f"{where} has a decorator that may replace it", files)
            if c.name in facts.patched or facts.patched_members:
                return _unknown(f"{where}: the project writes guard classes or their methods", files)
            if _sets_itself(model, r, c):
                return _unknown(f"{where} may give its instances a method of their own", files)
            if any(x.get("name") in _GUARD_NAMES or x.get("computed") for x in c.fields) \
                    or any((m := model.ir[r].function(fid)) is not None and m.computed for fid in c.methods):
                return _unknown(f"{where} has a field or computed name that may replace a method", files)
        result, passport = None, False
        if base is not None:
            symbol = _call_symbol(model, brel, base) if base.get("k") == "call" else None
            if symbol == _AUTH_GUARD:
                passport = True
                result = _passport(model, _passport_names(model, brel, base, _top(model, brel)), self.providers)
                result = self._passport_own(chain_, result, base, made_with)
            else:
                found = _origins(model, brel, base, _top(model, brel)) if symbol is None else []
                if len(found) == 1 and found[0].kind == "npm":
                    result = self._package(_symbol(found[0].key))
                else:
                    return _unknown(f"{where} extends something that cannot be read", files)
                if any(_method(model, r, c, "canActivate") for r, c in chain_) or result.cls != "not_auth":
                    return _unknown(f"{where} extends {_symbol(found[0].key)}", files)
        for r, c in reversed(chain_):
            own = _method(model, r, c, "canActivate")
            if own is None:
                continue
            if result is None and _never_denies(model, r, own):
                return _Cls("never_denies", f"{where}: canActivate only returns true",
                            [(r, own.line, f"{c.name}.canActivate", own.id)], files)
            fn = _rewritten(own, own.params[0].name) if own.params and own.params[0].name else None
            if fn is None:
                return _unknown(f"{where}: the parameter of canActivate cannot be read", files)
            fn = _decided(fn, {name: v for (vr, name), v in values.items() if vr == r and v != _UNREAD},
                          self.route.kind)
            prior = result
            result = _judged(model, r, fn, chain_, result, "canActivate", made_with, passport)
            if result.cls != "protective" and prior is not None and prior.cls == "not_auth" and _only_super(own):
                result = prior  # the base decides, and it lets this route through
            unread = [name for (vr, name), v in values.items() if vr == r and v == _UNREAD]
            if unread and result.cls != "protective":
                name = unread[0].partition("#")[2].partition("@")[0]
                result = _unknown(f"{where}: the metadata of this route read into {name} cannot be told; "
                                  f"{result.reason}", result.files)
        if result is None:
            return _unknown(f"{where} has no canActivate that can be read", files)
        return dataclasses.replace(result, files=list(dict.fromkeys(files + result.files)))

    def _passport_own(self, chain_, result: _Cls, base, made_with) -> _Cls:
        """`result` of the base `AuthGuard`, as the overrides of the classes leave it."""
        model = self.model
        for r, c in reversed(chain_):
            where = f"{c.name} ({r}:{c.line})"
            handle = _method(model, r, c, "handleRequest")
            if handle is not None:
                if len(handle.params) < 2 or any(not p.name or p.name == "this" or p.pattern or p.decorators
                                                 for p in handle.params[:2]) \
                        or _spread(model, r, handle):
                    return _unknown(f"{where}: handleRequest cannot be read", [r])
                got = _judged(model, r, _truthiness_only(handle), chain_, result,
                              "handleRequest", made_with)
                if got.cls != "protective":
                    return _unknown(f"{where}: handleRequest may return without a user ({got.reason})", [r])
                result = got
            request = _method(model, r, c, "getRequest")
            if request is not None:
                fn = _rewritten(request, request.params[0].name) if request.params and request.params[0].name \
                    else None
                returns = _returns(fn) if fn else []
                if not returns or not all(is_name(e, _REQUEST) for e in returns):
                    return _unknown(f"{where}: getRequest gives something other than the request", [r])
            if _method(model, r, c, "getAuthenticateOptions") is not None and not base.get("args"):
                return _unknown(f"{where}: getAuthenticateOptions may choose the strategy", [r])
            ctor = _constructor(model, r, c)
            if not base.get("args") and ctor and any(is_name(x.get("callee"), "super") and x.get("args")
                                                     for x in iter_calls(ctor)):
                return _unknown(f"{where}: the options given to super() may choose the strategy", [r])
        return result

    def _package(self, symbol: str) -> _Cls:
        if symbol == _THROTTLER:
            return _Cls("not_auth", "ThrottlerGuard limits the rate and does not authenticate")
        package = symbol[4:].rpartition("#")[0]
        return _unknown(f"the guard {symbol.rpartition('#')[2]} of the package {package} is not analysed")

    def guards(self, rel, e, fn) -> list:
        """`expr` of a guard of a route: none is certain when the project writes the list of guards."""
        found = self.expr(rel, e, fn)
        if not _facts(self.model).guards_key:
            return found
        return [_unknown("the project writes the __guards__ metadata", c.files) if c.cls == "protective" else c
                for c in found]

    def expr(self, rel, e, fn, depth=0, ignore_metadata=False) -> list:
        """[_Cls] of the guards the expression `e` stands for."""
        model = self.model
        if depth > _DEPTH or not isinstance(e, dict):
            return [_unknown("the guard cannot be followed")]
        again = lambda x, r=rel, g=fn: self.expr(r, x, g, depth + 1, ignore_metadata)
        k = e.get("k")
        if k == "arr":
            return [c for i in e.get("items") or [] for c in again(i)]
        if k == "spread":
            value, vrel, vfn = _value(model, rel, e["e"], fn)
            if value.get("k") != "arr" or _handed(model, value):
                return [_unknown(f"the guard list {text(e['e'])} may be changed")]
            return again(value, vrel, vfn)
        if k == "new":
            return self._class(rel, e.get("callee"), fn, bool(e.get("args")), ignore_metadata, e)
        if k == "call":
            found = _origins(model, rel, e.get("callee") or {}, fn)
            if len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _AUTH_GUARD:
                return [_passport(model, _passport_names(model, rel, e, fn), self.providers)]
            callee, args = e.get("callee") or {}, e.get("args") or []
            if callee.get("prop") == "get" and len(args) == 1 and _app_sites(model, rel, callee["obj"], fn)[0]:
                hit = self._hit(rel, args[0], fn)
                if hit and id(hit[1]) not in _facts(model).provided:
                    return [self.classify(*hit, ignore_metadata=ignore_metadata)]
            return [_unknown(f"the guard {text(e)} is not analysed")]
        return self._class(rel, e, fn, False, ignore_metadata, e)

    def _hit(self, rel, e, fn):
        found = _origins(self.model, rel, e, fn)
        return find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" else None

    def _class(self, rel, e, fn, made_with, ignore_metadata, whole) -> list:
        model = self.model
        found = _origins(model, rel, e, fn)
        if len(found) == 1:
            o = found[0]
            if o.kind == "class" and (hit := find_class(model, o)):
                if made_with:
                    made_with = not all(self._injectable(rel, a, fn) for a in whole.get("args") or [])
                return [self.classify(*hit, made_with=made_with, ignore_metadata=ignore_metadata)]
            if o.kind == "npm":
                return [self._package(_symbol(o.key))]
        value, vrel, vfn = _value(model, rel, e, fn)
        if value is not e and value.get("k") in ("arr", "call", "new") and len(found) <= 1:
            if value.get("k") == "arr" and _handed(model, value):
                return [_unknown(f"the guard list {text(e)} may be changed")]
            return self.expr(vrel, value, vfn, 1, ignore_metadata)
        return [_unknown(f"the guard {text(e)} cannot be read")]

    def _injectable(self, rel, a, fn) -> bool:
        """Is the argument of `new Guard(..)` what the container would give?"""
        if a.get("k") == "name":
            if a.get("id") in self.injected:
                return True
            a, rel, fn = _value(self.model, rel, a, fn)  # `const reflector = app.get(Reflector)`
        callee, args = a.get("callee") or {}, a.get("args") or []
        if a.get("k") == "call" and callee.get("prop") == "get" and len(args) == 1:
            found = _origins(self.model, rel, args[0], fn)
            return len(found) == 1 and found[0].kind == "npm" \
                and _symbol(found[0].key) in (_JWT_SERVICE, _CORE + "Reflector")
        if a.get("k") == "new":
            found = _origins(self.model, rel, callee, fn)
            return len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _CORE + "Reflector"
        return False


def _inside(model, rel, fn, given: list, depth=0):
    """The expressions `given`, those held by array and object literals among them, and those a
    first-party function that is called among them returns."""
    for a in given:
        if not isinstance(a, dict) or depth > _DEPTH:
            continue
        yield a
        k = a.get("k")
        if k == "arr":
            yield from _inside(model, rel, fn, a.get("items") or [], depth + 1)
        elif k == "spread":
            yield from _inside(model, rel, fn, [a.get("e")], depth + 1)
        elif k == "obj":
            yield from _inside(model, rel, fn, [p.get("value") for p in a.get("props") or [] if not p.get("spread")],
                               depth + 1)
        elif k == "call":
            found = origins(model, rel, a.get("callee") or {}, fn)
            if len(found) == 1 and found[0].kind == "func":
                g = model.ir[found[0].file].function(found[0].key)
                for r in _returns(g) if g else []:
                    value = _value(model, found[0].file, r, g)[0]
                    if value.get("k") == "arr":
                        yield {"k": "returned", "of": value}


def _handed(model, literal: dict) -> bool:
    """Is the array `literal` changed, or given to code that may change it?"""
    if id(literal) in _mutated(model):
        return True
    cache = model.cache.get("jsauth_nest_handed")
    if cache is None:
        cache = model.cache["jsauth_nest_handed"] = set()
        for rel, f in _product(model):
            for fn in f.functions:
                for n in nodes(fn.body):
                    given = []
                    if n.get("k") in ("call", "new"):
                        given = list(n.get("args") or [])
                        given.append((n.get("callee") or {}).get("obj"))
                    elif n.get("k") in ("assign", "assignx"):
                        given = [n.get("value"), (n.get("target") or {}).get("obj")]
                    for a in _inside(model, rel, fn, given):
                        if a.get("k") == "returned":
                            cache.add(id(a["of"]))
                        elif a.get("k") in ("name", "member"):
                            value = _value(model, rel, a, fn)[0]
                            if value.get("k") == "arr":
                                cache.add(id(value))
    return id(literal) in cache


# -- apps --------------------------------------------------------------------------

class _Sure(_Walker):
    """The module graph without anything that a condition may leave out."""

    def items(self, owner, part, rel, e, fn, env, depth):
        if e.get("k") == "cond" or e.get("k") == "bin" and e.get("op") in ("&&", "||", "??"):
            return None
        if e.get("k") == "arr" and id(e) in _mutated(self.model):
            return None
        return super().items(owner, part, rel, e, fn, env, depth)

    def reference(self, owner, part, rel, e, fn, env, depth):
        value, vrel, vfn = _value(self.model, rel, e, fn)
        if value is not e and value.get("k") == "arr":
            return self.items(owner, part, vrel, value, vfn, {}, depth)
        return super().reference(owner, part, rel, e, fn, env, depth)

    def call(self, owner, part, rel, e, fn, env, depth):
        target = origins(self.model, rel, e.get("callee") or {}, fn)
        if len(target) == 1 and target[0].kind == "func":
            g = self.model.ir[target[0].file].function(target[0].key)
            if g is not None and len(_returns(g)) > 1:
                return None
        return super().call(owner, part, rel, e, fn, env, depth)

    def static(self, owner, part, hit, name, rel, e, fn, env, depth):
        for crel, cls in _lineage(self.model, *hit)[0]:
            m = _method(self.model, crel, cls, name) or next(
                (g for fid in cls.methods if (g := self.model.ir[crel].function(fid)) and g.name == name), None)
            if m is not None:
                if len(_returns(m)) > 1:
                    return None
                break
        return super().static(owner, part, hit, name, rel, e, fn, env, depth)


class _App:
    """What one app puts before its routes."""

    def __init__(self, model, ctx: NestContext, app: NestApp):
        self.model, self.app = model, app
        self.sure: dict = {}
        self.create = self._create()
        self.providers = set()
        entries = []
        for rel, cls in app.modules:
            for entry in ctx.module_meta.get((rel, cls.name), {}).get("providers", []):
                entries.append(entry)
        for rel, scope, e in entries:
            hit = self._class_of(rel, e, scope)
            if hit:
                self.providers.add(id(hit[1]))
        sure = set() if _facts(model).rewritten_providers else self._sure_entries()
        self.app_guards = []  # (rel, fn, guard expr or None, why unknown)
        self.unread = []
        for rel, scope, e in entries:
            self._app_guard(rel, scope, e, id(e) in sure)
        self.providers = frozenset(self.providers)
        self.middleware = self._consumer_middleware()
        self.uses = self._app_use()

    def _create(self):
        """(file, function, call) of the `NestFactory.create` of the app."""
        for fn in self.model.ir[self.app.file].functions:
            for c in iter_calls(fn):
                if f"{self.app.file}:{c.get('line', 0)}:{c.get('col', 0)}" == self.app.id:
                    return self.app.file, fn, c
        return None

    def _class_of(self, rel, e, fn):
        """The class a provider entry instantiates."""
        model = self.model
        if e.get("k") == "obj":
            obj = _object(model, rel, e, fn)
            e = None if obj is None else obj[0].get("useClass") or obj[0].get("useExisting")
            if e is None:
                return None
            rel, fn = obj[2], obj[3]
        found = _origins(model, rel, e, fn)
        return find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None

    def _sure_entries(self) -> set:
        model, meta = self.model, {("", "<bootstrap>"): {"imports": [], "controllers": [], "providers": []}}
        if self.create is None:
            return set()
        rel, fn, call = self.create
        graph = _Graph(NestApp(self.app.id, self.app.file, self.app.line))
        walker = _Sure(model, graph, meta, plain=True)
        args = call.get("args") or []
        if args:
            walker.items(("", _Root()), "imports", rel, args[0], fn, {}, 0)
        walker.run()
        return {id(x[2]) for part in meta.values() for x in part["providers"]}

    def _app_guard(self, rel, scope, e, sure: bool):
        model = self.model
        if e.get("k") != "obj":
            return
        obj = _object(model, rel, e, scope)
        if obj is None:
            self.unread.append(f"a provider at {rel}:{e.get('line', 0)} cannot be read")
            return
        props, open_, orel, ofn = obj
        token = props.get("provide")
        if token is None:
            if open_:
                self.unread.append(f"a provider at {rel}:{e.get('line', 0)} cannot be read")
            return
        found = _origins(model, orel, token, ofn)
        symbol = _symbol(found[0].key) if len(found) == 1 and found[0].kind == "npm" else None
        if symbol != _APP_GUARD:
            if len(found) != 1 or found[0].kind in ("param", "unknown", "prop", "method"):
                if _strings(model, orel, token, ofn)[:1] == [None]:
                    self.unread.append(f"a provider at {rel}:{e.get('line', 0)} may be APP_GUARD")
            return
        where = f"APP_GUARD at {rel}:{e.get('line', 0)}"
        if not sure:
            self.unread.append(f"{where} may not be loaded")
            return
        ways = [k for k in ("useClass", "useExisting", "useValue", "useFactory") if k in props]
        if open_ or len(ways) != 1:
            self.unread.append(f"{where} cannot be read")
            return
        way, value = ways[0], props[ways[0]]
        if way == "useExisting":
            hit = self._class_of(rel, e, scope)
            if not hit or id(hit[1]) in _facts(model).provided:
                self.unread.append(f"{where}: what useExisting names may be replaced")
                return
        if way in ("useClass", "useExisting"):
            self.app_guards.append((where, orel, ofn, value, frozenset()))
        elif way == "useValue" and value.get("k") == "new":
            self.app_guards.append((where, orel, ofn, value, frozenset()))
        elif way == "useFactory":
            found = origins(model, orel, value, ofn)
            g = model.ir[found[0].file].function(found[0].key) if len(found) == 1 and found[0].kind == "func" else None
            returns = _returns(g) if g else []
            ends = bool(g and g.body and g.body[-1].get("k") in ("return", "throw"))
            if not returns or not ends or any(r.get("k") != "new" for r in returns):
                self.unread.append(f"{where}: what the factory returns is not analysed")
                return
            given = self._injected_params(orel, props.get("inject"), ofn, g)
            made = [(where, found[0].file, g, r, given) for r in returns]
            if len({text(r.get("callee")) for r in returns}) == 1:
                self.app_guards.append(made[0])
            else:
                self.unread.append(f"{where}: the factory chooses between guards")
        else:
            self.unread.append(f"{where}: the value is not analysed")

    def _injected_params(self, rel, inject, fn, factory) -> frozenset:
        """The parameters of a factory that `inject` gives `JwtService` or `Reflector`."""
        items = inject.get("items") or [] if inject else []
        out = set()
        for p, token in zip(factory.params, items):
            found = _origins(self.model, rel, token, fn)
            if p.name and len(found) == 1 and found[0].kind == "npm" \
                    and _symbol(found[0].key) in (_JWT_SERVICE, _CORE + "Reflector"):
                out.add(p.name)
        return frozenset(out)

    def global_guard_sure(self, rel, fn, node) -> bool:
        """Does the setup code `node` of `fn` run on every start, before the app listens?"""
        if (rel, fn.id, id(node)) not in self.sure:
            self.sure[rel, fn.id, id(node)] = self._runs_before_listening(rel, fn, node)
        return self.sure[rel, fn.id, id(node)]

    def _in_try(self, rel, fn, node) -> bool:
        """Is `node` a statement of a `try` of `fn`, so that the app does not listen when it is
        skipped: the `catch` ends the process or rethrows, or `listen` comes after `node` in the
        `try`, and nothing else starts the app?"""
        starts = lambda stmts: any(n.get("k") == "call" and (prop_of(n.get("callee")) in ("listen", "init")
                                                             or _starts(self.model, rel, fn, n))
                                   for n in nodes(stmts))
        for i, s in enumerate(fn.body):
            if s.get("k") != "try" or not any(n is node for n in nodes(s.get("body"))):
                continue
            body, catch = s.get("body") or [], s.get("catch") or []
            if not _plainly_runs(dataclasses.replace(fn, body=body), node) or starts(catch) \
                    or starts(s.get("finally") or []) \
                    or any(n.get("k") == "return" for n in nodes(fn.body[:i])):
                return False
            if catch and _ends(catch[-1]):
                return True
            at = next(j for j, x in enumerate(body) if any(n is node for n in nodes(x)))
            return starts(body[at + 1:]) and not starts(fn.body[i + 1:])
        return False

    def _runs_before_listening(self, rel, fn, node) -> bool:
        if self.create is None:
            return False
        crel, cfn, call = self.create
        if not _plainly_runs(fn, node) and not self._in_try(rel, fn, node):
            return False
        if rel == crel and fn.id == cfn.id:
            return True
        sites = call_sites(self.model, rel, fn.id)
        at = lambda c: (c.get("line", 0), c.get("col", 0))
        listens = [at(c) for c in iter_calls(cfn) if prop_of(c.get("callee")) in ("listen", "init")]
        for srel, sfn, site in sites:
            if srel != crel or sfn.id != cfn.id or id(site) in _conditional(self.model, srel, sfn) \
                    or not (_plainly_runs(sfn, site) or self._in_try(srel, sfn, site)) \
                    or any(x <= at(site) for x in listens) or _started_before(self.model, srel, sfn, site):
                return False
        return bool(sites)

    def express(self) -> bool:
        if self.create is None:
            return False
        rel, fn, call = self.create
        args = call.get("args") or []
        if len(args) < 2:
            return True
        value, vrel, vfn = _value(self.model, rel, args[1], fn)
        if value.get("k") == "obj":
            return True
        if value.get("k") == "new":
            found = _origins(self.model, vrel, value.get("callee") or {}, vfn)
            return len(found) == 1 and found[0].kind == "npm" \
                and _symbol(found[0].key) == "npm:@nestjs/platform-express#ExpressAdapter"
        return False

    def _consumer_middleware(self) -> list:
        """Why each `consumer.apply()` middleware of the app may be authentication."""
        model, out = self.model, []
        for rel, cls in self.app.modules:
            for r, c in _lineage(model, rel, cls)[0]:
                fn = _method(model, r, c, "configure")
                if fn is None or not fn.params:
                    continue
                consumer = fn.params[0].name
                applied = [n for n in flow.tree(model.ir[r], fn) if n.get("k") == "call"
                           and prop_of(n.get("callee")) == "apply" and is_name(n["callee"].get("obj"), consumer)]
                uses = [n for n in flow.tree(model.ir[r], fn) if is_name(n, consumer)]
                if len(uses) != len(applied):
                    out.append(f"configure() at {r}:{fn.line} hands its consumer on")
                for call in applied:
                    for a in call.get("args") or []:
                        if not self._not_auth(r, a, fn):
                            out.append(f"the middleware {text(a)} at {r}:{call.get('line', 0)} may authenticate")
                break
        return out

    def _not_auth(self, rel, a, fn) -> bool:
        model = self.model
        found = _origins(model, rel, a, fn)
        if len(found) == 1 and found[0].kind == "class":
            hit = find_class(model, found[0])
            use = _method(model, hit[0], hit[1], "use") if hit else None
            return use is not None and (_logs_only(model, hit[0], use, hit[1])
                                        or auth._analyze_fn(model, hit[0], use, 0).cls == "not_auth")
        if len(found) == 1 and found[0].kind == "func":
            g = model.ir[found[0].file].function(found[0].key)
            if g is not None and _logs_only(model, found[0].file, g, None):
                return True
        return auth.classify_full(model, rel, a, fn).cls == "not_auth"

    def _app_use(self) -> list:
        """[(_Cls, label)] of the middleware of `app.use()` calls."""
        model, out = self.model, []
        for rel, f in _product(model):
            for fn in f.functions:
                for c in iter_calls(fn):
                    callee, args = c.get("callee") or {}, c.get("args") or []
                    if prop_of(callee) != "use" or not args or callee.get("k") != "member":
                        continue
                    ids = _app_sites(model, rel, callee["obj"], fn)[0]
                    if not self.create or (self.create[0], id(self.create[2])) not in ids:
                        continue
                    line = c.get("line", 0)
                    pathless = args[0].get("k") not in ("str", "tpl", "arr") \
                        and _strings(model, rel, args[0], fn)[:1] == [None]
                    sure = pathless and len(args) == 1 and self.express() and self.global_guard_sure(rel, fn, c) \
                        and id(c) not in _conditional(model, rel, fn) \
                        and not any(x.get("line", 0) <= line for x in iter_calls(fn)
                                    if prop_of(x.get("callee")) in ("listen", "init"))
                    for a in args:
                        if a.get("k") in ("str", "tpl"):
                            continue
                        got = auth.classify_full(model, rel, a, fn)
                        label = f"app.use({text(a)}) at {rel}:{line}"
                        if got.cls == "protective" and not sure:
                            got = _unknown(f"{label} may not run before every route", [rel])
                        out.append((got, label))
        return out


_LOGGER = "npm:@nestjs/common#Logger"


def _new_logger(model, rel, e, fn) -> bool:
    if not isinstance(e, dict) or e.get("k") != "new":
        return False
    found = _origins(model, rel, e.get("callee") or {}, fn)
    return len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _LOGGER


def _is_logger(model, rel, e, fn, cls) -> bool:
    """Is `e` a `Logger` of @nestjs/common: made here, held by a constant or by a field of `cls`?"""
    if _new_logger(model, rel, e, fn):
        return True
    if e.get("k") == "name":
        value, vrel, vfn = _value(model, rel, e, fn)
        return _new_logger(model, vrel, value, vfn)
    if cls is None or e.get("k") != "member" or not is_name(e.get("obj"), "this"):
        return False
    prop, top = e.get("prop"), _top(model, rel)
    ctor = _constructor(model, rel, cls)
    held = [_new_logger(model, rel, x.get("init"), top) for x in cls.fields if x.get("name") == prop]
    held += [_param_token(model, rel, ctor, p) == _LOGGER for p in (ctor.params if ctor else []) if p.name == prop]
    return held == [True]


def _logs_only(model, rel, fn: FunctionIR, cls) -> bool:
    """Is the middleware `fn` one that only logs: it always calls `next()`, and all else it does is
    reading the request and writing to a logger, also when the response is finished?"""
    names = [p.name for p in fn.params]
    if len(names) < 3 or not all(names[:3]) or any(n.get("k") == "return" for n in nodes(fn.body)):
        return False
    req, res, next_ = names[:3]
    passes = lambda e: (e or {}).get("k") == "call" and is_name(e.get("callee"), next_) and not e.get("args")
    if sum(s.get("k") == "expr" and passes(s.get("e")) for s in fn.body) != 1:
        return False
    for n in flow.tree(model.ir[rel], fn):
        k = n.get("k")
        if k in ("assign", "assignx", "throw") or k == "unary" and n.get("op") in ("delete", "++", "--"):
            return False
        if k == "new":
            if not (_new_logger(model, rel, n, fn) or is_name(n.get("callee"), "Date")):
                return False
        if k != "call" or passes(n):
            continue
        callee, args = n.get("callee") or {}, n.get("args") or []
        obj, prop = callee.get("obj") or {}, callee.get("prop")
        base = chain(callee)[0] or {}
        if base.get("k") == "name" and base.get("id") in ("console", "Date", "JSON") and not base.get("sym"):
            continue
        if obj.get("k") == "name" and obj.get("id") in (req, res) and prop in ("get", "header", "getHeader"):
            continue
        if obj.get("k") == "new" and is_name(obj.get("callee"), "Date"):
            continue
        if is_name(obj, res) and prop == "on" and len(args) == 2 and args[1].get("k") == "func" \
                and args[0].get("v") in ("finish", "close"):
            continue
        if not _is_logger(model, rel, obj, fn, cls):
            return False
    return True


class _Root:
    name, line = "<bootstrap>", 0


def _ends(s: dict) -> bool:
    """Is the statement `s` a `throw` or `process.exit(..)`?"""
    e = s.get("e") or {}
    callee = e.get("callee") or {}
    return s.get("k") == "throw" or s.get("k") == "expr" and callee.get("prop") == "exit" \
        and is_name(callee.get("obj"), "process")


def _plainly_runs(fn: FunctionIR, node: dict) -> bool:
    """Is `node` in a statement of `fn` that every run of it reaches: outside every branch, loop and
    `try`, with no `return` before it?"""
    for s in fn.body:
        here = any(n is node for n in nodes(s))
        if s.get("k") in ("if", "switch", "loop", "try", "block"):
            if here or any(n.get("k") == "return" for n in nodes(s)):
                return False
        elif s.get("k") in ("return", "throw") and not here:
            return False
        if here:
            return True
    return False


def _app_of(model, ctx: NestContext, aid: str) -> _App:
    memo = model.cache.setdefault("jsauth_nest_apps", {})
    if (id(ctx), aid) not in memo:
        memo[id(ctx), aid] = _App(model, ctx, ctx.apps[aid])
    return memo[id(ctx), aid]


# -- routes ------------------------------------------------------------------------

def _use_guards(model, decos: list):
    """([(file, expr, fn)], [why a guard is not certain]) of the `@UseGuards` among `decos`."""
    guards, doubts = [], []
    for x in decos:
        if x.symbol == _GUARDS and not x.maybe:
            guards += [(x.deco["file"], a, x.deco["scope"]) for a in x.deco.get("args") or []]
        elif x.symbol == _GUARDS:
            doubts.append(f"a guard at {x.deco.get('file')}:{x.deco.get('line', 0)} may not be applied")
        elif not x.symbol or x.maybe:
            doubts.append(f"a decorator at {x.deco.get('file')}:{x.deco.get('line', 0)} cannot be resolved")
        elif x.symbol.startswith("npm:") and not x.symbol[4:].startswith(_QUIET_PACKAGES):
            doubts.append(f"the decorator {x.symbol[4:]} may add a guard")
        elif not x.symbol.startswith("npm:") and _opaque(model, x.deco):
            doubts.append(f"the decorator {x.symbol} may add a guard")
    return guards, doubts


def _replaced_by_decorator(model, decos: list) -> bool:
    """Is a decorator applied after `@UseGuards` that may replace the method, and its guards with it?"""
    seen = False
    for x in decos:
        if x.symbol == _GUARDS:
            seen = True
        elif seen and x.symbol and not x.symbol.startswith("npm:") and _opaque(model, x.deco):
            return True
    return False


class _Verdict:
    def __init__(self):
        self.protective, self.unknown, self.reasons, self.files, self.skips = [], [], [], [], []
        self.never: list = []

    def add(self, c: _Cls, label: str) -> None:
        self.files += c.files
        self.never += c.never
        self.reasons.append(f"{label} is {c.cls} ({c.reason})")
        if c.cls == "protective":
            self.protective.append(label)
        elif c.cls == "unknown":
            self.unknown.append(f"{label}: {c.reason}")


def _resolve(model, route: Route, ctx: NestContext):
    info = ctx.routes.get(id(route))
    if info is None:
        return AuthState("unknown", "route registration not found", ["the route could not be located"]), [], None
    target = _Route(model, info)
    flags = [f for f in _FLAGS if route.meta.get(f)]
    facts = _facts(model)

    method_guards, method_doubts = _use_guards(model, target.method_decos or [])
    if target.method_decos is None:
        method_doubts.append("the decorators of the method cannot be read")
    class_guards, class_doubts = [], []
    for _, _, decos in target.classes:
        g, d = _use_guards(model, decos)
        class_guards += g
        class_doubts += d
    replaced = _replaced_by_decorator(model, target.method_decos or [])

    apps = [_app_of(model, ctx, a) for a in info.apps if a in ctx.apps]
    contexts = apps or [None]
    states = []
    all_texts, all_reasons, files, permit = [], [], [route.file, target.method_rel], []
    for app in contexts:
        judge = _Judge(model, target, app.providers if app else frozenset())
        verdict = _Verdict()
        own = _Verdict()
        skipped = []

        def judge_guard(rel, e, fn, label, into):
            found = judge.guards(rel, e, fn)
            for c in found:
                into.add(c, label)
                if c.cls == "not_auth" and "metadata" in c.reason:
                    skipped.append((rel, e, fn))

        for rel, e, fn in method_guards:
            label = f"@UseGuards({text(e)})"
            judge_guard(rel, e, fn, label, verdict)
            if not replaced:
                for c in judge.guards(rel, e, fn):
                    own.add(c, label)
        if replaced and verdict.protective:
            verdict.unknown.append("a decorator above @UseGuards may replace the method and its guards")
            verdict.protective = []
        for rel, e, fn in class_guards:
            judge_guard(rel, e, fn, f"@UseGuards({text(e)})", verdict)
        verdict.unknown += method_doubts + class_doubts
        verdict.reasons += method_doubts + class_doubts
        if app is not None:
            for where, rel, fn, e, given in app.app_guards:
                judge.injected = given
                judge_guard(rel, e, fn, f"{where}: {text(e)}", verdict)
                judge.injected = frozenset()
            verdict.unknown += app.unread
            verdict.reasons += app.unread
            for rel, e, fn, provable in app.app.global_guards:
                label = f"useGlobalGuards({text(e)})"
                if target.kind == "graphql":
                    verdict.unknown.append(f"{label}: whether it covers resolvers is not confirmed")
                elif not provable or not app.global_guard_sure(rel, fn, e):
                    verdict.unknown.append(f"{label} may not run before the app listens")
                elif target.kind == "ws" and facts.hybrid:
                    verdict.unknown.append(f"{label} does not cover the gateways of a hybrid app")
                else:
                    judge_guard(rel, e, fn, label, verdict)
            if target.kind != "ws":
                for c, label in app.uses:
                    if c.cls == "protective" and target.kind != "http":
                        c = _unknown(f"{label} is not judged for resolvers")
                    verdict.add(c, label)
                verdict.unknown += app.middleware
                verdict.reasons += app.middleware
            if app.app.unresolved:
                why = f"the module graph has parts that cannot be read ({app.app.unresolved[0]})"
                verdict.unknown.append(why)
        files += verdict.files
        all_reasons += verdict.reasons + verdict.unknown
        flagged = flags + ([] if app is not None else ["unmounted"] if route.meta.get("unmounted") else [])
        if flags:
            if own.protective:
                state = ("protected", own.protective[0])
            else:
                state = ("unknown", f"the route is flagged {flags[0]}")
        elif verdict.protective:
            state = ("protected", verdict.protective[0])
        elif verdict.unknown:
            state = ("unknown", verdict.unknown[0])
        elif flagged or app is None or route.meta.get("conditional"):
            state = ("unknown", "no app is known to serve this route as it is written")
        else:
            state = ("unprotected", "no authentication guard found")
            if skipped and _public(judge, skipped):
                permit.append(app)
        states.append(state)
        all_texts += verdict.protective if state[0] == "protected" else []
    files = list(dict.fromkeys(files))
    reasons = list(dict.fromkeys(all_reasons))
    order = ("unprotected", "unknown", "protected")  # the weakest of the apps
    worst = min(states, key=lambda s: order.index(s[0]))
    explicit = "PermitAll" if worst[0] == "unprotected" and permit \
        and len(permit) == len([s for s in states if s[0] == "unprotected"]) else None
    texts = list(dict.fromkeys(all_texts)) if worst[0] == "protected" else []
    return AuthState(worst[0], worst[1], reasons, files), texts, explicit


def _public(judge: _Judge, skipped: list) -> bool:
    """Is the route let through by a metadata value that is literally true, by a guard that would
    otherwise refuse?"""
    model = judge.model
    for rel, e, fn in skipped:
        hit = judge._hit(rel, e.get("callee") if e.get("k") == "new" else e, fn)
        if not hit:
            continue
        chain_ = _extends(model, *hit)[0]
        truthy = False
        for r, c in chain_:
            m = _method(model, r, c, "canActivate")
            for how, key, targets in _reflector_reads(model, r, m, chain_).values() if m else []:
                value = judge.route.value(model, key, how, targets)
                truthy = truthy or value[0] == "lit" and value[1] is True
        if truthy and judge.classify(*hit, ignore_metadata=True).cls == "protective":
            return True
    return False


def _adapter_given(model, app: _App) -> bool:
    """Is the app created on a server that may have middleware of its own?"""
    if app.create is None:
        return True
    rel, fn, call = app.create
    args = call.get("args") or []
    if len(args) < 2:
        return False
    e, erel, efn = _value(model, rel, args[1], fn)
    if e.get("k") == "obj":
        return False
    return e.get("k") != "new" or any(_value(model, erel, a, efn)[0].get("k") != "obj" for a in e.get("args") or [])


def _raw_middleware(model, app: _App) -> str | None:
    """Why middleware may be registered on the server under the app, where `app.use` is not the call."""
    for rel, f in _product(model):
        for fn in f.functions:
            for c in iter_calls(fn):
                callee = c.get("callee") or {}
                prop, args = prop_of(callee), c.get("args") or []
                if prop not in ("use", "register", "addHook") or callee.get("k") != "member" or not args:
                    continue
                on_app = app.create is not None \
                    and (app.create[0], id(app.create[2])) in _app_sites(model, rel, callee["obj"], fn)[0]
                if on_app and prop == "use":
                    continue  # read with the other `app.use` calls
                if not on_app and not _adapter(model, rel, callee["obj"], fn):
                    continue
                if prop == "addHook" or any(auth.classify_full(model, rel, a, fn).cls != "not_auth"
                                            for a in args if a.get("k") not in ("str", "tpl", "obj")):
                    return f"{prop}() on the server at {rel}:{c.get('line', 0)} may check the request"
    return None


def _inventory_state(model, route: Route, ctx: NestContext, kind: str, apps: list) -> AuthState:
    """A Swagger page is mounted on the HTTP adapter, so no guard covers it, global ones included;
    only what runs before the router can. A GraphQL endpoint runs its guards per resolver."""
    files = [route.file]

    def unknown(why):
        return AuthState("unknown", why, [why], files)

    if kind != inventory.SWAGGER:
        return unknown("guards run for each resolver, not for the endpoint")
    if not apps:
        return unknown("the app the page is set up on is not known")
    for aid in apps:
        app = _app_of(model, ctx, aid)
        for c, label in app.uses:
            if c.cls != "not_auth":
                return unknown(f"{label} runs before the page and may check the request")
        if _adapter_given(model, app):
            return unknown("the app is created on a server that may have middleware of its own")
        why = _raw_middleware(model, app)
        if why:
            return unknown(why)
    return AuthState("unprotected", "guards do not cover a page set up with SwaggerModule",
                     ["the page is mounted on the HTTP adapter, so no guard runs for it"], files)


def resolve(model, route: Route, ctx: NestContext) -> AuthState:
    """Resolve `route`'s auth state and record it on the route."""
    try:
        with proving(model):
            if id(route) in ctx.inventory:
                state = _inventory_state(model, route, ctx, *ctx.inventory[id(route)])
                return auth.record(route, state, [])
            state, texts, explicit = _resolve(model, route, ctx)
    except RecursionError:
        why = auth.too_deep(model, route.file, route.line)
        state, texts, explicit = AuthState("unknown", why, [why], [route.file]), [], None
    if explicit:
        route.explicit_access = explicit
    return auth.record(route, state, texts)


def never(model, ctx: NestContext) -> list:
    """(file, line, name, fid) of the guards of the project's routes that never deny."""
    seen: dict = {}
    with proving(model):
        for info in ctx.routes.values():
            try:
                target = _Route(model, info)
                judge = _Judge(model, target, frozenset())
                guards = []
                for _, _, decos in target.classes:
                    guards += _use_guards(model, decos)[0]
                guards += _use_guards(model, target.method_decos or [])[0]
                for aid in info.apps:
                    if aid not in ctx.apps:
                        continue
                    app = _app_of(model, ctx, aid)
                    judge.providers = app.providers
                    guards += [(rel, e, fn) for _, rel, fn, e, _ in app.app_guards]
                    guards += [(rel, e, fn) for rel, e, fn, _ in app.app.global_guards]
                for rel, e, fn in guards:
                    for c in judge.expr(rel, e, fn):
                        for frel, line, name, fid in c.never:
                            seen.setdefault((frel, fid), (line, name))
            except RecursionError:
                auth.too_deep(model, info.method[0], info.method[1].line)
    return [(rel, line, name, fid) for (rel, fid), (line, name) in seen.items()]
