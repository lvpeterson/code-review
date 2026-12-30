"""NestJS route discovery on the JS IR: controllers, resolvers and gateways, the module graph that
reaches them, and what a bootstrap adds to their paths.

The rules follow what the published packages do. A controller is served when a module reached through
`imports` from the module given to `NestFactory.create` lists it in `controllers` (resolvers and
gateways: `providers`). Base class routes are registered on every concrete controller; an override
without a decorator has no route. Where something cannot be read the route is listed and flagged
(`path_dynamic`, `method_dynamic`, `prefix_unverified`, `router_unresolved`, `base_unresolved`,
`decorator_unverified`, `decorator_conflict`, `conditional` for a module that may be off), never
dropped. What cannot be listed at all gets a scan note.

Nothing here says anything about authentication. `decorators` and `NestContext` are what the guard
rules build on.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from checks.jsengine import inventory
from checks.jsengine.bindings import Origin, _Ctx, _parse_sym, origins, resolve_function, resolve_value
from checks.jsengine.classes import base_origins, classes_of, find_class
from checks.jsengine.common import call_sites, is_test_file, read_lines, request_fields, route_gap, unrun
from checks.jsengine.exprs import chain, nodes, prop_of, text
from checks.jsengine.ir import ClassIR, FunctionIR, iter_calls
from checks.jsengine.project import read_jsonc
from core.models import Route

_COMMON = "npm:@nestjs/common#"
_GQL = "npm:@nestjs/graphql#"
_WS = "npm:@nestjs/websockets#"
_MS = "npm:@nestjs/microservices#"
_CREATE = "npm:@nestjs/core#NestFactory.create"
_REGISTER = "npm:@nestjs/core#RouterModule.register"
_GRAPHQL_MODULE = ("npm:@nestjs/graphql#GraphQLModule.forRoot", "npm:@nestjs/graphql#GraphQLModule.forRootAsync")

_ALL = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_VERBS = {"Get": ["GET"], "Post": ["POST"], "Put": ["PUT"], "Patch": ["PATCH"], "Delete": ["DELETE"],
          "Head": ["HEAD"], "Options": ["OPTIONS"], "All": _ALL, "Search": ["SEARCH"],
          "QueryMethod": ["QUERY"], "Propfind": ["PROPFIND"], "Proppatch": ["PROPPATCH"], "Mkcol": ["MKCOL"],
          "Copy": ["COPY"], "Move": ["MOVE"], "Lock": ["LOCK"], "Unlock": ["UNLOCK"]}
_HTTP = {_COMMON + n for n in (*_VERBS, "RequestMapping", "Sse")}
_OPERATIONS = {_GQL + n for n in ("Query", "Mutation", "Subscription")}
_MESSAGE = _WS + "SubscribeMessage"
_CLASS_KINDS = {_COMMON + "Controller": "http", _GQL + "Resolver": "graphql", _WS + "WebSocketGateway": "ws"}
_ROUTE_SYMS = _HTTP | _OPERATIONS | {_MESSAGE}
_SYMS = _ROUTE_SYMS | set(_CLASS_KINDS)
_GUARDS = _COMMON + "UseGuards"
_REGISTER_WHEN = "npm:@nestjs/config#ConditionalModule.registerWhen"
_CRUD = ("npm:@nestjsx/crud#Crud", "npm:@dataui/crud#Crud")
_ADAPTER_VERBS = {"get", "post", "put", "patch", "delete", "all", "options", "head", "use", "route", "register", "on"}
_MUTATORS = {"push", "unshift", "pop", "shift", "splice", "fill", "copyWithin"}
_SERVER_QUIET = {"address", "close", "setTimeout"}  # calls on the HTTP server that add no handler
_NAMED = 20  # how many classes or methods a note names before it counts the rest
_VALUES = _ROUTE_SYMS | set(_CLASS_KINDS) | {_COMMON + n for n in ("UseGuards", "SetMetadata", "Version", "Render")}
_KIND_OF = {**{s: "http" for s in _HTTP}, **{s: "graphql" for s in _OPERATIONS}, _MESSAGE: "ws"}
_ROUTE_NAMES = {s.rpartition("#")[2]: s for s in _ROUTE_SYMS | set(_CLASS_KINDS)}
_METHOD_NUMBERS = ("GET", "POST", "PUT", "DELETE", "PATCH", "ALL", "OPTIONS", "HEAD", "SEARCH")

_INPUTS = {_COMMON + n: n for n in ("Body", "Query", "Param", "Headers", "Req", "Request", "UploadedFile",
                                    "Ip", "Session", "UploadedFiles", "RawBody", "HostParam", "Cookies",
                                    "SignedCookies")}
_INPUTS.update({_GQL + "Args": "Args", _WS + "MessageBody": "MessageBody"})
_NAMELESS = {"Req", "Request", "Ip", "Session", "UploadedFiles", "RawBody"}

_DYNAMIC = "<dynamic>"
_NEUTRAL = "<neutral>"
_DEPTH = 8
_TEST_NOTE = "NestJS controllers in test files are not listed"


@dataclass
class NestRoute:
    kind: str                                     # "http" | "graphql" | "ws"
    controller: tuple[str, ClassIR]
    method: tuple[str, FunctionIR]
    apps: list[str]                               # ids of the apps that reach the controller


@dataclass
class NestApp:
    id: str
    file: str
    line: int
    modules: list[tuple[str, ClassIR]] = field(default_factory=list)   # reachable modules
    unresolved: list[str] = field(default_factory=list)                # imports or providers not read
    # useGlobalGuards: (file, expr, fn, provable)
    global_guards: list[tuple[str, dict, FunctionIR, bool]] = field(default_factory=list)


@dataclass
class NestContext:
    routes: dict[int, NestRoute]
    apps: dict[str, NestApp]
    # (file, class name) -> {"imports"|"controllers": [(file, class)], "providers": [(file, scope, expr)]}
    module_meta: dict[tuple[str, str], dict]
    # id(Route) -> (kind, app ids) of the documentation and GraphQL endpoints; no guard is read for them
    inventory: dict[int, tuple[str, list[str]]] = field(default_factory=dict)


# -- names and values -------------------------------------------------------------

def _symbol(key: str) -> str:
    """`npm:@nestjs/common/decorators#Get` is the same symbol as `npm:@nestjs/common#Get`."""
    return re.sub(r"^(npm:@nestjs/[^/#]+)/[^#]*#", r"\1#", key)


def _top(model, rel: str) -> FunctionIR:
    f = model.ir[rel]
    return f.function(f.top)


def _scope(model, rel: str, line: int) -> FunctionIR:
    """The innermost function around a class of `rel` that starts at `line`."""
    cache = model.cache.setdefault("jsnest_scope", {})
    if (rel, line) not in cache:
        f = model.ir[rel]
        held = [g for g in f.functions if g.id != f.top and g.class_ is None and g.line <= line <= g.end_line]
        cache[rel, line] = max(held, key=lambda g: g.line) if held else f.function(f.top)
    return cache[rel, line]


def _origins(model, rel: str, expr: dict, fn: FunctionIR) -> list:
    cache = model.cache.setdefault("jsnest_origins", {})
    key = (rel, id(expr), fn.id)
    if key not in cache:
        cache[key] = (expr, origins(model, rel, expr, fn))  # the expression is kept: its id is the key
    return cache[key][1]


def _packages(model) -> set[str]:
    cache = model.cache.get("jsnest_deps")
    if cache is None:
        cache = model.cache["jsnest_deps"] = set().union(*(p.deps for p in model.packages)) \
            - {p.name for p in model.packages if p.name}
    return cache


def _package_name(spec: str) -> str:
    return "/".join(spec.split("/")[:2 if spec.startswith("@") else 1])


def _alias(model, spec: str) -> bool:
    """May `spec` be the project's own code under another name (tsconfig paths, baseUrl, `#`, `~`)?"""
    if _package_name(spec) in _packages(model) or spec.startswith("@nestjs/"):
        return False
    found = model.cache.get("jsnest_alias")
    if found is None:
        patterns, roots = [], {r.split("/")[0].rsplit(".", 1)[0] for r in model.files}
        for path in model.tsconfigs:
            options = read_jsonc(path).get("compilerOptions")
            if not isinstance(options, dict):
                continue
            paths = options.get("paths")
            patterns += [p for p in paths if isinstance(p, str) and p != "*"] if isinstance(paths, dict) else []
            if isinstance(options.get("baseUrl"), str):
                roots |= {part.rsplit(".", 1)[0] for r in model.files for part in r.split("/")[:-1]}
        found = model.cache["jsnest_alias"] = (patterns, roots)
    patterns, roots = found
    return spec.startswith(("#", "~", "@/", ".", "/")) or any(fnmatch.fnmatchcase(spec, p) for p in patterns) \
        or spec.split("/")[0] in roots


def _is_package(model, o: Origin) -> bool:
    """Is the origin something of an installed package, which is ignored?"""
    if not o.key.startswith("npm:") or o.kind not in ("npm", "call", "new"):
        return False
    spec = o.key[4:].rpartition("#")[0]
    return spec.startswith("@nestjs/") or _package_name(spec) in _packages(model)


def _returns(fn: FunctionIR) -> list:
    out, stack = [], list(reversed(fn.body))
    while stack:
        s = stack.pop()
        if s.get("k") == "return":
            if s.get("e"):
                out.append(s["e"])
            continue
        for key in ("then", "else", "body", "catch", "finally"):
            stack.extend(reversed(s.get(key) or []))
        for case in s.get("cases") or []:
            stack.extend(reversed(case.get("body") or []))
    return out


def _function(model, rel: str, expr: dict, fn: FunctionIR):
    """(file, function) when `expr` is one first-party function."""
    found = _origins(model, rel, expr, fn)
    if len(found) != 1 or found[0].kind != "func":
        return None
    f = model.ir.get(found[0].file)
    g = f.function(found[0].key) if f else None
    return (found[0].file, g) if g else None


def _value(model, rel: str, e: dict, fn: FunctionIR):
    """(expr, file, fn) behind a name or member; the expression itself when it cannot be followed."""
    for _ in range(3):
        if e.get("k") == "await":
            e = e["e"]
            continue
        if e.get("k") not in ("name", "member"):
            break
        got = resolve_value(model, rel, e, fn, deep=True)
        if got is None or got[0] is e:
            break
        e, rel, fn = got
    return e, rel, fn


def _strings(model, rel: str, e, fn: FunctionIR, env: dict | None = None, depth: int = 0) -> list:
    """The strings `e` stands for, each None when it cannot be read; an array gives one per item."""
    if not isinstance(e, dict) or depth > _DEPTH:
        return [None]
    k, d = e.get("k"), depth + 1
    if k == "str":
        return [e.get("v", "")]
    if k == "num":
        return [str(e.get("v"))]
    if env and k == "name" and e.get("id") in env:
        a, afile, afn = env[e["id"]]
        return _strings(model, afile, a, afn, None, d)
    if k == "tpl" and not e.get("tag"):
        out = ""
        for p in e.get("parts") or []:
            got = [p] if isinstance(p, str) else _strings(model, rel, p, fn, env, d)
            if len(got) != 1 or got[0] is None:
                return [None]
            out += got[0]
        return [out]
    if k == "bin" and e.get("op") == "+":
        a, b = _strings(model, rel, e["l"], fn, env, d), _strings(model, rel, e["r"], fn, env, d)
        return [a[0] + b[0]] if len(a) == len(b) == 1 and None not in (a[0], b[0]) else [None]
    if k == "arr":
        out = []
        for item in e.get("items") or []:
            out += _strings(model, rel, item["e"] if item.get("k") == "spread" else item, fn, env, d)
        return out
    if k in ("name", "member"):
        got = resolve_value(model, rel, e, fn, deep=True)
        if got is not None and got[0] is not e:
            return _strings(model, got[1], got[0], got[2], None, d)
    return [None]


def _object(model, rel: str, e: dict, fn: FunctionIR, depth: int = 0):
    """({key: expr}, open, file, fn) of an object literal behind `e`, `open` when it may hold more
    than what is listed; None when `e` is not one that can be read."""
    e, rel, fn = _value(model, rel, e, fn)
    if e.get("k") != "obj":
        return None
    props, unread = {}, False
    for p in e.get("props") or []:
        if p.get("spread"):
            inner = _object(model, rel, p["value"], fn, depth + 1) if depth < _DEPTH else None
            if inner is None:
                unread = True
            else:
                props.update(inner[0])
                unread = unread or inner[1]
        elif p.get("key") is None or p.get("computed") is not None and p["computed"].get("k") != "str":
            unread = True
        else:
            props[p["key"]] = p["value"]
    return props, unread, rel, fn


# -- decorators -------------------------------------------------------------------

@dataclass
class _Deco:
    symbol: str
    deco: dict       # the decorator, with "file" and "scope": where its expressions are written
    doubt: bool = False  # the symbol is only a guess from the name
    maybe: bool = False  # applied on a branch that may not run
    blind: bool = False  # a factory gives back something that cannot be followed


def decorators(model, file: str, items: list[dict], fn: FunctionIR) -> list[tuple[str, dict]]:
    """`(npm symbol or "<file>#<fid>", decorator)` for the decorators `items`, written in `fn` of
    `file`, in source order; a first-party decorator made with `applyDecorators(...)` gives the ones
    it applies, an unresolved one has the symbol "". Each returned dict holds `file` and `scope`, the
    function its expressions are written in.

    A decorator that may not run (a factory with several returns, a return inside `if`, `switch`,
    `try` or a loop, `&&`, `||`, a conditional expression, arguments that depend on one) also has the
    symbol "": it proves nothing. Its dict then holds `conditional: True` and `symbol_if_run`."""
    return [("", {**x.deco, "conditional": True, "symbol_if_run": x.symbol}) if x.maybe else (x.symbol, x.deco)
            for d in items for x in _expand(model, file, d, fn)]


def _every(model, file: str, items: list[dict], fn: FunctionIR) -> list[tuple[str, dict]]:
    """Like `decorators`, with the ones that may not run under their own symbol: inputs are inputs."""
    return [(x.symbol, x.deco) for d in items for x in _expand(model, file, d, fn)]


def _expand(model, rel: str, deco: dict, fn: FunctionIR) -> list[_Deco]:
    """The decorators one decorator applies, in the order `applyDecorators` applies them."""
    cache = model.cache.setdefault("jsnest_deco", {})
    key = (rel, id(deco))
    if key not in cache:
        here = {**deco, "file": rel, "scope": fn}
        cache[key] = (deco, _applied(model, rel, fn, deco["callee"], deco.get("args") or [], here, 0))
    return cache[key][1]


def _applied(model, rel, fn, callee, args, deco, depth) -> list[_Deco]:
    found = _origins(model, rel, callee, fn)
    if len(found) != 1:
        return [_Deco("", deco)]
    o = found[0]
    if o.kind == "npm":
        sym = _symbol(o.key)
        spec = sym[4:].rpartition("#")[0]
        name = sym.rpartition("#")[2]
        if name in _ROUTE_NAMES and not spec.startswith("@nestjs/") and _alias(model, spec):
            return [_Deco(_ROUTE_NAMES[name], deco, doubt=True)]
        return [_Deco(sym, deco, maybe=sym == _GUARDS and any(_unsure(model, rel, a, fn) for a in args))]
    if o.kind == "call" and _symbol(o.key) == _COMMON + "applyDecorators" and o.site and depth < _DEPTH:
        out = _composed(model, o.file, _scope(model, o.file, o.line), o.site, {}, depth)  # `const A = applyDecorators()`
        return _doubted(out) if _reassigned(model, rel, callee, fn, o) else out
    # `const X = SetMetadata(..)`, used as `@X`; other values (`createParamDecorator`) keep their own name
    if o.kind == "call" and o.site and not args and depth < _DEPTH and _symbol(o.key) in _VALUES:
        out = _applied(model, o.file, _scope(model, o.file, o.line), o.site["callee"], o.site.get("args") or [],
                       {**o.site, "file": o.file, "scope": _scope(model, o.file, o.line)}, depth + 1)
        return _doubted(out) if _reassigned(model, rel, callee, fn, o) else out
    if o.kind == "call" and o.key.startswith("npm:") and _symbol(o.key) not in _VALUES:
        return [_Deco(_symbol(o.key), deco)]
    if o.kind == "func" and depth < _DEPTH:
        f = model.ir[o.file].function(o.key)
        if f is not None:
            return _factory(model, o, f, rel, fn, args, deco, depth)
    name = callee.get("id") or prop_of(callee) or ""
    if o.kind == "unknown" and name in _ROUTE_NAMES:
        return [_Deco(_ROUTE_NAMES[name], deco, doubt=True)]
    return [_Deco("", deco)]


def _doubted(out: list) -> list:
    for x in out:
        x.maybe = True
    return out


def _reassigned(model, rel, e, fn, o: Origin) -> bool:
    """Is the name `e` bound to more than the one call `o` names?"""
    if e.get("k") != "name":
        return False
    got = resolve_value(model, rel, e, fn, deep=True)
    return got is None or got[0] is not o.site


def _changed(model, rel: str, e: dict) -> bool:
    """Are items taken out of the array the name `e` holds?"""
    if e.get("k") != "name" or rel not in model.ir:
        return False
    return any(prop_of(c.get("callee")) in ("pop", "shift", "splice") and c["callee"]["obj"].get("id") == e.get("id")
               for fn in model.ir[rel].functions for c in iter_calls(fn))


def _unsure(model, rel, a, fn, depth=0) -> bool:
    """May the guard argument `a` be left out, or be another one? Certain is only what is there in
    every case."""
    k = a.get("k")
    if k == "cond" or k == "bin" and a.get("op") in ("&&", "||", "??") or depth > _DEPTH:
        return True
    if k == "arr":
        return any(_unsure(model, rel, i, fn, depth + 1) for i in a.get("items") or [])
    if k == "spread":
        # only an array literal nothing changes says what is in it
        value, vrel, vfn = _value(model, rel, a["e"], fn)
        return value.get("k") != "arr" or id(value) in _mutated(model) or _unsure(model, vrel, value, vfn, depth + 1)
    if k in ("name", "member"):
        value, vrel, vfn = _value(model, rel, a, fn)
        if value is not a:
            return _unsure(model, vrel, value, vfn, depth + 1)
        return len(_origins(model, rel, a, fn)) > 1
    return False


def _mutated(model) -> dict:
    """{id: literal} of the array literals that some code changes, under whatever name."""
    found = model.cache.get("jsnest_mutated")
    if found is None:
        found = model.cache["jsnest_mutated"] = {}
        for rel, f in model.ir.items():
            for fn in f.functions:
                targets = []
                for c in iter_calls(fn):
                    callee, args = c.get("callee") or {}, c.get("args") or []
                    if prop_of(callee) in ("call", "apply") and args:  # `Array.prototype.push.call(list, x)`
                        callee, target = callee["obj"], args[0]
                    else:
                        target = callee.get("obj")
                    if prop_of(callee) in _MUTATORS:
                        targets.append(target)
                for n in nodes(fn.body):
                    t = n.get("target") if n.get("k") in ("assign", "assignx") else \
                        n.get("e") if n.get("k") == "unary" and n.get("op") == "delete" else None
                    # `.length = ..`, `[i] = ..` and `delete [i]`
                    if t and t.get("k") == "member" and (t.get("prop") is None or t["prop"] == "length"):
                        targets.append(t["obj"])
                for target in targets:
                    if target.get("k") in ("name", "member"):
                        value = _value(model, rel, target, fn)[0]
                        if value.get("k") == "arr":
                            found[id(value)] = value
    return found


def _returned(f: FunctionIR) -> list:
    """[(expression or None, inside a branch)] for every `return` of `f`."""
    out, stack = [], [(s, False) for s in reversed(f.body)]
    while stack:
        s, nested = stack.pop()
        if s.get("k") == "return":
            out.append((s.get("e"), nested))
            continue
        below = nested or s.get("k") in ("if", "loop", "switch", "try")
        for key in ("then", "else", "body", "catch", "finally"):
            stack.extend((x, below and key != "finally") for x in reversed(s.get(key) or []))
        for case in s.get("cases") or []:
            stack.extend((x, True) for x in reversed(case.get("body") or []))
    return out


# what these globals are given stays as it is
_PURE_GLOBALS = {"console", "Array", "String", "Number", "Boolean", "JSON", "Set", "Map", "Error"}


def _used_params(f: FunctionIR, returns: list) -> set:
    """The parameters of the factory `f` that what it returns names."""
    named = {n.get("id") for e, _ in returns if e is not None for n in nodes(e) if n.get("k") == "name"}
    return {p.name for p in f.params if p.name in named}


def _params_kept(model, rel: str, f: FunctionIR, names: set, depth=0) -> bool:
    """Do the parameters `names` of `f` surely keep what they were given? Every use of one has to be a
    direct or spread argument of a decorator, a call of the parameter itself, or a read that hands no
    reference on: any other use may change it."""
    if not names:
        return True
    if depth > _DEPTH:
        return False
    todo, inner = [f], []
    while todo:
        g = todo.pop()
        inner.append(g)
        todo += [h for n in nodes(g.body) if n.get("k") == "func" and (h := model.ir[rel].function(n.get("ref")))]
    given = {p.name for p in f.params if p.name}
    for g in inner:
        if g is not f and names & {p.name for p in g.params}:
            return False
        if any(n.get("k") == "var" and n.get("name") in given for n in nodes(g.body)):
            return False
        stack = [(g.body, ())]
        while stack:
            n, above = stack.pop()
            if isinstance(n, list):
                stack.extend((x, above) for x in n)
            elif isinstance(n, dict):
                if n.get("k") == "name" and n.get("id") in names | {"arguments"} \
                        and not _use_keeps(model, rel, g, n, above, depth):
                    return False
                stack.extend((v, (*above, n)) for v in n.values() if isinstance(v, (dict, list)))
    return True


_READS = {"join", "includes", "toUpperCase", "toLowerCase"}


def _use_keeps(model, rel: str, g: FunctionIR, name: dict, above: tuple, depth: int) -> bool:
    """Does the use `name` of a parameter, inside the nodes `above`, leave its value as it is?"""
    child, literal = name, False
    for p in reversed(above):
        k = p.get("k")
        if k in ("call", "new"):
            if p.get("callee") is child:
                # the parameter is called, or gives a text; another method of it may change it
                return child is name or child.get("obj") is name and child.get("prop") in _READS
            return _takes(model, rel, g, p, child, literal, depth)
        if k in ("arr", "obj"):
            literal = True
        elif k is None or k in ("spread", "await") or k == "member" and p.get("obj") is child \
                or k == "bin" and (p.get("op") in ("||", "??") or p.get("op") == "&&" and p.get("r") is child) \
                or k == "cond" and p.get("test") is not child:
            pass  # part of the value that goes on: judged by where that goes
        elif k == "unary":
            return p.get("op") not in ("delete", "++", "--")
        elif k == "tpl":
            return not p.get("tag")
        else:  # compared, tested or left unused
            return k in ("bin", "cond", "if", "switch", "expr")
        child = p
    return False


def _takes(model, rel: str, g: FunctionIR, call: dict, arg: dict, literal: bool, depth: int) -> bool:
    """Does `call` leave its argument `arg` as it is? `literal`: the parameter is inside an array or
    object literal there, which only a decorator of NestJS is trusted with."""
    callee, args = call.get("callee") or {}, call.get("args") or []
    base = chain(callee)[0] or {}
    if base.get("k") == "name" and base.get("id") in _PURE_GLOBALS and not base.get("sym") \
            and prop_of(callee) not in ("call", "apply"):
        return True
    found = _origins(model, rel, callee, g)
    if found and all(o.key.startswith("npm:@nestjs/") for o in found):
        return True
    if literal or len(found) != 1 or found[0].kind != "func":
        return False
    h = model.ir[found[0].file].function(found[0].key)
    at = next((i for i, a in enumerate(args) if a is arg), None)
    if h is None or at is None or not h.params:
        return False
    # a rest parameter takes what is spread into it
    taken = h.params[min(at, len(h.params) - 1)].name
    return bool(taken) and _params_kept(model, found[0].file, h, {taken}, depth + 1)


def _factory(model, o, f, rel, fn, args, deco, depth) -> list[_Deco]:
    """What the first-party decorator factory `f` applies."""
    env = {p.name: _closed(model, rel, a, fn) for p, a in zip(f.params, args) if p.name}
    for i, p in enumerate(f.params):
        if p.name and _is_rest(model, o.file, f, p.name):
            env[p.name] = {"k": "arr", "line": f.line, "items": [_closed(model, rel, a, fn) for a in args[i:]]}
    out: list = []
    returns = _returned(f)
    for e, _ in returns:
        if e is not None:
            out += _result(model, o.file, f, e, env, deco, depth, 0)
    for x in out:
        x.blind = x.blind or x.symbol == ""  # part of what it returns cannot be read
    if len(returns) > 1 or any(nested for _, nested in returns) \
            or not _params_kept(model, o.file, f, _used_params(f, returns)):
        _doubted(out)
    known = any(x.symbol in _SYMS for x in out)
    if not out or any(x.symbol == "" for x in out):
        hidden = _mentions(model, o.file, f)
        if hidden and not known:
            out += [_Deco(s, deco, doubt=True) for s in hidden]
            known = True
    if not known:
        named = _references(model, o.file, f, f.body) | _references(model, rel, fn, args)
        # the verb and the path of an HTTP route are not known: every method, a dynamic path
        guesses = {_COMMON + "All" if s in _HTTP else s for s in named}
        out += [_Deco(s, deco, doubt=True, blind=True) for s in sorted(guesses)]
    return out or [_Deco(f"{o.file}#{o.key.rpartition('#')[2]}", deco)]


def _result(model, rel, f, e, env, deco, depth, hops) -> list[_Deco]:
    """What the value `e`, returned by the factory `f` of `rel`, applies."""
    blind = [_Deco("", deco, blind=True)]
    again = lambda x, r=rel, g=f, n=env: _result(model, r, g, x, n, deco, depth, hops + 1)
    if hops > _DEPTH or depth > _DEPTH:
        return blind
    k = e.get("k")
    if k in ("await", "assignx"):
        return again(e["e" if k == "await" else "value"])
    if k == "cond":
        return _doubted(again(e["then"]) + again(e["else"]))
    if k == "bin" and e.get("op") in ("&&", "||", "??"):
        return _doubted((again(e["l"]) if e["op"] != "&&" else []) + again(e["r"]))
    if k in ("str", "num", "bool", "null", "tpl", "obj", "arr", "regex", "class") \
            or k == "name" and e.get("id") == "undefined":
        return []
    if k == "func":
        return blind if _applies_unread(model, rel, model.ir[rel].function(e.get("ref"))) else []
    if k == "call":
        call = _substitute(e, env)  # `verb(p)` with `Get` passed for `verb`
        inner = _origins(model, rel, call["callee"], f)
        kind = inner[0].kind if len(inner) == 1 else ""
        if kind == "npm" and _symbol(inner[0].key) == _COMMON + "applyDecorators":
            return _composed(model, rel, f, e, env, depth)
        if kind in ("npm", "func"):
            return _applied(model, rel, f, call["callee"], call.get("args") or [],
                            {**call, "file": rel, "scope": f}, depth + 1)
        if text(e["callee"]).startswith("Reflect."):
            return []
        return blind
    if k in ("name", "member"):
        found = _origins(model, rel, e, f)
        if len(found) == 1 and found[0].kind == "func":
            g = model.ir[found[0].file].function(found[0].key)
            return blind if _applies_unread(model, found[0].file, g) else []
        if found and all(x.kind == "call" and x.site is not None for x in found):
            out: list = []
            for x in found:
                g = _scope(model, x.file, x.line)
                local = x.file == rel and f.line <= x.line <= (f.end_line or f.line)
                out += again(x.site, x.file, g, env if local else {})
            if len(found) > 1 or _reassigned(model, rel, e, f, found[0]):
                _doubted(out)
            return out
        got = resolve_value(model, rel, e, f, deep=True)
        if got is not None and got[0] is not e:
            return again(got[0], got[1], got[2], {})
    return blind


def _applies_unread(model, rel: str, g: FunctionIR | None) -> bool:
    """Does the hand-written decorator `g` apply a decorator that cannot be read (`M[m](p)(t, k)`)?"""
    todo, done = [g], set()
    while todo:
        g = todo.pop()
        if g is None or g.id in done:
            continue
        done.add(g.id)
        for n in nodes(g.body):
            if n.get("k") == "func":
                todo.append(model.ir[rel].function(n.get("ref")))
            elif n.get("k") == "call" and (n.get("callee") or {}).get("k") == "call":
                found = _origins(model, rel, n["callee"]["callee"], g)
                if len(found) != 1 or found[0].kind not in ("npm", "func"):
                    return True
                if found[0].kind == "func":
                    h = model.ir[found[0].file].function(found[0].key)
                    if h and _references(model, found[0].file, h, h.body):
                        return True
    return False


def _references(model, rel: str, fn: FunctionIR, root) -> set[str]:
    """The nest route and class decorators that `root`, written in `fn` of `rel`, can get at: called
    or only named, directly, through a table or through a first-party function."""
    out: set = set()
    todo, done = [(rel, fn, root, 0)], set()
    while todo:
        r, g, tree, depth = todo.pop()
        for n in nodes(tree):
            k = n.get("k")
            if k == "func" and depth < _DEPTH:
                h = model.ir[r].function(n.get("ref"))
                if h and (r, h.id) not in done:
                    done.add((r, h.id))
                    todo.append((r, h, h.body, depth + 1))
            if k not in ("name", "member"):
                continue
            for o in _origins(model, r, n, g):
                if o.kind == "npm" and _symbol(o.key) in _SYMS:
                    out.add(_symbol(o.key))
                elif o.kind == "func" and depth < _DEPTH and (o.file, o.key) not in done:
                    done.add((o.file, o.key))
                    h = model.ir[o.file].function(o.key)
                    if h:
                        todo.append((o.file, h, h.body, depth + 1))
            if k == "name" and depth < _DEPTH:
                got = resolve_value(model, r, n, g, deep=True)
                if got and got[0] is not n and got[0].get("k") in ("obj", "arr") and id(got[0]) not in done:
                    done.add(id(got[0]))
                    todo.append((got[1], got[2], got[0], depth + 1))
    return out


def _is_rest(model, rel: str, f: FunctionIR, name: str) -> bool:
    """`(...name)`: the IR does not mark a rest parameter, the signature does."""
    source = "\n".join(read_lines(model, rel)[f.line - 1:f.end_line or f.line])
    signature = re.split(r"=>|\{", source, maxsplit=1)[0]
    return re.search(r"\.\.\.\s*%s\b" % re.escape(name), signature) is not None


def _composed(model, rel, fn, call, env, depth) -> list[_Deco]:
    """What `applyDecorators(...)` applies, argument by argument."""
    out = []
    for a in call.get("args") or []:
        if a.get("k") == "spread":
            e = a["e"]
            if e.get("k") in ("cond", "bin") and depth < _DEPTH:
                branches = [e[x] for x in ("then", "else", "l", "r") if isinstance(e.get(x), dict)]
                out += _doubted(_composed(model, rel, fn, {"args": [{**a, "e": b} for b in branches]}, env,
                                          depth + 1))
                continue
            items = _value(model, rel, e, fn)
            if items[0].get("k") != "arr" or _grown(model, items[1], e):
                out.append(_Deco("", {"callee": e, "args": [], "line": a.get("line", 0), "file": rel,
                                      "scope": fn}))
            if items[0].get("k") == "arr" and depth < _DEPTH:
                got = _composed(model, items[1], items[2], {"args": items[0]["items"]}, env, depth + 1)
                out += _doubted(got) if _changed(model, items[1], e) else got
            continue
        a = _substitute(a, env)
        k = a.get("k")
        if k in ("cond", "bin") and depth < _DEPTH:
            branches = [a["then"], a["else"]] if k == "cond" else \
                [a["r"]] if a.get("op") == "&&" else [a["l"], a["r"]]
            out += _doubted(_composed(model, rel, fn, {"args": branches}, env, depth + 1))
        elif k == "call":
            out += _applied(model, rel, fn, a["callee"], a.get("args") or [], {**a, "file": rel, "scope": fn},
                            depth + 1)
        else:
            out += _applied(model, rel, fn, a, [], {"callee": a, "args": [], "line": a.get("line", 0),
                                                    "file": rel, "scope": fn}, depth + 1)
    return out


def _closed(model, rel, a, fn) -> dict:
    """The argument `a` as an expression that means the same in the factory's file."""
    got = _strings(model, rel, a, fn)
    if None not in got:
        items = [{"k": "str", "line": a.get("line", 0), "v": s} for s in got]
        if a.get("k") == "arr" or len(items) != 1:
            return {"k": "arr", "line": a.get("line", 0), "items": items}
        return items[0]
    return a


def _substitute(node, env):
    if not env:
        return node
    if isinstance(node, list):
        return [_substitute(v, env) for v in node]
    if not isinstance(node, dict):
        return node
    if node.get("k") == "name" and node.get("id") in env:
        return env[node["id"]]
    return {k: _substitute(v, env) if isinstance(v, (dict, list)) else v for k, v in node.items()}


def _mentions(model, rel: str, f: FunctionIR) -> list[str]:
    """The nest route and class decorators that the code of a factory names, however it uses them."""
    out, todo, done = [], [f], set()
    while todo:
        g = todo.pop()
        if g is None or g.id in done:
            continue
        done.add(g.id)
        for n in nodes(g.body):
            if n.get("k") == "func":
                todo.append(model.ir[rel].function(n.get("ref")))
            elif n.get("k") == "call":
                for o in _origins(model, rel, n.get("callee") or {}, g):
                    sym = _symbol(o.key) if o.kind == "npm" else ""
                    if (sym in _ROUTE_SYMS or sym in _CLASS_KINDS) and sym not in out:
                        out.append(sym)
    return out


# -- classes ----------------------------------------------------------------------

@dataclass
class _Handler:
    kind: str
    rel: str
    fn: FunctionIR
    decos: list  # every _Deco of the method, expanded, in application order
    route: _Deco


@dataclass
class _Class:
    rel: str
    cls: ClassIR
    owners: dict                 # kind -> (class decorator, its own or inherited; two of the kind)
    handlers: list
    broken: bool                 # a base class cannot be read

    def owner(self, kind: str) -> _Deco | None:
        return self.owners.get(kind, (None, False))[0]


def _class_decos(model, rel: str, cls: ClassIR) -> list:
    """The class decorators, expanded, in application order (source: bottom first)."""
    scope = _scope(model, rel, cls.line)
    return [x for d in reversed(cls.decorators) for x in _expand(model, rel, d, scope)]


def _lineage(model, rel: str, cls: ClassIR):
    """([(file, class)] from `cls` up, whether a base could not be read)."""
    out, seen = [(rel, cls)], {id(cls)}
    while cls.extends is not None:
        cache = model.cache.setdefault("jsnest_base", {})
        if id(cls) not in cache:
            found = base_origins(model, rel, cls)
            hit = find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
            cache[id(cls)] = hit
        hit = cache[id(cls)]
        if hit is None or id(hit[1]) in seen or len(out) > _DEPTH:
            return out, True
        rel, cls = hit
        seen.add(id(cls))
        out.append(hit)
    return out, False


def _methods(model, rel: str, cls: ClassIR):
    """[(name, decos, function)] of one class, as written; the later of two of a name wins."""
    cache = model.cache.setdefault("jsnest_methods", {})
    if id(cls) not in cache:
        f, out = model.ir[rel], {}
        for fid in cls.methods:
            m = f.function(fid)
            if m is None or m.name is None or m.static:
                continue
            decos = [x for d in reversed(m.decorators) for x in _expand(model, rel, d, _scope(model, rel, cls.line))]
            out[m.name if not m.computed else (m.name, fid)] = (m, decos)
        cache[id(cls)] = out
    return cache[id(cls)]


def _read_class(model, rel: str, cls: ClassIR) -> _Class:
    cache = model.cache.setdefault("jsnest_class", {})
    if id(cls) in cache:
        return cache[id(cls)]
    lineage, broken = _lineage(model, rel, cls)
    owners: dict = {}
    for r, c in lineage:
        here: dict = {}
        for x in _class_decos(model, r, c):
            if x.symbol in _CLASS_KINDS:
                here.setdefault(_CLASS_KINDS[x.symbol], []).append(x)
        for kind, found in here.items():
            owners.setdefault(kind, (found[-1], len(found) > 1))
    handlers, seen = [], set()
    for r, c in lineage:
        for name, (m, decos) in _methods(model, r, c).items():
            if name in seen:
                continue
            seen.add(name)
            if m.accessor:
                continue
            routes = [x for x in decos if x.symbol in _ROUTE_SYMS]
            if routes:
                # the topmost registers; one that is only a guess does not hide a readable one below it
                taken = [routes[-1]]
                if routes[-1].blind:
                    taken += [x for x in routes if not x.blind][-1:]
                handlers += [_Handler(_KIND_OF[x.symbol], r, m, decos, x) for x in taken]
    handlers.sort(key=lambda h: (h.rel, h.fn.line))
    cache[id(cls)] = _Class(rel, cls, owners, handlers, broken)
    return cache[id(cls)]


# -- the module graph ---------------------------------------------------------------

@dataclass
class _Graph:
    """What one app reaches."""

    app: NestApp
    modules: dict = field(default_factory=dict)      # id(cls) -> (rel, cls)
    controllers: dict = field(default_factory=dict)  # id(cls) -> (rel, cls, {module ids})
    providers: dict = field(default_factory=dict)    # id(cls) -> (rel, cls)
    mounts: dict = field(default_factory=dict)       # id(module cls) -> [paths]
    router_unread: bool = False
    graphql: list = field(default_factory=list)      # (path | None, use global prefix | None)
    off: bool = False                                # some import depends on a condition
    conditional: set = field(default_factory=set)    # (part, id(cls)) reached only through such a one


class _Walker:
    def __init__(self, model, graph: _Graph, meta: dict, plain: bool = False):
        self.model, self.graph, self.meta = model, graph, meta
        self.plain = plain  # leave out what a condition may switch off
        self.todo: list = []
        self.done: set = set()
        self.dynamic: set = set()

    def unread(self, rel, e) -> None:
        entry = f"{rel}:{e.get('line', 0)} {text(e)}"
        if entry not in self.graph.app.unresolved:
            self.graph.app.unresolved.append(entry)

    def module(self, rel: str, cls: ClassIR) -> None:
        if id(cls) not in self.graph.modules:
            self.graph.modules[id(cls)] = (rel, cls)
            self.todo.append((rel, cls))

    def run(self) -> None:
        while self.todo:
            rel, cls = self.todo.pop(0)
            self.meta.setdefault((rel, cls.name), {"imports": [], "controllers": [], "providers": []})
            for r, c in _lineage(self.model, rel, cls)[0]:
                found = [x for x in _class_decos(self.model, r, c) if x.symbol == _COMMON + "Module"]
                if found:
                    self.metadata((rel, cls), found[-1])
                    break

    def metadata(self, owner, x: _Deco) -> None:
        args = x.deco.get("args") or []
        if not args:
            return
        obj = _object(self.model, x.deco["file"], args[0], x.deco["scope"])
        if obj is None:
            self.unread(x.deco["file"], args[0])
            return
        props, unread, rel, fn = obj
        if unread:
            self.unread(rel, args[0])
        self.object(owner, props, rel, fn, {})

    def object(self, owner, props, rel, fn, env) -> None:
        for part in ("imports", "controllers", "providers"):
            if part in props:
                self.items(owner, part, rel, props[part], fn, env, 0)

    def items(self, owner, part, rel, e, fn, env, depth) -> None:
        """One entry, or array of entries, of a module's `part`."""
        model = self.model
        if depth > _DEPTH:
            return self.unread(rel, e)
        k, d = e.get("k"), depth + 1
        again = lambda x, r=rel, f=fn, n=env: self.items(owner, part, r, x, f, n, d)
        if k == "arr":
            for item in e.get("items") or []:
                again(item["e"] if item.get("k") == "spread" else item)
            return None
        if k == "cond":
            again(e["then"])
            return again(e["else"])
        if k == "bin" and e.get("op") in ("&&", "||", "??"):
            if e["op"] != "&&":
                again(e["l"])
            return again(e["r"])
        if k in ("await", "assignx"):
            return again(e["e" if k == "await" else "value"])
        if k in ("bool", "null") or k == "name" and e.get("id") == "undefined":
            return None
        if k == "name" and e.get("id") in env:
            a, afile, afn = env[e["id"]]
            return self.items(owner, part, afile, a, afn, {}, d)
        if k == "member" and (e.get("obj") or {}).get("id") in env and prop_of(e):
            a, afile, afn = env[e["obj"]["id"]]
            obj = _object(model, afile, a, afn)
            if obj is None:
                return self.unread(rel, e)
            if prop_of(e) in obj[0]:
                self.items(owner, part, obj[2], obj[0][prop_of(e)], obj[3], {}, d)
            elif obj[1]:
                self.unread(rel, e)
            return None
        if k == "obj":
            return self.literal(owner, part, rel, e, fn, env, d)
        if k == "call":
            return self.call(owner, part, rel, e, fn, env, d)
        if k in ("name", "member", "class"):
            return self.reference(owner, part, rel, e, fn, env, d)
        return self.unread(rel, e)

    def reference(self, owner, part, rel, e, fn, env, depth) -> None:
        model = self.model
        found = _origins(model, rel, e, fn)
        # a constant that holds a package call (`const r = RouterModule.register([..])`)
        if found and depth < _DEPTH and all(o.kind == "call" and o.site is not None for o in found):
            for o in found:
                self.call(owner, part, o.file, o.site, _scope(model, o.file, o.line), {}, depth + 1)
            return None
        if len(found) == 1 and found[0].kind == "class":
            hit = find_class(model, found[0])
            if hit:
                return self.add(owner, part, *hit)
        if len(found) == 1 and _is_package(model, found[0]):
            return None
        value, vrel, vfn = _value(model, rel, e, fn)
        if value is not e and value.get("k") in ("arr", "call", "obj", "cond", "bin"):
            if value.get("k") == "arr":
                for grown in _grown(model, vrel, e):
                    self.items(owner, part, vrel, grown, _top(model, vrel), {}, depth)
                    self.unread(rel, e)
            return self.items(owner, part, vrel, value, vfn, {}, depth)
        params = [o for o in found if o.kind == "param"]
        if params and depth < _DEPTH:
            got = [a for o in params for a in _param_args(model, o)]
            for arel, afn, a, _ in got:
                self.items(owner, part, arel, a, afn, {}, depth + 1)
            if got:
                return None
        if len(found) > 1 and all(o.kind == "class" for o in found):
            for o in found:
                hit = find_class(model, o)
                if hit:
                    self.add(owner, part, *hit)
            return None
        return self.unread(rel, e)

    def add(self, owner, part, rel, cls) -> None:
        g = self.graph
        entry = self.meta.setdefault((owner[0], owner[1].name), {"imports": [], "controllers": [], "providers": []})
        if part == "providers":
            g.providers[id(cls)] = (rel, cls)
            item = (rel, _scope(self.model, rel, cls.line), {"k": "name", "line": cls.line, "id": cls.name,
                                                            "sym": cls.sym})
            if all(x[2].get("sym") != cls.sym for x in entry["providers"]):
                entry["providers"].append(item)
            return
        if (rel, cls) not in entry[part]:
            entry[part].append((rel, cls))
        if part == "controllers":
            g.controllers.setdefault(id(cls), (rel, cls, set()))[2].add(id(owner[1]))
        else:
            self.module(rel, cls)

    def literal(self, owner, part, rel, e, fn, env, depth) -> None:
        """A provider object, or a dynamic module written as a literal."""
        obj = _object(self.model, rel, e, fn)
        if obj is None:
            return self.unread(rel, e)
        props, _, orel, ofn = obj
        if part == "providers":
            entry = self.meta[owner[0], owner[1].name]["providers"]
            if all(x[2] is not e for x in entry):
                entry.append((rel, fn, e))
            for key in ("useClass", "useExisting"):
                if key in props:
                    found = _origins(self.model, orel, props[key], ofn)
                    hit = find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
                    if hit:
                        self.graph.providers[id(hit[1])] = hit
            return None
        if part != "imports" or "module" not in props:
            return self.unread(rel, e)
        found = _origins(self.model, orel, props["module"], ofn)
        if len(found) == 1 and _is_package(self.model, found[0]):
            return None
        hit = find_class(self.model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
        if hit is None:
            return self.unread(rel, e)
        self.add(owner, "imports", *hit)
        self.meta.setdefault((hit[0], hit[1].name), {"imports": [], "controllers": [], "providers": []})
        self.object(hit, props, orel, ofn, env)

    def call(self, owner, part, rel, e, fn, env, depth) -> None:
        model = self.model
        callee, args = e.get("callee") or {}, e.get("args") or []
        found = _origins(model, rel, callee, fn)
        sym = _symbol(found[0].key) if len(found) == 1 and found[0].kind == "npm" else ""
        if sym == _COMMON + "forwardRef" and args:
            target = _function(model, rel, args[0], fn)
            if target is None:
                return self.unread(rel, e)
            for r in _returns(target[1]):
                self.items(owner, part, target[0], r, target[1], env, depth)
            return None
        if sym == _REGISTER_WHEN and args:
            self.graph.off = True
            return None if self.plain else self.items(owner, part, rel, args[0], fn, env, depth)
        if sym == _REGISTER:
            return self.routes(rel, args[0] if args else e, fn, "", depth)
        if sym in _GRAPHQL_MODULE:
            return self.graphql(rel, e, fn, sym.endswith("Async"))
        if callee.get("k") == "member" and prop_of(callee):
            base = _origins(model, rel, callee["obj"], fn)
            if len(base) == 1 and _is_package(model, base[0]):
                return None
            hit = find_class(model, base[0]) if len(base) == 1 and base[0].kind == "class" else None
            if hit:
                if part == "imports":
                    self.add(owner, "imports", *hit)
                return self.static(owner, part, hit, prop_of(callee), rel, e, fn, env, depth)
        if sym and _is_package(model, found[0]):
            return None
        target = _function(model, rel, callee, fn)
        if target and _returns(target[1]):
            trel, f = target
            inner = {p.name: (a, rel, fn) for p, a in zip(f.params, args) if p.name}
            for r in _returns(f):
                self.items(owner, part, trel, r, f, inner, depth)
            return None
        return self.unread(rel, e)

    def static(self, owner, part, hit, name, rel, e, fn, env, depth) -> None:
        """`Module.forRoot(...)`: the object the static method returns."""
        model = self.model
        for crel, cls in _lineage(model, *hit)[0]:
            f = model.ir[crel]
            methods = [f.function(x) for x in cls.methods]
            found = next((m for m in methods if m is not None and m.name == name and m.static is not False), None)
            if found is not None:
                break
        else:
            return self.unread(rel, e)
        key = (part, id(found), id(e))
        if key in self.done:
            return None
        self.done.add(key)
        inner = {p.name: (a, rel, fn) for p, a in zip(found.params, e.get("args") or []) if p.name}
        returns = _returns(found)
        if not returns:
            return self.unread(rel, e)
        if any(prop_of(c.get("callee")) in ("push", "unshift", "splice") for c in iter_calls(found)):
            self.unread(rel, e)
        for r in returns:
            value, vrel, vfn = _value(model, crel, r, found)
            self.items(owner if part != "imports" else hit, part, vrel, value, vfn, inner, depth)

    def routes(self, rel, e, fn, prefix, depth) -> None:
        """`RouterModule.register([...])`: which module classes get which path."""
        model, g = self.model, self.graph
        value, vrel, vfn = _value(model, rel, e, fn)
        if value.get("k") != "arr" or depth > _DEPTH * 2 or _grown(model, vrel, e):
            g.router_unread = True
            return None
        for item in value.get("items") or []:
            obj = _object(model, vrel, item, vfn)
            if obj is None:
                if not self.mount(vrel, item, vfn, prefix):
                    g.router_unread = True
                continue
            props, unread, orel, ofn = obj
            paths = _strings(model, orel, props["path"], ofn) if "path" in props else [""]
            if unread or len(paths) != 1 or paths[0] is None:
                g.router_unread = True
                continue
            path = _join(prefix, paths[0])
            if "module" in props and not self.mount(orel, props["module"], ofn, path):
                g.router_unread = True
            if "children" in props:
                self.routes(orel, props["children"], ofn, path, depth + 1)
        return None

    def mount(self, rel, e, fn, path) -> bool:
        found = _origins(self.model, rel, e, fn)
        if len(found) != 1 or found[0].kind != "class":
            return False
        hit = find_class(self.model, found[0])
        if not hit:
            return False
        self.graph.mounts.setdefault(id(hit[1]), []).append(path)
        return True

    def graphql(self, rel, e, fn, is_async) -> None:
        args = e.get("args") or []
        unread = ("/graphql", None)
        if not args:
            self.graph.graphql.append(("/graphql", False))
            return
        obj = _object(self.model, rel, args[0], fn)
        if obj and is_async:
            factory = obj[0].get("useFactory")
            target = _function(self.model, obj[2], factory, obj[3]) if factory else None
            returns = _returns(target[1]) if target else []
            obj = _object(self.model, target[0], returns[0], target[1]) if len(returns) == 1 else None
        if obj is None:
            self.graph.graphql.append(unread)
            return
        props, open_, orel, ofn = obj
        path = _strings(self.model, orel, props["path"], ofn) if "path" in props else [None if open_ else "/graphql"]
        use = props.get("useGlobalPrefix")
        use = bool(use.get("v")) if use and use.get("k") == "bool" else None if use or open_ else False
        self.graph.graphql.append((path[0] if len(path) == 1 else None, use))


def _grown(model, rel: str, e: dict) -> list:
    """What `.push(...)` and `.unshift(...)` add to the array the name `e` holds, in the file `rel`."""
    if e.get("k") != "name" or rel not in model.ir:
        return []
    cache = model.cache.setdefault("jsnest_grown", {})
    if rel not in cache:
        cache[rel] = {}
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                callee = c.get("callee") or {}
                if prop_of(callee) in ("push", "unshift") and callee["obj"].get("k") == "name":
                    cache[rel].setdefault(callee["obj"].get("id"), []).extend(
                        a["e"] if a.get("k") == "spread" else a for a in c.get("args") or [])
    return cache[rel].get(e.get("id"), [])


def _param_args(model, o: Origin):
    """[(file, fn, argument, call)] passed for the parameter `o` at each call of its function."""
    fid, _, name = o.key.rpartition(":")
    f = model.ir[o.file].function(fid) if o.file in model.ir else None
    idx = next((i for i, p in enumerate(f.params) if p.name == name), None) if f else None
    if idx is None:
        return []
    return [(r, g, c["args"][idx], c) for r, g, c in call_sites(model, o.file, fid) if idx < len(c.get("args") or [])]


# -- apps ---------------------------------------------------------------------------

_SETUP = ("setGlobalPrefix", "enableVersioning", "useGlobalGuards", "listen", "init")
_CHAINED = ("setGlobalPrefix", "enableVersioning", "useGlobalGuards", "useGlobalPipes", "useGlobalFilters",
            "useGlobalInterceptors")


@dataclass
class _Config:
    prefix: str = ""
    exclude: list | None = None  # [(path | None, method | None)]; None entry path: cannot be read
    prefix_doubt: bool = False
    versioning: str | None = None  # "uri" | "other"
    version_prefix: str = "v"
    default_version: list = field(default_factory=list)
    version_doubt: bool = False


def _conditional(model, rel: str, fn: FunctionIR) -> set:
    """The ids of the calls of `fn` that may not run when `fn` does."""
    cache = model.cache.setdefault("jsnest_cond", {})
    if (rel, fn.id) not in cache:
        out: set = set()
        stack = [(s, False) for s in fn.body]
        while stack:
            node, doubt = stack.pop()
            if isinstance(node, list):
                stack += [(v, doubt) for v in node]
                continue
            if not isinstance(node, dict):
                continue
            k = node.get("k")
            if k == "call" and doubt:
                out.add(id(node))
            for key, value in node.items():
                if not isinstance(value, (dict, list)):
                    continue
                later = doubt or k == "if" and key in ("then", "else") or k == "loop" and key == "body" \
                    or k == "switch" and key == "cases" or k == "try" and key == "catch" \
                    or k == "cond" and key in ("then", "else") \
                    or k == "bin" and key == "r" and node.get("op") in ("&&", "||", "??")
                stack.append((value, later))
        cache[rel, fn.id] = out
    return cache[rel, fn.id]


def _app_sites(model, rel, expr, fn, depth=0):
    """(ids of the apps `expr` is, whether it may be something else, may not run)."""
    out, unknown, doubt = set(), False, False
    while expr.get("k") == "call" and prop_of(expr.get("callee")) in _CHAINED:  # they return the app
        expr = expr["callee"]["obj"]
    for o in _origins(model, rel, expr, fn):
        if o.kind == "call" and _symbol(o.key) == _CREATE and o.site is not None:
            out.add((o.file, id(o.site)))
        elif o.kind == "param" and depth < 3:
            got = _param_args(model, o)
            unknown = unknown or not got
            for arel, afn, a, call in got:
                ids, u, d = _app_sites(model, arel, a, afn, depth + 1)
                d = d or id(call) in _conditional(model, arel, afn)
                out |= ids
                unknown = unknown or u
                doubt = doubt or d
        else:
            unknown = True
    return out, unknown, doubt


def _find_apps(model):
    """(apps, {(file, id(create call)): app}, [(app, rel, fn, call)] roots)."""
    apps, by_site, roots = {}, {}, []
    calls = []
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                callee = c.get("callee") or {}
                while callee.get("k") == "await":  # tree-sitter reads `await a.f<T>()` as `(await a.f)<T>()`
                    callee = callee.get("e") or {}
                prop = prop_of(callee)
                if c["k"] != "call":
                    continue
                if prop in _SETUP:
                    calls.append((rel, fn, c, prop))
                if prop == "create" or callee.get("k") == "name":
                    if prop != "create" and "create" not in str(callee.get("sym")):
                        continue
                    found = _origins(model, rel, callee, fn)
                    if len(found) != 1 or found[0].kind != "npm" or _symbol(found[0].key) != _CREATE:
                        continue
                    app = NestApp(f"{rel}:{c.get('line', 0)}:{c.get('col', 0)}", rel, c.get("line", 0))
                    apps[app.id] = app
                    by_site[rel, id(c)] = app
                    roots.append((app, rel, fn, c))
    return apps, by_site, roots, calls


_PURE_PACKAGES = ("@nestjs/", "class-validator", "class-transformer")


def _starts(model, rel: str, fn: FunctionIR, c: dict, depth: int = 0) -> bool:
    """May the call `c` of `fn` start an app: `listen()` / `init()` on it, or a helper that is given
    it and does so or cannot be read?"""
    callee = c.get("callee") or {}
    if prop_of(callee) in ("listen", "init"):
        return bool(_app_sites(model, rel, callee["obj"], fn)[0])
    given, todo = [], list(c.get("args") or [])
    while todo:
        a = todo.pop()
        if a.get("k") == "arr":
            todo += a.get("items") or []
        elif a.get("k") == "obj":
            todo += [p.get("value") or {} for p in a.get("props") or []]
        elif a.get("k") in ("name", "member"):
            given.append(a)
    if not any(_app_sites(model, rel, a, fn)[0] for a in given):
        return False
    base = chain(callee)[0] or {}
    if base.get("k") == "name" and not base.get("sym") and base.get("id") in _PURE_GLOBALS:
        return False
    target = resolve_function(model, rel, callee, fn)
    if target:
        trel, g = target
        if depth >= 3:
            return True
        todo = [g]
        while todo:
            g = todo.pop()
            for n in nodes(g.body):
                if n.get("k") == "func":
                    todo.append(model.ir[trel].function(n.get("ref")))
                elif n.get("k") in ("call", "new") and _starts(model, trel, g, n, depth + 1):
                    return True
        return False
    found = _origins(model, rel, callee, fn)
    return not (found and all(o.key.startswith("npm:") and o.key[4:].startswith(_PURE_PACKAGES) for o in found))


def _started_before(model, rel: str, fn: FunctionIR, call: dict) -> bool:
    """Is there a call above `call`, in `fn`, that may have started the app?"""
    at = (call.get("line", 0), call.get("col", 0))
    return any(c is not call and (c.get("line", 0), c.get("col", 0)) < at and _starts(model, rel, fn, c)
               for c in iter_calls(fn))


def _configure(model, apps, by_site, calls) -> dict:
    """{app id: _Config} from the calls made on each app."""
    configs = {a: _Config() for a in apps}
    listened: dict = {}
    # what is written in a `listen` callback runs when the app is already listening
    callbacks = {(rel, a.get("ref")) for rel, _, c, prop in calls if prop == "listen"
                 for a in c.get("args") or [] if a.get("k") == "func"}
    found = []
    for rel, fn, c, prop in calls:
        ids, unknown, doubt = _app_sites(model, rel, c["callee"]["obj"], fn)
        targets = [by_site[s].id for s in ids if s in by_site]
        doubt = doubt or id(c) in _conditional(model, rel, fn) or unknown and bool(targets)
        if prop in ("listen", "init"):
            for a in targets:
                listened.setdefault((a, rel, fn.id), c.get("line", 0))
                listened[a, rel, fn.id] = min(listened[a, rel, fn.id], c.get("line", 0))
            continue
        if not targets and unknown:
            targets, doubt = list(apps), True
        found.append((rel, c.get("line", 0), c.get("col", 0), fn, c, prop, targets, doubt))
    for rel, line, _, fn, c, prop, targets, doubt in sorted(found, key=lambda x: x[:3]):
        args = c.get("args") or []
        for a in targets:
            cfg = configs[a]
            late = line > listened.get((a, rel, fn.id), line) or (rel, fn.id) in callbacks
            if prop == "useGlobalGuards":
                early = not late and not _started_before(model, rel, fn, c)
                apps[a].global_guards += [(rel, x, fn, not doubt and early and x.get("k") != "spread")
                                          for x in args]
            elif late:
                if prop == "setGlobalPrefix":
                    cfg.prefix_doubt = True
                else:
                    cfg.version_doubt = True
            elif prop == "setGlobalPrefix":
                _set_prefix(model, cfg, rel, fn, args, doubt)
            else:
                _set_versioning(model, cfg, rel, fn, args, doubt)
    return configs


def _set_prefix(model, cfg, rel, fn, args, doubt) -> None:
    first = args[0] if args else {"k": "null"}
    value = _strings(model, rel, first, fn)
    if len(value) != 1 or value[0] is None:
        fallback = _strings(model, rel, first["r"], fn) if first.get("k") == "bin" \
            and first.get("op") in ("||", "??") else [None]
        value, doubt = fallback if fallback[0] is not None else [_DYNAMIC], True
    cfg.prefix, cfg.prefix_doubt = value[0], cfg.prefix_doubt or doubt
    cfg.exclude = None
    if len(args) < 2:
        return
    options = _object(model, rel, args[1], fn)
    if options is None or options[1]:
        cfg.exclude = [(None, None)]
        return
    props, _, orel, ofn = options
    if "exclude" not in props:
        return
    items, irel, ifn = _value(model, orel, props["exclude"], ofn)
    if items.get("k") != "arr" or _grown(model, irel, props["exclude"]):
        cfg.exclude = [(None, None)]
        return
    cfg.exclude = []
    for item in items.get("items") or []:
        obj = _object(model, irel, item, ifn)
        if obj is None:
            path = _strings(model, irel, item, ifn)
            cfg.exclude.append((path[0] if len(path) == 1 else None, None))
            continue
        p = _strings(model, obj[2], obj[0]["path"], obj[3]) if "path" in obj[0] else [None]
        method = None
        if "method" in obj[0]:
            method = _request_method(model, obj[2], obj[0]["method"], obj[3]) or "?"
        cfg.exclude.append((None if obj[1] or len(p) != 1 else p[0], method))


def _set_versioning(model, cfg, rel, fn, args, doubt) -> None:
    cfg.versioning, cfg.version_doubt = "uri", cfg.version_doubt or doubt
    if not args:
        return
    options = _object(model, rel, args[0], fn)
    if options is None:
        cfg.version_doubt = True
        return
    props, unread, orel, ofn = options
    cfg.version_doubt = cfg.version_doubt or unread
    if "type" in props:
        t = props["type"]
        number = t.get("v") if t.get("k") == "num" else None
        if number is None:
            found = _origins(model, orel, t, ofn)
            name = _symbol(found[0].key).rpartition("#")[2] if len(found) == 1 else ""
            number = {"VersioningType.URI": 0, "VersioningType.HEADER": 1, "VersioningType.MEDIA_TYPE": 2,
                      "VersioningType.CUSTOM": 3}.get(name)
        if number is None:
            cfg.version_doubt = True
        elif str(number) != "0":
            cfg.versioning = "other"
    if "prefix" in props:
        p = props["prefix"]
        if p.get("k") == "bool" and not p.get("v"):
            cfg.version_prefix = ""
        else:
            got = _strings(model, orel, p, ofn)
            if len(got) == 1 and got[0] is not None:
                cfg.version_prefix = got[0]
            else:
                cfg.version_prefix, cfg.version_doubt = _DYNAMIC, True
    if "defaultVersion" in props:
        cfg.default_version = _versions(model, orel, props["defaultVersion"], ofn)


def _versions(model, rel, e, fn) -> list:
    """The versions `e` names: strings, `_NEUTRAL`, or None for one that cannot be read."""
    if e.get("k") == "arr":
        return [v for item in e.get("items") or [] for v in _versions(model, rel, item, fn)]
    if e.get("k") in ("name", "member"):
        found = _origins(model, rel, e, fn)
        if len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) == _COMMON + "VERSION_NEUTRAL":
            return [_NEUTRAL]
    return _strings(model, rel, e, fn)


def _request_method(model, rel, e, fn) -> str | None:
    """The name of a `RequestMethod` value; None when it cannot be read."""
    number = None
    if e.get("k") == "num":
        number = e.get("v")
    else:
        found = _origins(model, rel, e, fn)
        key = _symbol(found[0].key) if len(found) == 1 else ""
        if key.startswith(_COMMON + "RequestMethod."):
            return key.rpartition(".")[2]
    known = {str(i): name for i, name in enumerate(_METHOD_NUMBERS)}
    return known.get(str(number))


# -- paths --------------------------------------------------------------------------

def _join(*segments: str) -> str:
    """Single slashes at the seams, one leading slash, one trailing slash removed."""
    out = ""
    for s in segments:
        if s and s != "/":
            out = out.rstrip("/") + "/" + s.lstrip("/")
    out = out or "/"
    return out[:-1] if len(out) > 1 and out.endswith("/") else out


def _paths(model, rel, e, fn) -> list[tuple[str, dict]]:
    if e is None:
        return [("", {})]
    got = _strings(model, rel, e, fn)
    return [(s, {}) if s is not None else (_DYNAMIC, {"path_dynamic": True}) for s in got] or [("", {})]


def _renamed(x: _Deco) -> bool:
    """Is a guessed decorator written under another name, so that its argument may not be the path?"""
    callee = x.deco.get("callee") or {}
    return (callee.get("id") or prop_of(callee)) != x.symbol.rpartition("#")[2]


def _controller_paths(model, owner: _Deco | None):
    """([(path, flags)], versions | None, host | None) of a `@Controller(...)`."""
    if owner is None or owner.doubt and _renamed(owner):
        return [(_DYNAMIC, {"path_dynamic": True})], None, None
    args, rel, fn = owner.deco.get("args") or [], owner.deco["file"], owner.deco["scope"]
    if not args:
        return [("", {})], None, None
    value, vrel, vfn = _value(model, rel, args[0], fn)
    if value.get("k") != "obj":
        return _paths(model, vrel, value, vfn), None, None
    obj = _object(model, vrel, value, vfn)
    props, unread, orel, ofn = obj
    paths = _paths(model, orel, props.get("path"), ofn)
    if unread and "path" not in props:
        paths = [(_DYNAMIC, {"path_dynamic": True})]
    version = _versions(model, orel, props["version"], ofn) if "version" in props else None
    host = None
    if "host" in props:
        got = _strings(model, orel, props["host"], ofn)
        host = ", ".join(s if s is not None else text(props["host"]) for s in got)
    return paths, version, host


def _excluded(cfg: _Config, path: str, methods: list) -> str | None:
    """"out": the route is served without the prefix (as far as a literal says). "maybe": it may
    be. None: the exclude list cannot touch it."""
    if cfg.exclude is None:
        return None
    mine = path.strip("/").lower()
    result = None
    for p, method in cfg.exclude:
        if p is None or method == "?" or re.search(r"[*:(){}?+\[\]]", p):
            result = result or "maybe"
        elif p.strip("/").lower() == mine:
            if method is None or method == "ALL" or method in methods:
                return "out"
    return result


def _version_segments(cfg: _Config, method, controller):
    """[(segment, version, flags)] one per path the route is served on."""
    if cfg.versioning is None:
        return [("", None, {})]
    versions = method if method is not None else controller if controller is not None else cfg.default_version
    out = []
    for v in versions or [""]:
        flags = {}
        if v is None:
            v, flags = _DYNAMIC, {"path_dynamic": True}
        if v in ("", _NEUTRAL):
            out.append(("", None, flags))
        else:
            segment = cfg.version_prefix + v if cfg.versioning == "uri" else ""
            out.append((segment, v, flags))
    return out


# -- parameters -----------------------------------------------------------------------

def _type_of(model, rel: str, m: FunctionIR, name: str) -> str | None:
    """The type a parameter is declared with, read from the source: the tree-sitter frontend has
    none, and both frontends must agree."""
    lines = read_lines(model, rel)
    source = "\n".join(lines[m.line - 1:m.end_line or m.line])
    hit = re.search(r"\b%s\s*[?!]?\s*:\s*([A-Za-z_$][\w$]*)\s*(?=[,)=|&]|$)" % re.escape(name), source, re.M)
    return hit.group(1) if hit else None


def _dto(model, rel: str, cls: ClassIR, type_name: str, depth: int = 0) -> dict | None:
    """{property: [class-validator decorators]} of the first-party class `type_name` names."""
    f = model.ir[rel]
    local = [c for c in f.classes if c.name == type_name]
    if len(local) == 1:
        hit = (rel, local[0])
    else:
        found = _origins(model, rel, {"k": "name", "line": cls.line, "id": type_name, "sym": None},
                         _top(model, rel))
        hit = find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
    if hit is None:
        return None
    out: dict = {}
    for r, c in reversed(_lineage(model, *hit)[0]):
        for x in c.fields:
            if x.get("static") or x.get("computed"):
                continue
            names = []
            for sym, _ in _every(model, r, x.get("decorators") or [], _scope(model, r, c.line)):
                if sym.startswith("npm:class-validator#"):
                    names.append(sym.rpartition("#")[2])
            out[x["name"]] = sorted(names)
    return out


def _parameters(model, rel: str, cls: ClassIR, m: FunctionIR):
    """(input names, {parameter: dto properties})."""
    names, dto = [], {}
    scope = _scope(model, rel, cls.line)
    for p in m.params:
        for sym, d in _every(model, rel, p.decorators, scope):
            kind = _INPUTS.get(sym)
            if kind is None:
                continue
            args = d.get("args") or []
            literal = None
            if kind not in _NAMELESS and args:
                if args[0].get("k") == "str":
                    literal = args[0].get("v")
                elif args[0].get("k") == "obj" and kind == "Args":
                    literal = next((x["value"].get("v") for x in args[0].get("props") or []
                                    if x.get("key") == "name" and x["value"].get("k") == "str"), None)
            if literal:
                names.append(literal)
            if kind in _NAMELESS:
                continue
            type_name = _type_of(model, rel, m, p.name) if p.name else None
            properties = _dto(model, rel, cls, type_name) if type_name else None
            if properties is not None:
                dto[p.name] = properties
                if not literal:
                    names += properties
    names += request_fields(model, rel, m)
    return list(dict.fromkeys(names)), dto


# -- routes ---------------------------------------------------------------------------

class _Builder:
    def __init__(self, model):
        self.model = model
        self.routes: list[Route] = []
        self.context: dict = {}
        self.seen: dict = {}
        self.inputs: dict = {}

    def add(self, c: _Class, h: _Handler, path: str, methods: list, flags: dict, app: str | None, more: dict) -> None:
        flags = {k: v for k, v in flags.items() if v}
        key = (id(c.cls), h.fn.id, path, tuple(methods), tuple(sorted(flags)), repr(sorted(more.items())))
        route = self.seen.get(key)
        if route is None:
            route = self.seen[key] = self.route(c, h, path, methods, flags, more)
            self.routes.append(route)
            self.context[id(route)] = NestRoute(h.kind, (c.rel, c.cls), (h.rel, h.fn), [])
        apps = self.context[id(route)].apps
        if app is not None and app not in apps:
            apps.append(app)

    def route(self, c, h, path, methods, flags, more) -> Route:
        model, m = self.model, h.fn
        if id(m) not in self.inputs:
            self.inputs[id(m)] = _parameters(model, h.rel, c.cls, m)
        names, dto = self.inputs[id(m)]
        render = any(x.symbol == _COMMON + "Render" for x in h.decos)
        meta = {"framework": "nestjs", "kind": h.kind, "api_surface": not render, "handler_fid": m.id,
                **flags, **more}
        if dto:
            meta["dto"] = dto
        written = h.route.deco.get("line") if h.route.deco.get("file") == h.rel else None
        line = written if written and m.line <= written <= (m.end_line or written) else m.line
        return Route(path=path, methods=list(methods), handler_name=f"{c.cls.name}.{m.name}", file=h.rel,
                     line=line, raw_snippet=f"@{h.route.symbol.rpartition('#')[2]} {m.name}"[:120],
                     source_file=h.rel, source_start_line=m.line, source_end_line=m.end_line or m.line,
                     extra_param_names=list(names), meta=meta)


def _flags_of(c: _Class, h: _Handler) -> dict:
    routes = [x for x in h.decos if x.symbol in _ROUTE_SYMS]
    owner, twice = c.owners.get(h.kind, (None, False))
    return {
        "base_unresolved": c.broken,
        "decorator_conflict": len(routes) > 1 or twice,
        "decorator_unverified": h.route.doubt or bool(owner and owner.doubt),
    }


def _http_specs(model, h: _Handler):
    """[(path, methods, flags)] the method decorator registers."""
    d, rel, fn = h.route.deco, h.route.deco["file"], h.route.deco["scope"]
    args = d.get("args") or []
    name = h.route.symbol.rpartition("#")[2]
    flags: dict = {"method_dynamic": True} if h.route.blind else {}
    path = args[0] if args else None
    if name in _VERBS:
        methods = _VERBS[name]
    else:
        methods = ["GET"]
        options = args[0] if name == "RequestMapping" and args else args[1] if len(args) > 1 else None
        if options is not None:
            obj = _object(model, rel, options, fn)
            if obj is None:
                flags["method_dynamic"], methods = True, _ALL
                if name == "RequestMapping":
                    path = {"k": "unknown"}
            else:
                props, unread, rel2, fn2 = obj
                if name == "RequestMapping":
                    path, rel, fn = props.get("path"), rel2, fn2
                if "method" in props or unread:
                    got = _request_method(model, rel2, props["method"], fn2) if "method" in props else None
                    if got is None:
                        flags["method_dynamic"], methods = True, _ALL
                    else:
                        methods = _ALL if got == "ALL" else [got]
    if h.route.doubt and _renamed(h.route):
        path = {"k": "unknown"}  # the factory may build the path from anything
    return [(p, methods, {**flags, **f}) for p, f in _paths(model, rel, path, fn)]


def _operation(model, h: _Handler) -> tuple[str, dict]:
    """(GraphQL field, flags)."""
    if h.route.blind:
        return _DYNAMIC, {"path_dynamic": True}
    d, rel, fn = h.route.deco, h.route.deco["file"], h.route.deco["scope"]
    args = d.get("args") or []
    if args and args[0].get("k") in ("str", "tpl"):
        got = _strings(model, rel, args[0], fn)
        return (got[0], {}) if got[0] is not None else (_DYNAMIC, {"path_dynamic": True})
    for a in args:
        if a.get("k") == "func":
            continue
        obj = _object(model, rel, a, fn)
        if obj is None:
            got = _strings(model, rel, a, fn)
            if len(got) == 1 and got[0] is not None:
                return got[0], {}
            return _DYNAMIC, {"path_dynamic": True}
        props, unread, orel, ofn = obj
        if "name" in props:
            got = _strings(model, orel, props["name"], ofn)
            return (got[0], {}) if len(got) == 1 and got[0] is not None else (_DYNAMIC, {"path_dynamic": True})
        if unread:
            return _DYNAMIC, {"path_dynamic": True}
    return h.fn.name, {}


def _number(model, rel: str, e: dict, fn: FunctionIR, depth: int = 0, side: bool = False) -> bool:
    """Is `e` a port for certain, never options: a number, or `||`, `??` or a conditional expression
    of ports? A `side` of `||` or `??` may also be a string or an environment variable."""
    if depth > _DEPTH:
        return False
    e, rel, fn = _value(model, rel, e, fn)
    again = lambda x, s=side: _number(model, rel, x, fn, depth + 1, s)
    k, op = e.get("k"), e.get("op")
    if k == "call":
        callee = e.get("callee") or {}
        if prop_of(callee) == "parseInt":
            callee = callee["obj"] if text(callee["obj"]) == "Number" else {}
        return callee.get("id") in ("Number", "parseInt") and not callee.get("sym")
    if k == "member" and side:
        base, props = chain(e)
        return base.get("id") == "process" and not base.get("sym") and len(props) == 2 and props[0] == "env"
    if k == "cond":
        return again(e["then"]) and again(e["else"])
    if k == "bin" and op in ("||", "??"):
        return again(e["l"], True) and again(e["r"], True)
    if side and (k == "str" or k == "tpl" and not e.get("tag")):
        return True
    return k == "num" or k == "unary" and op == "+" or k == "bin" and op in ("+", "-", "*", "/")


def _gateway(model, c: _Class):
    """[(path, flags, extra meta)] of a gateway: `/ws` and its namespace."""
    owner = c.owner("ws")
    if not owner:
        doubt = any(_may_route(model, x) for x in _class_decos(model, c.rel, c.cls))
        return [("/ws", {"path_dynamic": doubt}, {})]
    args = owner.deco.get("args") or []
    rel, fn = owner.deco["file"], owner.deco["scope"]
    options = None
    for a in args:
        value, vrel, vfn = _value(model, rel, a, fn)
        if value.get("k") == "obj":
            options = _object(model, vrel, value, vfn)
        elif not _number(model, vrel, value, vfn) and (len(args) == 1 or a is args[1]):  # it may be the options
            return [(f"/ws/{_DYNAMIC}", {"path_dynamic": True}, {})]
    if options is None:
        return [("/ws", {}, {})]
    props, unread, orel, ofn = options
    more = {}
    if "path" in props:
        got = _strings(model, orel, props["path"], ofn)
        more["socket_path"] = got[0] if got[0] is not None else _DYNAMIC
    if "namespace" not in props:
        return [("/ws", {"path_dynamic": unread}, more)]
    got = _strings(model, orel, props["namespace"], ofn)
    return [(_join("/ws", s if s is not None else _DYNAMIC), {"path_dynamic": s is None}, more) for s in got]


def _message(model, h: _Handler) -> tuple[str, dict]:
    args = [] if h.route.blind else h.route.deco.get("args") or []
    if args:
        got = _strings(model, h.route.deco["file"], args[0], h.route.deco["scope"])
        if args[0].get("k") != "arr" and len(got) == 1 and got[0] is not None:
            return got[0], {}
    return _DYNAMIC, {"path_dynamic": True}


def _method_versions(model, h: _Handler):
    found = [x for x in h.decos if x.symbol == _COMMON + "Version"]
    if not found:
        return None
    args = found[-1].deco.get("args") or []
    return _versions(model, found[-1].deco["file"], args[0], found[-1].deco["scope"]) if args else None


def _emit_http(model, build: _Builder, c: _Class, h: _Handler, app: NestApp | None, cfg: _Config,
               mounts: list, extra: dict) -> None:
    cpaths, cversion, host = _controller_paths(model, c.owner("http"))
    base = {**_flags_of(c, h), **extra}
    mversion = _method_versions(model, h)
    for mpath, methods, mflags in _http_specs(model, h):
        for cpath, cflags in cpaths:
            for router in mounts:
                flags = {**base, **cflags, **mflags}
                bare = _join(router, cpath, mpath)
                out = _excluded(cfg, bare, methods)
                prefix = "" if out == "out" else cfg.prefix
                if out or cfg.prefix_doubt:
                    flags["prefix_unverified"] = True
                for segment, version, vflags in _version_segments(cfg, mversion, cversion):
                    more = {}
                    if host is not None:
                        more["host"] = host
                    if version is not None:
                        more["version"] = version
                    all_flags = {**flags, **vflags}
                    if cfg.version_doubt:
                        all_flags["prefix_unverified"] = True
                    path = _join(prefix, segment, router, cpath, mpath)
                    build.add(c, h, path, methods, all_flags, app.id if app else None, more)


def _emit(model, build: _Builder, c: _Class, app: NestApp | None, cfg: _Config, graph: _Graph | None,
          modules: set, extra: dict, kinds: set) -> None:
    mounts = []
    if graph is not None:
        for mid in sorted(modules, key=lambda i: graph.modules[i][0] + str(graph.modules[i][1].line)):
            mounts += graph.mounts.get(mid) or [""]
        if graph.router_unread:
            extra = {**extra, "prefix_unverified": True}
    mounts = list(dict.fromkeys(mounts)) or [""]
    for h in c.handlers:
        if h.kind not in kinds:
            continue
        if h.kind == "http":
            _emit_http(model, build, c, h, app, cfg, mounts, extra)
        elif h.kind == "graphql":
            fieldname, flags = _operation(model, h)
            for path, use in (graph.graphql if graph and graph.graphql else [("/graphql", False)]):
                f = {**_flags_of(c, h), **extra, **flags}
                if path is None:
                    path, f["path_dynamic"] = "/" + _DYNAMIC, True
                prefix = cfg.prefix if use else ""
                f.pop("prefix_unverified", None)  # RouterModule and the exclude list are for HTTP
                if use is None or use and cfg.prefix_doubt:
                    f["prefix_unverified"] = True
                build.add(c, h, f"{_join(prefix, path)}#{fieldname}", ["POST"], f, app.id if app else None, {})
        else:
            message, flags = _message(model, h)
            for path, pflags, more in _gateway(model, c):
                f = {**_flags_of(c, h), **extra, **flags, **pflags}
                f.pop("prefix_unverified", None)
                build.add(c, h, f"{path}#{message}", ["WS"], f, app.id if app else None, more)


def _decorated(model):
    """(every product class with a route or controller decorator or route methods, ids of bases)."""
    found, bases, skipped = {}, set(), 0
    for rel, cls in classes_of(model):
        if unrun(model, rel, is_test_file):
            if any(x.symbol in _CLASS_KINDS for x in _class_decos(model, rel, cls)):
                skipped += 1
            continue
        for _, base in _lineage(model, rel, cls)[0][1:]:
            bases.add(id(base))
        c = _read_class(model, rel, cls)
        if c.handlers or c.owners:
            found[id(cls)] = c
    return found, bases, skipped


def _note(model, ending: str, note: str) -> None:
    model.notes[:] = [n for n in model.notes if not n.endswith(ending)]
    model.notes.append(note)


def _may_route(model, x: _Deco) -> bool:
    """Is the decorator one that could not be resolved, so that it may register a route?"""
    if x.symbol == "":
        return True
    spec = x.symbol[4:].rpartition("#")[0] if x.symbol.startswith("npm:") else ""
    return bool(spec) and _alias(model, spec)


def _named(names: list) -> str:
    more = len(names) - _NAMED
    return ", ".join(names[:_NAMED]) + (f" and {more} more" if more > 0 else "")


def _note_unresolved(model, found) -> None:
    unread = {}
    for c in found.values():
        if not c.owners:
            continue
        for r, cls in _lineage(model, c.rel, c.cls)[0]:
            for _, (m, decos) in _methods(model, r, cls).items():
                if any(x.blind for x in decos) or not any(x.symbol in _ROUTE_SYMS for x in decos) \
                        and any(_may_route(model, x) for x in decos):
                    unread[r, m.line] = f"{r}:{m.line} {cls.name}.{m.name}"
    if unread:
        end = "a decorator of each cannot be resolved; a route it registers is not listed or is flagged"
        _note(model, end, f"NestJS methods {_named([unread[k] for k in sorted(unread)])}: {end}")


def _adapter(model, rel, e, fn, depth=0) -> bool:
    """Is `e` the HTTP adapter of an app, or the server under it?"""
    if depth > _DEPTH:
        return False
    if e.get("k") == "name":
        value, vrel, vfn = _value(model, rel, e, fn)
        if value is not e:
            return _adapter(model, vrel, value, vfn, depth + 1)
        # `const a = this.host.httpAdapter`, `const { httpAdapter } = this.host`
        ps = _parse_sym(e.get("sym"))
        held = _Ctx(model).index(ps[1]).vars.get((ps[2], ps[3])) if ps and ps[0] == "src" and ps[1] in model.ir \
            else None
        if held is None:
            return False
        dfn, stmt, path = held
        if path:
            return path[-1] == "httpAdapter"
        return bool(stmt.get("init")) and _adapter(model, ps[1], stmt["init"], dfn, depth + 1)
    if e.get("k") == "await":
        return _adapter(model, rel, e["e"], fn, depth + 1)
    if e.get("k") == "member":
        return prop_of(e) == "httpAdapter"
    if e.get("k") != "call":
        return False
    prop = prop_of(e.get("callee"))
    return prop == "getHttpAdapter" or prop == "getInstance" and _adapter(model, rel, e["callee"]["obj"], fn, depth + 1)


def _registration(model, rel, c, fn) -> tuple[str, str, str] | None:
    """(one, several, how) when the call `c` registers routes without a method decorator."""
    callee, args = c.get("callee") or {}, c.get("args") or []
    while callee.get("k") == "await":
        callee = callee.get("e") or {}
    prop = prop_of(callee)
    route = lambda how: ("route", "routes", how)
    handler = lambda how: ("handler", "handlers", how)
    if callee.get("k") == "call":
        found = _origins(model, rel, callee.get("callee") or {}, fn)
        if args and len(found) == 1 and found[0].kind == "npm" and _symbol(found[0].key) in _SYMS:
            target = args[0]
            held = _origins(model, rel, target, fn)
            if prop_of(target) == "prototype" or len(held) == 1 and held[0].kind == "class":
                return route("registered by a direct call of a decorator")
        return None
    if prop == "forRoutes":
        found = _origins(model, rel, callee, fn)
        if len(found) == 1 and found[0].key.startswith("npm:nest-router#RouterModule."):
            return "path prefix", "path prefixes", "set with RouterModule.forRoutes() of nest-router"
    if prop == "defineMetadata" and text(callee.get("obj")) == "Reflect" and args:
        key = args[0].get("v") if args[0].get("k") == "str" else None
        if key is None:
            found = _origins(model, rel, args[0], fn)
            key = _symbol(found[0].key).rpartition("#")[2] if len(found) == 1 else ""
        if key in ("path", "method", "PATH_METADATA", "METHOD_METADATA"):
            return route("registered with Reflect.defineMetadata()")
    if prop == "getHttpServer":
        return "handler", "handlers", "possibly registered with app.getHttpServer()"
    if prop in _ADAPTER_VERBS and (len(args) > 1 or prop in ("route", "register", "use")) \
            and _adapter(model, rel, callee["obj"], fn):
        return route(f"registered with app.getHttpAdapter().{prop}()")
    if prop == "use" and len(args) > 1:
        first = args[0].get("k") in ("str", "tpl", "arr") or _strings(model, rel, args[0], fn)[:1] != [None]
        if first and _app_sites(model, rel, callee["obj"], fn)[0]:
            return handler("registered with app.use() and a path")
    return None


def _quiet_servers(model, rel: str) -> set[int]:
    """The ids of the `getHttpServer()` calls of `rel` whose server is only read from, set on or
    closed, so that nothing is registered on it."""
    f = model.ir[rel]

    def server(e) -> dict | None:
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        return e if isinstance(e, dict) and e.get("k") == "call" and prop_of(e.get("callee")) == "getHttpServer" \
            else None

    everything = [n for fn in f.functions for n in nodes(fn.body)]
    callees = {id(c.get("callee")) for fn in f.functions for c in iter_calls(fn)}
    harmless = [n for n in everything if n.get("k") == "member"
                and (id(n) not in callees or prop_of(n) in _SERVER_QUIET)]
    out = {id(server(m.get("obj"))) for m in harmless if server(m.get("obj"))}
    read = {id(m.get("obj")) for m in harmless}
    for s in everything:
        call = server(s.get("init")) if s.get("k") == "var" and s.get("name") else None
        sym = s.get("sym") if call else None
        if sym and not any(x.sym == sym for x in f.exports) \
                and all(id(n) in read for n in everything if n.get("k") == "name" and n.get("sym") == sym):
            out.add(id(call))
    return out


def _note_registrations(model) -> None:
    """One note for each way of registering routes that is not read."""
    seen: dict = {}
    assigned = []
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        f = model.ir[rel]
        for cls in f.classes:
            if any(x.symbol in _CRUD for x in _class_decos(model, rel, cls)):
                seen.setdefault(("class", "classes", "given generated routes by @Crud"), []).append((rel, cls.line))
            for n in nodes([d.get("args") or [] for d in cls.decorators]):  # `imports: [..forRoutes(..)]`
                if n.get("k") == "call":
                    what = _registration(model, rel, n, _scope(model, rel, cls.line))
                    if what:
                        seen.setdefault(what, []).append((rel, n.get("line", 0)))
        nest = any(i.spec.startswith("@nestjs/") for i in f.imports)
        quiet = _quiet_servers(model, rel)
        for fn in f.functions:
            for c in iter_calls(fn):
                if c["k"] == "call" and id(c) not in quiet:
                    what = _registration(model, rel, c, fn)
                    if what:
                        seen.setdefault(what, []).append((rel, c.get("line", 0)))
            for n in nodes(fn.body) if nest else ():
                target = n.get("target") or {}
                if n.get("k") in ("assign", "assignx") and prop_of(target) == "controllers" \
                        and text(target.get("obj")) != "this":
                    assigned.append((rel, n.get("line", 0)))
    for (one, several, how), places in seen.items():
        rel, line = min(places)
        count = f"1 {one} is" if len(places) == 1 else f"{len(places)} {several} are"
        verb = "apply" if one == "path prefix" else "list"
        for file, at in places if verb == "list" else ():
            route_gap(model, file, at, f"a {one} is {how}; what is added that way is not listed")
        note = f"NestJS: {count} {how}, which this scan does not {verb} (first: {rel}:{line})."
        if note not in model.notes:
            model.notes.append(note)
    if assigned:
        end = "controllers assigned after the object literal are not followed"
        _note(model, end, f"NestJS: {_named([f'{r}:{n}' for r, n in sorted(assigned)])}: {end}")


def _notes(model, found, built: set, bases: set, skipped: int) -> None:
    messages = 0
    lazy = False
    for rel in sorted(model.ir):
        if unrun(model, rel, is_test_file):
            continue
        lazy = lazy or any(n.get("imported") == "LazyModuleLoader" for i in model.ir[rel].imports
                           if i.spec.startswith("@nestjs/core") for n in i.names)
        for cls in model.ir[rel].classes:
            for _, (_, decos) in _methods(model, rel, cls).items():
                if any(x.symbol.startswith(_MS) and x.symbol.rpartition("#")[2] in
                       ("MessagePattern", "EventPattern", "GrpcMethod", "GrpcStreamMethod",
                        "GrpcStreamCall") for x in decos):
                    messages += 1
    if messages:
        end = "message or event pattern handlers are not routes and were not listed"
        _note(model, end, f"{messages} {end}")
    if lazy:
        end = "what a lazy module adds is not followed (LazyModuleLoader)"
        _note(model, end, f"NestJS: {end}")
    in_order = sorted(found.values(), key=lambda c: (c.rel, c.cls.line))
    broken = [f"{c.rel}:{c.cls.line} {c.cls.name}" for c in in_order if c.broken]
    if broken:
        end = "the base class cannot be read, so routes it declares are not listed"
        _note(model, end, f"NestJS classes {_named(broken)}: {end}")
    loose = [f"{c.rel}:{c.cls.line} {c.cls.name}" for c in in_order
             if c.handlers and id(c.cls) not in built and id(c.cls) not in bases]
    if loose:
        end = "have route decorators but are no controller, resolver or gateway, and were not listed"
        _note(model, end, f"{len(loose)} classes ({_named(loose)}) {end}")
    if skipped:
        _note(model, _TEST_NOTE, f"{skipped} {_TEST_NOTE}")


def _swagger_setups(model):
    """(file, function, call) of every `SwaggerModule.setup` call."""
    for rel in sorted(model.ir):
        if unrun(model, rel):
            continue
        for fn in model.ir[rel].functions:
            for c in iter_calls(fn):
                callee = c.get("callee") or {}
                if c["k"] != "call" or prop_of(callee) != "setup":
                    continue
                if any(o.kind == "npm" and _symbol(o.key) == inventory.NEST_SWAGGER
                       for o in _origins(model, rel, callee, fn)):
                    yield rel, fn, c


def _inventory_routes(model, by_site, configs, graphs, build) -> tuple[list, dict]:
    """(routes, {id(route): (kind, app ids)}) of the documentation pages set up with `SwaggerModule`
    and the endpoints of `GraphQLModule` whose path no operation of the app already lists. A setup in a
    condition is listed too."""
    routes: dict = {}
    context: dict = {}

    def add(key, kind, path, flags, file, line, name, app):
        route = routes.get(key)
        if route is None:
            route = routes[key] = Route(
                path=path, methods=list(inventory.METHODS[kind]), handler_name=name, file=file, line=line,
                raw_snippet=name,
                meta={"framework": "nestjs", "kind": kind, "inventory": kind, "api_surface": True,
                      "handler_fid": None, "handler_unresolved": True, **{k: v for k, v in flags.items() if v}})
            context[id(route)] = (kind, [])
        apps = context[id(route)][1]
        if app is not None and app not in apps:
            apps.append(app)

    def placed(path, use, cfg):
        """(the whole path, flags) of `path` under the global prefix where `use` says so."""
        flags: dict = {}
        if path is None:
            path, flags["path_dynamic"] = _DYNAMIC, True
        if use is None or use and cfg.prefix_doubt:
            flags["prefix_unverified"] = True
        return _join(cfg.prefix if use else "", path), flags

    for rel, fn, c in _swagger_setups(model):
        args = c.get("args") or []
        if len(args) < 2:
            continue
        found = _strings(model, rel, args[0], fn)
        path = found[0] if len(found) == 1 else None
        use = False
        if len(args) > 3:
            options = _object(model, rel, args[3], fn)
            flag = options[0].get("useGlobalPrefix") if options else None
            use = bool(flag.get("v")) if flag and flag.get("k") == "bool" \
                else None if flag or options is None or options[1] else False
        apps = sorted(by_site[s].id for s in _app_sites(model, rel, args[1], fn)[0] if s in by_site)
        for app in apps or [None]:
            full, flags = placed(path, use, configs[app] if app else _Config())
            if app is None:
                flags["router_unresolved"] = True
            add((rel, c.get("line", 0), c.get("col", 0), full, tuple(sorted(flags))), inventory.SWAGGER, full, flags,
                rel, c.get("line", 0), "SwaggerModule.setup", app)
    listed = {(app, r.path.partition("#")[0]) for r in build.routes if build.context[id(r)].kind == "graphql"
              for app in build.context[id(r)].apps}
    for app, graph in graphs.items():
        for path, use in graph.graphql:
            full, flags = placed(path, use, configs[app])
            if (app, full) in listed:
                continue
            add(("graphql", full), inventory.GRAPHQL, full, flags, graph.app.file, graph.app.line,
                "GraphQLModule", app)
    return list(routes.values()), context


def discover(model) -> tuple[list[Route], NestContext]:
    """(routes, what each one is) for the NestJS apps of the model."""
    apps, by_site, roots, calls = _find_apps(model)
    module_meta: dict = {}
    graphs = {}
    for app, rel, fn, call in roots:
        graph = graphs[app.id] = _Graph(app)
        walker = _Walker(model, graph, module_meta)
        args = call.get("args") or []
        root = ("", ClassIR(name="<bootstrap>", line=0))
        module_meta.setdefault((root[0], root[1].name), {"imports": [], "controllers": [], "providers": []})
        if args:
            walker.items(root, "imports", rel, args[0], fn, {}, 0)
        walker.run()
        app.modules = list(graph.modules.values())
        if graph.off:  # walk again without the conditions: what only they reach may be off
            sure = _Graph(NestApp(app.id, app.file, app.line))
            again = _Walker(model, sure, {(root[0], root[1].name): {"imports": [], "controllers": [],
                                                                    "providers": []}}, plain=True)
            if args:
                again.items(root, "imports", rel, args[0], fn, {}, 0)
            again.run()
            graph.conditional = {("http", i) for i in graph.controllers if i not in sure.controllers} \
                | {("other", i) for i in graph.providers if i not in sure.providers}
    module_meta.pop(("", "<bootstrap>"), None)
    configs = _configure(model, apps, by_site, calls)
    found, bases, skipped = _decorated(model)
    for graph in graphs.values():
        for rel, cls, *_ in [*graph.controllers.values(), *graph.providers.values()]:
            if id(cls) not in found:
                c = _read_class(model, rel, cls)
                if c.handlers or c.broken:
                    found[id(cls)] = c
    build = _Builder(model)
    built: set = set()
    for cid, c in sorted(found.items(), key=lambda kv: (kv[1].rel, kv[1].cls.line)):
        # each class decorator is a way in of its own: `controllers` for HTTP, `providers` for the rest
        groups = [{k} for k in sorted(c.owners)] or [{h.kind for h in c.handlers}]
        own = {_CLASS_KINDS[x.symbol] for x in _class_decos(model, c.rel, c.cls) if x.symbol in _CLASS_KINDS}
        doubt = not apps or any(a.unresolved for a in apps.values())
        for kinds in groups:
            reached = []
            for graph in graphs.values():
                if cid in graph.controllers and "http" in kinds:
                    reached.append((graph, graph.controllers[cid][2], "http"))
                elif cid in graph.providers and kinds & {"graphql", "ws"}:
                    reached.append((graph, set(), "other"))
            # a base class is served through its subclasses; where the graph is not fully read it may be listed
            if not reached and (not c.owners or cid in bases and not (doubt and kinds & own)):
                continue
            built.add(cid)
            for graph, modules, part in reached:
                extra = {} if c.owners else {"decorator_unverified": True}
                if (part, cid) in graph.conditional:
                    extra["conditional"] = True
                _emit(model, build, c, graph.app, configs[graph.app.id], graph, modules, extra, kinds)
            if not reached:
                extra = {"router_unresolved" if doubt else "unmounted": True}
                if any(cfg.prefix or cfg.versioning for cfg in configs.values()) and doubt:
                    extra["prefix_unverified"] = True
                _emit(model, build, c, None, _Config(), None, set(), extra, kinds)
    _notes(model, found, built, bases, skipped)
    _note_unresolved(model, found)
    _note_registrations(model)
    if not apps and any(c.handlers for c in found.values()):
        end = "no NestFactory.create call was found, so which controllers are served is not known"
        _note(model, end, f"NestJS: {end}")
    extra_routes, extra_context = _inventory_routes(model, by_site, configs, graphs, build)
    return build.routes + extra_routes, NestContext(build.context, apps, module_meta, extra_context)
