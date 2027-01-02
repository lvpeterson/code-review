"""JS-XSS-001 request data in an HTML response, JS-XSS-002 unescaped template output and JS-LOG-001 log
injection. Server side only.

The data flows of `taint.py` are followed there. Here the code around the sink is read: what type the
response has, whether what is sent is an object, which template a render call uses and which of its
names it writes unescaped, whether a logged value can hold a line break. What is read here may drop a
flow that cannot matter or make it doubtful; nothing here makes a flow more certain.

Two things are found without a flow: unescaped template output that no flow reaches (REVIEW, one for
each template) and `dangerouslySetInnerHTML` fed from a value that visibly reads the request (REVIEW).
"""
from __future__ import annotations

import os
import posixpath
import re
from typing import NamedTuple, Optional

from checks.jsengine.bindings import origins, resolve_function
from checks.jsengine.exprs import pattern_names
from checks.jsengine.common import read_lines
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, iter_calls, iter_exprs
from checks.jsengine.project import EXCLUDED_DIRS, MAX_BYTES
from checks.jsengine.rules_injection import _constant, _describe, _route_of
from checks.jsengine.rules_places import Scope, _calls_at, free, parts, reads, render
from checks.jsengine.taint_calls import match, parse_symbol
from checks.jsengine.taint_tables_output import (HTML, OUTPUT_MODELS, OUTPUT_SANITIZERS, OUTPUT_SINKS,
                                                 RESPONSE_RULE, TEMPLATE_RULE)
from core.fsutil import is_link, walk


# -- reading expressions ----------------------------------------------------------

_REQUEST = r"(req|request|ctx|ctx\.request|c\.req)"
_WHOLE_PARTS = re.compile(rf"^{_REQUEST}\.(body|query|params|headers|cookies|signedCookies)(\(\))?$"
                          r"|^c\.req\.(json|parseBody|query|param|header)\(\)$")
# what may turn `%0a` of an address into a real line break
_DECODES = re.compile(r"decodeURI|unescape\(|searchParams|URLSearchParams|\bURL\(|\.parse\(|querystring|\bqs\b")
# what Node or the client's browser never sends with a line break in it
_ONE_LINE = re.compile(rf"\b{_REQUEST}\.(headers|header\b|url|originalUrl|path\b|ip|ips|hostname|host|href|"
                       r"rawHeaders|subdomains|method)|\b(req|request|ctx)\.(get|header)\(|@Headers\(|@Ip\(")
_STRING_METHODS = {"toString", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "substring",
                   "substr", "slice", "replace", "replaceAll", "padStart", "padEnd", "concat", "join", "repeat",
                   "normalize", "charAt"}
_RECORD_CALLS = re.compile(r"^(find([A-Z]\w*)?|aggregate|create|createMany|update|updateMany|upsert|save|"
                           r"insertOne|insertMany|toObject|toJSON)$")
_QUERY_CHAIN = {"lean", "exec", "select", "sort", "limit", "skip", "populate", "where"}
_ARRAY_CALLS = {"map", "filter", "flatMap", "split", "match", "matchAll"}
# a name that says it escapes; the name alone proves nothing
_ESCAPER_NAME = re.compile(r"(^|\.)(escape\w*|sanitize\w*|encodeURIComponent|encodeURI|inHTMLData)$", re.I)
_GLOBAL_ESCAPERS = {"encodeURIComponent", "encodeURI", "escape"}
_DATABASES = re.compile(r"^(mongoose|mongodb|sequelize|sequelize-typescript|typeorm|knex|objection|monk|"
                        r"@prisma/client|@sequelize/core|@mikro-orm/[\w-]+)$")


def _strip(e) -> dict:
    while isinstance(e, dict) and e.get("k") == "await":
        e = e.get("e")
    return e if isinstance(e, dict) else {}


def _start(scope: Scope, e) -> dict:
    """`e`, or what the name `e` starts with; an object or list that is filled later is still one."""
    e = scope.follow(e)
    if e.get("k") != "name":
        return e
    _, decls = scope.binding(e.get("id"))
    nodes = decls.nodes
    inits = [d.get("init") for d in nodes if d.get("k") == "var" and d.get("name") == e.get("id")]
    moved = any(d.get("k") in ("assign", "assignx") and render(d.get("target")) == e.get("id") for d in nodes)
    return inits[0] if len(inits) == 1 and not moved and _strip(inits[0]).get("k") in ("obj", "arr") else e


def _known_escaper(spec: str, path: tuple) -> bool:
    sym = (spec.removeprefix("node:"), path)
    return any(HTML in s.kinds and match(sym, parse_symbol(s.symbol)) == "exact" for s in OUTPUT_SANITIZERS)


def _from_package(scope: Scope, callee: dict) -> bool:
    """Is it a function of a package that is known to make text safe in HTML?"""
    path, e = [], callee
    while e.get("k") == "member" and e.get("prop"):
        path.insert(0, e["prop"])
        e = e.get("obj") or {}
    args = e.get("args") or []
    if e.get("k") == "call" and render(e.get("callee")) == "require" and args:
        return _known_escaper(str(_constant(args[0])), ("default", *path))
    if e.get("k") != "name":
        return False
    return any(n.get("local") == e.get("id") and imp.resolved is None
               and _known_escaper(imp.spec, (n.get("imported") or "default", *path))
               for imp in scope.model.ir[scope.rel].imports for n in imp.names)


def _escaper(scope: Scope, callee: dict, depth: int = 0) -> bool:
    """Surely an escaper: a function of a known package, a global encoder, or a first-party function whose
    body is read and escapes."""
    if not callee or depth > 3 or not scope.functions:
        return False
    if _from_package(scope, callee):
        return True
    found = resolve_function(scope.model, scope.rel, callee, scope.functions[0])
    if found is None:
        name = callee.get("id") if callee.get("k") == "name" else None
        return name in _GLOBAL_ESCAPERS and not scope.binding(name)[1] and not any(
            n.get("local") == name for i in scope.model.ir[scope.rel].imports for n in i.names)
    rel, fn = found
    inner = Scope(scope.model, rel, fn.line)
    inner.functions = [fn] + [f for f in inner.functions if f.id != fn.id]
    returns = [s["e"] for s in _walk(fn.body) if s.get("k") == "return" and s.get("e") is not None]
    verdicts = [_escaped_value(inner, e, depth + 1) for e in returns]
    return bool(verdicts) and all(v is not False for v in verdicts) and any(verdicts)


_LT_ENTITY = re.compile(r"&(lt|#0*60|#[xX]0*3[cC]);")
_CLASS = re.compile(r"\[(?!\^)((?:\\.|[^\\\]])*)\]")


def _regex(e: dict) -> Optional[tuple[str, str]]:
    """(source, flags) of a regex literal."""
    found = re.fullmatch(r"/(.*)/([a-z]*)", str(e.get("v")), re.S) if e.get("k") == "regex" else None
    return (found[1], found[2]) if found else None


def _replaces_every_lt(scope: Scope, call: dict, depth: int) -> bool:
    """Surely a replacement of every `<` with its entity."""
    args = call.get("args") or []
    if len(args) != 2:
        return False
    pattern = _strip(scope.follow(args[0]))
    regex = _regex(pattern)
    if regex:
        source, flags = regex
        held = _CLASS.fullmatch(source)
        if "g" not in flags or not (source in ("<", "\\<")
                                    or held and {"<", "\\<"} & set(re.findall(r"\\.|.", held[1], re.S))):
            return False
    elif not (_constant(pattern) == "<" and call["callee"].get("prop") == "replaceAll"):
        return False
    given = _strip(scope.follow(args[1]))
    if _constant(given) is not None:
        return bool(_LT_ENTITY.fullmatch(_constant(given)))
    return _gives_entities(scope, given, depth)


def _gives_entities(scope: Scope, e: dict, depth: int) -> bool:
    """A function that gives the entity of the character it is called with: by a table written out that
    has one for `<`, or from the character code."""
    found = None
    if e.get("k") == "func":
        fn = scope.model.ir[scope.rel].function(e.get("ref"))
        found = (scope.rel, fn) if fn else None
    elif scope.functions:
        found = resolve_function(scope.model, scope.rel, e, scope.functions[0])
    if not found or depth > 3 or not found[1].params or not found[1].params[0].name:
        return False
    rel, fn = found
    char = fn.params[0].name
    inner = Scope(scope.model, rel, fn.line)
    inner.functions = [fn] + [f for f in inner.functions if f.id != fn.id]
    returns = [_strip(s["e"]) for s in _walk(fn.body) if s.get("k") == "return" and s.get("e") is not None]

    def entity(value: dict) -> bool:
        if value.get("k") == "member" and value.get("prop") is None and render(value.get("computed")) == char:
            table = _strip(inner.follow(value.get("obj")))
            props = table.get("props") or [] if table.get("k") == "obj" else []
            if any(p.get("spread") or p.get("key") is None for p in props):
                return False
            held = [p.get("value") for p in props if p.get("key") == "<"]
            return bool(held) and bool(_LT_ENTITY.fullmatch(str(_constant(held[-1]))))
        items = parts(inner, value)
        return len(items) == 3 and items[0] == "&#" and items[2] == ";" and isinstance(items[1], dict) \
            and render(items[1].get("callee")) == f"{char}.charCodeAt"

    return bool(returns) and all(entity(v) for v in returns)


def _adds_no_markup(scope: Scope, call: dict) -> bool:
    """A string method applied to escaped text: can what it puts in open a tag of its own?"""
    prop, args = call["callee"].get("prop"), call.get("args") or []
    if prop in ("replace", "replaceAll"):
        if len(args) != 2:
            return False
        pattern = _strip(scope.follow(args[0]))
        text = _constant(_strip(scope.follow(args[1])))
        if text is None:
            return False
        # a whole tag, such as `<br>` for a line break, where no entity is undone
        return "<" not in text or bool(re.fullmatch(r"(</?[A-Za-z]\w*\s*/?>)+", text)) \
            and "&" not in str(pattern.get("v"))
    if prop in ("concat", "join", "padStart", "padEnd"):
        return all(free(scope, a) for a in args)
    return True


def _escaped_value(scope: Scope, e, depth: int) -> Optional[bool]:
    """True: the value is escaped. None: a constant. False: not shown to be either."""
    e = _strip(scope.follow(e))
    if _constant(e) is not None or e.get("k") in ("num", "bool", "null"):
        return None
    while e.get("k") == "call":
        callee = e.get("callee") or {}
        if callee.get("prop") in ("replace", "replaceAll") and _replaces_every_lt(scope, e, depth):
            return True
        if callee.get("prop") not in _STRING_METHODS:
            return _escaper(scope, callee, depth)
        if not _adds_no_markup(scope, e):
            return False
        e = _strip(scope.follow(callee.get("obj")))
    return False


def _database(scope: Scope, e: dict) -> bool:
    """Is `e` traced to a database package, or to a model defined with one?"""
    if not scope.functions:
        return False
    cache = scope.model.cache.setdefault("js_database_names", {})

    def known(found, depth: int) -> bool:
        for o in found:
            while o is not None:
                if o.kind in ("npm", "new", "call") and o.key.startswith("npm:") \
                        and _DATABASES.match(o.key[4:].rpartition("#")[0]):
                    return True
                if o.kind == "class" and depth < 4:
                    for c in scope.model.ir[o.file].classes if o.file in scope.model.ir else []:
                        if c.line == o.line and c.extends:
                            top = next(f for f in scope.model.ir[o.file].functions
                                       if f.id == scope.model.ir[o.file].top)
                            if known(origins(scope.model, o.file, c.extends, top), depth + 1):
                                return True
                o = o.base
        return False

    while e:
        key = (scope.rel, scope.functions[0].id, render(e))
        if key not in cache:
            cache[key] = known(origins(scope.model, scope.rel, e, scope.functions[0]), 0)
        if cache[key]:
            return True
        e = (e.get("obj") if e.get("k") == "member" else e.get("callee") if e.get("k") in ("call", "new")
             else None) or {}
    return False


def _lookup(scope: Scope, e) -> Optional[tuple[str, bool]]:
    """For a call that reads like a database lookup: (its text, whether the receiver is known to be a
    database or a model)."""
    e = _strip(e)
    while e.get("k") == "call":
        callee = e.get("callee") or {}
        prop = callee.get("prop") or ""
        obj = _strip(callee.get("obj"))
        if prop in _QUERY_CHAIN:
            e = obj
            continue
        if not _RECORD_CALLS.match(prop):
            return None
        holder = render(obj)
        if _database(scope, obj):
            return f"{holder}.{prop}", True
        if prop in ("toObject", "toJSON"):
            inner = _lookup(scope, scope.follow(obj))
            return (f"{holder}.{prop}", inner[1]) if inner else None
        if holder.split(".")[0] in ("prisma", "db") or re.match(r"[A-Z][a-z]\w*$", holder):
            return f"{holder}.{prop}", False
        return None
    return None


def _records(scope: Scope, e) -> bool:
    """A lookup in a database: what it gives is records, not text."""
    found = _lookup(scope, e)
    return bool(found) and found[1]


def _is_object(scope: Scope, e, text_body: bool, depth: int = 0) -> bool:
    """Surely an object, a list or bytes, which is not sent as HTML."""
    e = _start(scope, e)
    e = _strip(e)
    k = e.get("k")
    if k in ("obj", "arr"):
        return True
    if depth > 4:
        return False
    if k == "cond":
        return all(_is_object(scope, x, text_body, depth + 1) for x in (e.get("then"), e.get("else")))
    if k == "bin" and e.get("op") in ("||", "??"):
        return all(_is_object(scope, x, text_body, depth + 1) for x in (e.get("l"), e.get("r")))
    text = render(e)
    if _WHOLE_PARTS.match(text):
        return not (text_body and re.search(r"body$", text))
    if k != "call":
        return False
    callee = e.get("callee") or {}
    prop = callee.get("prop")
    if prop in _ARRAY_CALLS or _records(scope, e):
        return True
    return render(callee) in ("Object.keys", "Object.values", "Object.entries", "Object.assign", "Array.from",
                              "Buffer.from", "Buffer.concat")


_OF_REQUEST = r"^((req|request|c\.req|ctx\.(req|request))\.|ctx\.)"
_TEXT_READS = re.compile(_OF_REQUEST + r"(get|header|param|query|text|(nextUrl\.)?searchParams\.get)$")
# calls that give what the request holds, as an object
_REQUEST_PARSERS = re.compile(_OF_REQUEST + r"(json|parseBody|formData|param|query|valid|cookies\.get)$"
                              r"|^(JSON|url|qs|querystring)\.parse$|^URL(SearchParams)?$")


def _gives_text(e: dict) -> bool:
    """A call that reads one text from the request: `req.get('x')`; not every call on something the request
    carries, like `request.storage.list(names)`."""
    text = render(e.get("callee"))
    return bool(_TEXT_READS.match(text)) and (bool(e.get("args")) or text.endswith(".text"))


def _sent_as_text(scope: Scope, e, depth: int = 0) -> bool:
    """Is a value that is sent as it is not a part of what some call gave, which may be a list or an object?"""
    e = _strip(e)
    k = e.get("k")
    if depth > 6:
        return False
    if k == "cond" or k == "bin" and e.get("op") in ("||", "??"):
        sides = (e.get("then"), e.get("else")) if k == "cond" else (e.get("l"), e.get("r"))
        return all(_sent_as_text(scope, x, depth + 1) for x in sides)
    if k == "name":
        init, _ = scope.binding(e.get("id"))
        return not isinstance(init, dict) or _sent_as_text(scope, init, depth + 1)
    if k != "member":
        return True  # `_plain` knows these
    while e.get("k") == "member":
        e = _strip(e.get("obj"))
        if e.get("k") == "name":
            init, _ = scope.binding(e.get("id"))
            if isinstance(init, dict) and depth < 6:
                e, depth = _strip(init), depth + 1
    return e.get("k") not in ("call", "new") or _gives_text(e) \
        or bool(_REQUEST_PARSERS.match(render(e.get("callee"))))


def _plain(scope: Scope, e, depth: int = 0) -> bool:
    """A string put together in sight from constants and reads: nothing that could make it an object or
    change its characters stands between."""
    e = _strip(e)
    k = e.get("k")
    if depth > 6:
        return False
    if k in ("str", "num"):
        return True
    if k == "tpl":
        return not e.get("tag") and all(isinstance(p, str) or _plain(scope, p, depth + 1)
                                        for p in e.get("parts") or [])
    if k == "bin":
        return e.get("op") in ("+", "||", "??") and all(_plain(scope, x, depth + 1) for x in (e.get("l"), e.get("r")))
    if k == "cond":
        return all(_plain(scope, x, depth + 1) for x in (e.get("then"), e.get("else")))
    if k == "member":
        return True
    if k == "name":
        init, nodes = scope.binding(e.get("id"))
        return not isinstance(init, dict) or _plain(scope, init, depth + 1)
    if k == "call":
        callee = e.get("callee") or {}
        if render(callee) in ("String", "JSON.stringify") or _gives_text(e):
            return True
        return callee.get("prop") in _STRING_METHODS and _plain(scope, callee.get("obj"), depth + 1)
    return False


def _statements(model, file: str, line: int) -> list:
    f = model.ir.get(file)
    if f is None:
        return []
    cache = model.cache.setdefault("js_stmts_by_line", {})
    by_line = cache.get(file)
    if by_line is None:
        by_line = cache[file] = {}
        for fn in f.functions:
            for s in _walk(fn.body):
                if s.get("k") in ("var", "assign", "expr", "return"):
                    by_line.setdefault(s.get("line"), []).append(s)
    return by_line.get(line, [])


def _hono_html(model, rel: str, e: dict) -> bool:
    """Is `e` an `html\\`..\\`` of Hono?"""
    tag = e.get("tag") if e.get("k") == "tpl" else None
    if tag is None or render(tag) != "html" or rel not in model.ir:
        return False
    return any(i.spec == "hono/html" for i in model.ir[rel].imports)


def _raws(model, scope: Scope, e: dict, depth: int = 0) -> list:
    """What an `html\\`..\\`` of Hono writes unescaped, through `raw()`."""
    if not _hono_html(model, scope.rel, e) or depth > 3:
        return []
    names = {n.get("local") for i in model.ir[scope.rel].imports if i.spec == "hono/html"
             for n in i.names if n.get("imported") == "raw"}
    out = []
    for part in e.get("parts") or []:
        if isinstance(part, str):
            continue
        value = _strip(scope.follow(part))
        if value.get("k") == "call" and render(value.get("callee")) in names:
            out += (value.get("args") or [])[:1]
        else:
            out += _raws(model, scope, value, depth + 1)
    return out


def _markup(model, flow, e: dict, scope: Optional[Scope] = None) -> bool:
    """Is `e` JSX, or `html\\`..\\`` of Hono? Both escape what is written into them, except what Hono's
    `raw()` passes through."""
    e = _strip(e)
    if e.get("k") == "jsx":
        return True
    if not _hono_html(model, flow.file, e):
        return False
    scope = scope or Scope(model, flow.file, flow.line)
    return not any(_holds(scope, a, flow) if flow.source is not None else not free(scope, a)
                   for a in _raws(model, scope, e))


def _raw_in(model, scope: Scope, node) -> bool:
    """Does `raw()` of Hono get something that is not surely a constant, in `node` or in the first-party
    functions it names?"""
    imported = [(n.get("local"), n.get("imported")) for i in model.ir[scope.rel].imports
                if i.spec in ("hono/html", "hono/utils/html") for n in i.names]
    names = {local for local, name in imported if name == "raw"}
    spaces = {f"{local}.raw" for local, name in imported if name in ("*", "default")}
    seen = model.cache.setdefault("js_raw_seen", {})
    called: set = set()
    for d in iter_exprs(node):
        k = d.get("k")
        if k == "call" and (render(d.get("callee")) in names | spaces):
            called.add(id(d.get("callee")))
            if not all(free(scope, a) for a in (d.get("args") or [])[:1]):
                return True
            continue
        if id(d) in called:
            continue
        if k in ("name", "member") and render(d) in names | spaces:
            return True  # handed on as a function
        found = None
        if k == "func":
            fn = model.ir[scope.rel].function(d.get("ref"))
            found = (scope.rel, fn) if fn else None
        elif k in ("name", "member") and scope.functions:
            found = resolve_function(model, scope.rel, d, scope.functions[0])
        if found:
            if _raw_in_function(model, *found):
                return True
        elif k == "name":
            key = (scope.rel, scope.functions[0].id if scope.functions else "", d.get("id"))
            if key not in seen:
                seen[key] = False  # while it is read
                init, _ = scope.binding(d.get("id"))
                seen[key] = isinstance(init, dict) and _raw_in(model, scope, init)
            if seen[key]:
                return True
    return False


def _raw_in_function(model, rel: str, fn) -> bool:
    seen = model.cache.setdefault("js_raw_seen", {})
    if (rel, fn.id) not in seen:
        seen[rel, fn.id] = False  # while it is read
        inner = Scope(model, rel, fn.line)
        inner.functions = [fn] + [f for f in inner.functions if f.id != fn.id]
        seen[rel, fn.id] = _raw_in(model, inner, fn.body)
    return seen[rel, fn.id]


def _raw_on_the_way(model, flow, value) -> bool:
    """Is there a `raw()` that is not proven harmless where the flow passes: in what is sent, or in a
    function the flow goes through?"""
    if flow.source is None:
        return False
    if _raw_in(model, Scope(model, flow.file, flow.line), value):
        return True
    for file, line in [(f, n) for f, n, _ in flow.steps] + [(flow.file, flow.line)]:
        if file not in model.ir:
            continue
        scope = Scope(model, file, line)
        if _raw_in(model, scope, _statements(model, file, line)):
            return True
        fn = next(iter(scope.functions), None)
        if fn and fn.id != model.ir[file].top and _raw_in_function(model, file, fn):
            return True
    return False


def _through_markup(model, flow) -> bool:
    for file, line, _ in flow.steps:
        for s in _statements(model, file, line):
            value = s.get("init") if s.get("k") == "var" else s.get("value") if s.get("k") == "assign" \
                else s.get("e") if s.get("k") == "return" else None
            if _markup(model, flow, value or {}, Scope(model, file, line) if file == flow.file else None):
                return True
    return False


def _param_of_helper(model, scope: Scope, flow, e) -> bool:
    """Is what is sent a parameter of a function the flow was passed into?"""
    e = _strip(e)
    if e.get("k") != "name" or not any(text.startswith("passed to ") for _, _, text in flow.steps):
        return False
    return any(p.name == e.get("id") for fn in scope.functions for p in fn.params)


def _given(model, flow) -> list:
    """[(scope, argument)] of the calls on the way that passed the request data on."""
    out = []
    for file, line, text in flow.steps:
        if not text.startswith("passed to `"):
            continue
        name = text[len("passed to `"):-1]
        scope = Scope(model, file, line)
        for fn in model.ir[file].functions:
            for c in iter_calls(fn):
                if c.get("line") == line and render(c.get("callee")) == name:
                    out += [(scope, a) for a in c.get("args") or []]
    return out


def _returns(model, scope: Scope, e, text_body: bool, depth: int = 0) -> bool:
    """Is `e` a call of a function that always returns an object?"""
    e = _strip(scope.follow(e))
    if e.get("k") != "call" or depth > 3 or not scope.functions:
        return False
    found = resolve_function(model, scope.rel, e.get("callee") or {}, scope.functions[0])
    if found is None:
        return False
    rel, fn = found
    values = []
    for s in _walk(fn.body):
        if s.get("k") == "return" and s.get("e") is not None:
            inner = Scope(model, rel, s.get("line", fn.line))
            values.append(_is_object(inner, s["e"], text_body) or _returns(model, inner, s["e"], text_body, depth + 1))
    return bool(values) and all(values)


# -- the type of a response -------------------------------------------------------

HTML_TYPE, SAFE_TYPE, UNKNOWN_TYPE = "html", "safe", "unknown"
_BLOCKS = ("then", "else", "body", "catch", "finally")
_ANSWER_NAMES = {"res", "response", "reply", "ctx", "c"}


class Setting(NamedTuple):
    kind: str
    line: int
    path: tuple  # the blocks around it, outermost first
    leaves: bool  # its block ends by leaving the function


def _root(e) -> str:
    e = e or {}
    while e.get("k") in ("member", "call", "new"):
        e = (e.get("obj") if e["k"] == "member" else e.get("callee")) or {}
    return e.get("id", "") if e.get("k") == "name" else ""


def _blocks(stmts: list, path: tuple = (), leaves: bool = False):
    for s in stmts or []:
        yield s, path, leaves
        inner = [s.get(key) for key in _BLOCKS if isinstance(s.get(key), list)]
        inner += [c.get("body") for c in s.get("cases") or []]
        for body in inner:
            if body:
                gone = body[-1].get("k") in ("return", "throw")
                yield from _blocks(body, path + (id(body),), gone)


def _own(s: dict) -> list:
    """The expressions of a statement, without those of the statements inside it."""
    return list(iter_exprs({k: v for k, v in s.items() if k not in _BLOCKS and k != "cases"}))


def _type_of_value(scope: Scope, value) -> str:
    target = _strip(scope.follow(value))
    text = _constant(target)
    if text is None and target.get("k") == "tpl" and target.get("parts") and isinstance(target["parts"][0], str) \
            and ";" in target["parts"][0]:
        text = target["parts"][0]
    if text is None:
        return UNKNOWN_TYPE
    mime = text.split(";")[0].strip().lower()
    return HTML_TYPE if any(w in mime for w in ("html", "svg", "xml")) else SAFE_TYPE


def _type_in_headers(scope: Scope, e) -> Optional[str]:
    """The content type an object of headers sets; None when it surely sets none."""
    e = _strip(_start(scope, e))
    if e.get("k") == "new" and render(e.get("callee")) == "Headers":
        args = e.get("args") or []
        return _type_in_headers(scope, args[0]) if args else None
    if e.get("k") != "obj":
        return UNKNOWN_TYPE
    found = None
    for p in e.get("props") or []:
        if p.get("spread") or p.get("key") is None:
            found = found or UNKNOWN_TYPE
        elif p["key"].lower() == "content-type":
            found = _type_of_value(scope, p.get("value"))
        elif p["key"].lower() == "content-disposition" and str(_constant(p.get("value")) or "").startswith(
                "attachment"):
            return SAFE_TYPE
    return found


def _type_property(target: dict) -> bool:
    """`res.type` or `ctx.response.type`. A `type` kept deeper (`res.locals.type`) is not the response's."""
    obj = target.get("obj") or {}
    if obj.get("k") == "member" and obj.get("prop") == "response":
        obj = obj.get("obj") or {}
    return target.get("prop") == "type" and obj.get("k") == "name"


def _type_set(scope: Scope, e: dict) -> Optional[str]:
    """The content type that the expression `e` sets on a response."""
    k = e.get("k")
    if k == "assignx":
        target = e.get("target") or {}
        if _type_property(target) and _root(target) == "ctx":
            return _type_of_value(scope, e.get("value"))
        return None
    if k != "call":
        return None
    callee = e.get("callee") or {}
    prop, args = callee.get("prop"), e.get("args") or []
    if prop in ("type", "contentType") and len(args) == 1:
        return _type_of_value(scope, args[0])
    if prop == "attachment":
        return SAFE_TYPE
    if prop in ("set", "header", "setHeader", "append"):
        if len(args) == 1:
            return _type_in_headers(scope, args[0])
        if len(args) >= 2:
            name = _constant(_strip(scope.follow(args[0])))
            if name is None:
                return UNKNOWN_TYPE
            if name.lower() == "content-type":
                return _type_of_value(scope, args[1])
            if name.lower() == "content-disposition" and str(_constant(args[1]) or "").startswith("attachment"):
                return SAFE_TYPE
        return None
    if prop == "headers" and len(args) == 1:
        return _type_in_headers(scope, args[0])
    if prop == "writeHead" and len(args) > 1:
        return _type_in_headers(scope, args[-1])
    return None


_DEEPEST = 2  # helpers of helpers


def _aliases(fns: list, root: str = "") -> dict:
    """{other name of a response: the name it was taken from}: `r = res`, `r = ctx.response`,
    `const { response: r } = ctx`."""
    pairs = []
    for fn in fns:
        for s in _walk(fn.body):
            if s.get("k") == "var" and s.get("init") is not None:
                value = render(_strip(s["init"]))
                if s.get("name"):
                    pairs.append((s["name"], value))
                pairs += [(n.get("id"), f"{value}.{keys[0]}") for n, keys, _ in pattern_names(s.get("pattern"))
                          if len(keys) == 1 and keys[0] in ("response", "res")]
            elif s.get("k") == "assign" and (s.get("target") or {}).get("k") == "name":
                pairs.append((s["target"].get("id"), render(_strip(s.get("value") or {}))))
    known = _ANSWER_NAMES | ({root} if root else set())
    out: dict = {}
    grown = True
    while grown:
        grown = False
        for name, value in pairs:
            base, *rest = value.split(".")
            if name not in out and name != base and base in known | set(out) and rest in ([], ["response"], ["res"]):
                out[name] = base
                grown = True
    return out


def _by_helper(model, file: str, fn, call: dict, roots: set, depth: int) -> list:
    """[(type, whether it is set on every path)] of a function that is given the response."""
    callee = call.get("callee") or {}
    args = call.get("args") or []
    given = [i for i, a in enumerate(args) if a.get("k") == "name" and a.get("id") in roots & _ANSWER_NAMES]
    if not given or depth >= _DEEPEST or _root(callee) in roots:
        return []
    found = resolve_function(model, file, callee, fn)
    if found is None:
        # a function that is not read may set the type
        return [(UNKNOWN_TYPE, False)] if callee.get("k") == "name" and callee.get("id") != "next" else []
    rel, helper = found
    out = []
    for i in given:
        if i < len(helper.params) and helper.params[i].name:
            out += [(x.kind, not x.path and not x.leaves)
                    for x in _settings(model, rel, helper, {helper.params[i].name}, depth + 1)]
    return out


def _settings(model, file: str, fn, roots: set, depth: int = 0, writes: bool = False) -> list:
    """The content types set on one of `roots`. `writes`: a call on the request (`c.req.header('x')`) reads."""
    out = []
    scope = Scope(model, file, fn.line)
    for s, path, leaves in _blocks(fn.body):
        if s.get("k") == "assign":
            target = s.get("target") or {}
            if _type_property(target) and _root(target) in roots:
                out.append(Setting(_type_of_value(scope, s.get("value")), s.get("line", 0), path, leaves))
        for e in _own(s):
            holder = (e.get("callee") or {}).get("obj") if e.get("k") == "call" else e.get("target")
            if e.get("k") == "call":
                for kind, always in _by_helper(model, file, fn, e, roots, depth):
                    out.append(Setting(kind, e.get("line", 0), path if always else path + ("maybe",), leaves))
            if e.get("k") not in ("call", "assignx") or _root(holder) not in roots \
                    or writes and re.match(r"(req|request)$|.*\.(req|request)$", render(holder)):
                continue
            kind = _type_set(scope, e)
            if kind:
                out.append(Setting(kind, e.get("line", 0), path, leaves))
    return out


def _middleware_types(model) -> bool:
    """Does some middleware set a type that is not HTML?"""
    cache = model.cache
    if "js_middleware_types" not in cache:
        cache["js_middleware_types"] = any(
            any(x.kind != HTML_TYPE
                for x in _settings(model, rel, fn, _ANSWER_NAMES | set(_aliases([fn])), _DEEPEST))
            for rel in model.ir for fn in model.ir[rel].functions if any(p.name == "next" for p in fn.params))
    return cache["js_middleware_types"]


def _middleware(model, fn) -> bool:
    """Does the function hand the request on: a `next`, or a second parameter that it calls?"""
    if any(p.name == "next" for p in fn.params):
        return True
    second = fn.params[1].name if len(fn.params) > 1 else None
    return bool(second) and any(render(c.get("callee")) == second for c in iter_calls(fn))


def _middleware_html(model) -> bool:
    """Does some middleware set a type that may be HTML?"""
    cache = model.cache
    if "js_middleware_html" not in cache:
        cache["js_middleware_html"] = any(
            any(x.kind != SAFE_TYPE for x in _settings(model, rel, fn, _ANSWER_NAMES | {fn.params[0].name}
                                                      | set(_aliases([fn])), writes=True))
            for rel in model.ir for fn in model.ir[rel].functions if fn.params and _middleware(model, fn))
    return cache["js_middleware_html"]


_HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler", "preSerialization", "onSend", "onError")


def _hook_types(model) -> bool:
    """Does a Fastify hook set a type that may be HTML?"""
    cache = model.cache
    if "js_hook_types" not in cache:
        hooks = []
        for rel, f in model.ir.items():
            for fn in f.functions:
                for d in iter_exprs(fn.body):
                    if d.get("k") == "call" and (d.get("callee") or {}).get("prop") == "addHook":
                        hooks += [(rel, fn, a) for a in (d.get("args") or [])[1:]]
                    elif d.get("k") == "obj":
                        hooks += [(rel, fn, p.get("value")) for p in d.get("props") or [] if p.get("key") in _HOOKS]

        def sets(rel: str, fn, e) -> bool:
            e = _strip(e)
            if e.get("k") == "arr":
                return any(sets(rel, fn, x) for x in e.get("items") or [])
            if e.get("k") == "func":
                hook = model.ir[rel].function(e.get("ref"))
                found = (rel, hook) if hook else None
            else:
                found = resolve_function(model, rel, e, fn)
            if not found:
                return False
            where, hook = found
            roots = _ANSWER_NAMES | {p.name for p in hook.params[1:2] if p.name}
            roots |= set(_aliases([hook]))
            return any(x.kind != SAFE_TYPE for x in _settings(model, where, hook, roots))

        cache["js_hook_types"] = any(sets(*h) for h in hooks)
    return cache["js_hook_types"]


def _alias_types(model, flow, root: str) -> set:
    """The types set through another name of the response than the one that sends."""
    places = [(flow.file, flow.line)] + [(f, n) for f, n, text in flow.steps
                                         if text.startswith("passed to ") and f in model.ir]
    out: set = set()
    for file, line in places:
        fns = Scope(model, file, line).functions
        aliases = _aliases(fns, root)
        others = set(aliases) - ({root} if root else _ANSWER_NAMES)
        if root in aliases:
            others.add(aliases[root])
        if not others:
            continue
        for fn in fns:
            here = next((path for s, path, _ in _blocks(fn.body) if s.get("line") == line), ())
            # not one whose branch leaves the function before the response is sent
            out |= {x.kind for x in _settings(model, file, fn, others)
                    if not (x.leaves and x.path and here[:len(x.path)] != x.path)}
    return out


def _type_elsewhere(model, flow, root: str) -> bool:
    """May the response get a type other than HTML where `_response_type` does not look: from a helper that is
    given it under another name, or, in Koa, after the body was set?"""
    fns = Scope(model, flow.file, flow.line).functions
    aliases = set(_aliases(fns, root))
    if flow.sink.symbol.startswith("npm:koa#"):
        for fn in fns[:1]:
            here, gone = next(((path, leaves) for s, path, leaves in _blocks(fn.body)
                               if s.get("line") == flow.line), ((), False))
            for x in _settings(model, flow.file, fn, aliases | ({root} if root else _ANSWER_NAMES)):
                if x.line > flow.line and x.kind != HTML_TYPE and not (gone and x.path[:len(here)] != here):
                    return True
    own = {root} if root else _ANSWER_NAMES
    for fn in fns:
        for s in _walk(fn.body):
            for e in _own(s):
                if e.get("k") != "call" or _root(e.get("callee")) in aliases | own:
                    continue
                for i, a in enumerate(e.get("args") or []):
                    name = render(_strip(a))
                    base, _, rest = name.partition(".")
                    if not (name in aliases and name not in own or base in aliases | own and rest in ("response", "res")):
                        continue
                    found = resolve_function(model, flow.file, e.get("callee") or {}, fn)
                    if found is None:
                        return True  # a function that is not read may set the type
                    rel, helper = found
                    if i < len(helper.params) and helper.params[i].name \
                            and any(x.kind != HTML_TYPE for x in _settings(model, rel, helper, {helper.params[i].name}, 1)):
                        return True
    return False


def _response_type(model, flow, sink_expr: Optional[dict], root: str,
                   plain: bool = False) -> tuple[Optional[str], bool]:
    """`_own_type`, made unknown when the response also gets a type through another name of it."""
    kind, other = _own_type(model, flow, sink_expr, root, plain)
    through = _alias_types(model, flow, root)
    if not through or kind == SAFE_TYPE:
        return kind, other
    if through == {HTML_TYPE} and (kind == HTML_TYPE or kind is None and not plain):
        return kind, other
    if through == {SAFE_TYPE} and kind is None and plain:
        return kind, other
    return UNKNOWN_TYPE, other


def _own_type(model, flow, sink_expr: Optional[dict], root: str,
              plain: bool) -> tuple[Optional[str], bool]:
    """(the type set for the response at the sink, or None when none is set; whether middleware may set
    another one). `plain`: a string without a type is sent as text, so HTML on some path only is not the
    same as no type."""
    scope = Scope(model, flow.file, flow.line)
    chain = []
    for d in iter_exprs([(sink_expr or {}).get("callee") or {}]):
        if d.get("k") == "call":
            kind = _type_set(scope, d)
            if kind:
                chain.append(kind)
    if chain:
        return chain[0], False  # the outermost, which runs last
    fn = next((f for f in scope.functions), None)
    if fn is None:
        return None, False
    here = next((path for s, path, _ in _blocks(fn.body) if s.get("line") == flow.line
                 and s.get("k") in ("var", "assign", "expr", "return", "throw")), ())
    sure, maybe = [], []
    for x in _settings(model, flow.file, fn, {root} if root else _ANSWER_NAMES):
        if x.line > flow.line:
            continue
        if here[:len(x.path)] == x.path:
            sure.append(x.kind)
        elif not x.leaves:
            maybe.append(x.kind)
    if sure:
        kind = sure[-1]
        return (kind if all(m == kind for m in maybe) else UNKNOWN_TYPE), False
    if maybe:
        return (None if not plain and all(m == HTML_TYPE for m in maybe) else UNKNOWN_TYPE), False
    hidden: set = set()
    for inner, outer in zip(scope.functions, scope.functions[1:]):
        hidden |= {p.name for p in inner.params}
        if outer.id == model.ir[flow.file].top or root in hidden:
            break
        found = _settings(model, flow.file, outer, {root} if root else _ANSWER_NAMES)
        if not found:
            continue
        sure = [x.kind for x in found if x.line <= flow.line and not x.path]
        if sure and all(x.kind == sure[-1] for x in found):
            return sure[-1], False
        if plain or any(x.kind != HTML_TYPE for x in found):
            return UNKNOWN_TYPE, False
    callers = []
    for file, line, text in flow.steps:
        if text.startswith("passed to ") and file in model.ir:
            for f in Scope(model, file, line).functions[:1]:
                callers += [x.kind for x in _settings(model, file, f, _ANSWER_NAMES) if x.line <= line]
    if callers:
        return (HTML_TYPE if all(c == HTML_TYPE for c in callers) else UNKNOWN_TYPE), False
    if plain and _hook_types(model):
        return UNKNOWN_TYPE, False
    return None, _middleware_types(model)


# -- JS-XSS-001 -------------------------------------------------------------------

_HAS_TAG = re.compile(r"<[A-Za-z!/]")
_UNTRACED_MODEL = "but what it is called on is not traced to a database or a model"
_NO_TYPE = "no content type is set for this response; a browser may read the text as HTML"


def _decorator(node, names: tuple) -> Optional[dict]:
    return next((d for d in node.decorators or [] if render(d.get("callee")) in names), None)


def _nest_type(model, flow, fn) -> tuple[bool, Optional[str]]:
    """(whether what a Nest handler returns is sent as it is, the content type when one is set)."""
    if _decorator(fn, ("Render",)):
        return False, None  # the data of a view
    for p in fn.params:
        taken = _decorator(p, ("Res", "Response"))
        if taken and not any(q.get("key") == "passthrough" for a in taken.get("args") or []
                             for q in a.get("props") or []):
            return False, None  # the handler answers itself
    header = _decorator(fn, ("Header",))
    args = (header or {}).get("args") or []
    if len(args) == 2 and str(_constant(args[0])).lower() == "content-type":
        return True, _type_of_value(Scope(model, flow.file, flow.line), args[1])
    fastify = any(i.spec == "@nestjs/platform-fastify" for x in model.ir.values() for i in x.imports)
    kind, _ = _response_type(model, flow, None, "", fastify)
    return True, kind


def _texty(model, flow, scope: Scope, e, depth: int = 0) -> bool:
    """Is there a sign that a returned value is text, not the records or objects of a JSON answer?"""
    e = _strip(e)
    k = e.get("k")
    if depth > 4:
        return False
    if k in ("str", "tpl") or k == "bin" and e.get("op") == "+":
        return True
    if k in ("cond", "bin"):
        sides = (e.get("then"), e.get("else")) if k == "cond" else (e.get("l"), e.get("r"))
        return any(_texty(model, flow, scope, x, depth + 1) for x in sides)
    if k == "member":
        root = _root(e)
        return bool(_REQUEST_READ.match(render(e))) or any(p.name == root for fn in scope.functions
                                                           for p in fn.params)
    if k == "name":
        for fn in scope.functions:
            for p in fn.params:
                if p.name == e.get("id"):
                    # `@Query() q` without a name, or a class as its type, is a whole object
                    named = not p.decorators or any(d.get("args") for d in p.decorators)
                    return named and str(p.type or "string") in ("string", "any", "unknown")
        init, _ = scope.binding(e.get("id"))
        return isinstance(init, dict) and _texty(model, flow, scope, init, depth + 1)
    if k == "call":
        callee = e.get("callee") or {}
        if callee.get("k") == "name" or callee.get("prop") in _STRING_METHODS:
            return True
    for file, line, _ in flow.steps:
        for s in _statements(model, file, line):
            value = s.get("init") if s.get("k") == "var" else s.get("e") if s.get("k") == "return" else None
            value = _strip(value or {})
            if value.get("k") in ("tpl", "bin") and any(
                    "<" in x for x in [*(value.get("parts") or []), _constant(value.get("l")) or ""]
                    if isinstance(x, str)):
                return True
    return False


def _sink_exprs(model, flow) -> list:
    """[(expression at the sink, the values sent)]."""
    if flow.sink.symbol.startswith("return:"):
        return [({}, [s["e"]]) for s in _statements(model, flow.file, flow.line)
                if s.get("k") == "return" and s.get("e") is not None]
    if flow.sink.symbol.endswith("="):
        out = []
        for s in _statements(model, flow.file, flow.line):
            if s.get("k") == "assign" and (s.get("target") or {}).get("prop") == "body":
                out.append((s.get("target"), [s.get("value")]))
        return out
    return [(c, (c.get("args") or [])[:1]) for c in _calls_at(model, flow)]


def _starts_html(scope: Scope, e, flow) -> Optional[bool]:
    """Does the text start with `<`, which makes Koa send it as HTML? None when that is not known."""
    items = parts(scope, e)
    for item in items:
        text = item if isinstance(item, str) else _constant(item)
        if text is None:
            return True if _reads_request(scope, item) and _plain(scope, item) else None
        if text.strip():
            return text.strip().startswith("<")
    return None


def _built_html(scope: Scope, e) -> bool:
    """Is `e` text with a tag written in the code and a value put into it?"""
    items = parts(scope, e)
    text = "".join(x for x in items if isinstance(x, str))
    if not _HAS_TAG.search(text):
        return False
    return any(not isinstance(x, str) and not free(scope, x) and not _escaped(scope, x) for x in items)


def _escaped(scope: Scope, e) -> bool:
    e = _strip(scope.follow(e))
    return e.get("k") == "call" and _escaper(scope, e.get("callee") or {})


def _text_body(model) -> bool:
    """Is a parser set up that leaves `req.body` a string?"""
    cache = model.cache
    if "js_text_body" not in cache:
        cache["js_text_body"] = any(
            c.get("k") == "call" and re.match(r"(express|bodyParser)\.text$", render(c.get("callee")))
            for f in model.ir.values() for fn in f.functions for c in iter_calls(fn))
    return cache["js_text_body"]


def _judge_one(model, flow, expr, value) -> Optional[list]:
    """The doubts one call at the sink adds, or None when it sends no HTML."""
    symbol = flow.sink.symbol
    scope = Scope(model, flow.file, flow.line)
    text_body = _text_body(model)
    target = _strip(scope.follow(value))
    doubts: list = []
    if _markup(model, flow, target, scope) or _through_markup(model, flow):
        if not _raw_on_the_way(model, flow, value):
            return None
        doubts.append("`raw()` writes a value unescaped that is not proven to be a constant")
    raws = _raws(model, scope, target)
    root = _root(expr)
    if symbol == "return:nestjs":
        sent, kind = _nest_type(model, flow, scope.functions[0])
        if not sent or not _texty(model, flow, scope, value):
            return None
        if any(f.name == "intercept" for x in model.ir.values() for f in x.functions):
            doubts.append("an interceptor may change what the handler returns")
        if kind is None and any(i.spec == "@nestjs/platform-fastify" for x in model.ir.values() for i in x.imports):
            return None  # Fastify sends a string as text/plain
        if kind is None and _middleware_types(model):
            doubts.append("middleware sets another content type, which may apply here")
    elif symbol == "return:fastify":
        kind, other = _response_type(model, flow, None, "", True)
        if kind is None or not _texty(model, flow, scope, value):
            return None  # a string is sent as text/plain
    elif symbol in ("global:Response", "npm:next/server#NextResponse"):
        args = expr.get("args") or []
        options = _strip(_start(scope, args[1])) if len(args) > 1 else {}
        if len(args) < 2:
            return None
        if options.get("k") != "obj":
            kind = UNKNOWN_TYPE
        else:
            props = {p.get("key"): p.get("value") for p in options.get("props") or []}
            kind = _type_in_headers(scope, props["headers"]) if "headers" in props \
                else UNKNOWN_TYPE if None in props else None
        if kind is None:
            return None
    elif symbol == "npm:hono#Context.html":
        kind = HTML_TYPE
    elif symbol == "npm:hono#Context.body":
        kind, _ = _response_type(model, flow, expr, root, True)  # a string without a type is text
        for extra in (expr.get("args") or [])[1:]:
            extra = _strip(_start(scope, extra))
            if extra.get("k") == "obj":
                kind = _type_in_headers(scope, extra) or kind
        if kind is None:
            if not _middleware_html(model):
                return None
            kind = UNKNOWN_TYPE
    else:
        kind, other = _response_type(model, flow, expr, root, symbol.startswith("npm:fastify#"))
        if other:
            doubts.append("middleware sets another content type, which may apply here")
        if kind in (None, HTML_TYPE) and _type_elsewhere(model, flow, root):
            doubts.append("another content type may be set for the response")
    if kind == SAFE_TYPE:
        return None
    if kind == UNKNOWN_TYPE:
        doubts.append("which content type the response has is not known")

    write = re.search(r"\.(write|end)$", symbol)
    if not write and _is_object(scope, value, text_body):
        return None
    if _returns(model, scope, value, text_body):
        return None
    if flow.source is None:
        return doubts if _built_html(scope, value) else None

    helper = _param_of_helper(model, scope, flow, target)
    looked = _lookup(scope, target)
    if looked and not looked[1]:
        doubts.append(f"`{looked[0]}` reads like a database lookup, {_UNTRACED_MODEL}")
    elif raws:
        if not all(_plain(scope, a) for a in raws):
            doubts.append("whether what is sent is text is not proven")
    elif helper:
        given = _given(model, flow)
        sent = [(s, a) for s, a in given if _reads_request(s, a)] or given
        if sent and all(_is_object(s, a, text_body) for s, a in sent) and not write:
            return None
        if not sent or not all(_plain(s, a) and _sent_as_text(s, a) for s, a in sent):
            doubts.append("what the function is given may be an object, which is not sent as HTML")
    elif not _plain(scope, value) or not _sent_as_text(scope, value):
        doubts.append("whether what is sent is text is not proven")

    if kind is None:
        if symbol.startswith("npm:fastify#"):
            return None  # a string is sent as text/plain
        if symbol.startswith("npm:koa#"):
            html = _starts_html(scope, value, flow)
            if html is False:
                # not HTML by its text, unless a branch or middleware says it is
                if _response_type(model, flow, expr, root, True)[0] is None and not _middleware_html(model):
                    return None
                doubts.append("which content type the response has is not known")
            if html is None:
                doubts.append("Koa sends it as HTML only when it starts with `<`, which is not known")
        elif write or symbol.startswith("npm:next#"):
            doubts.append(_NO_TYPE)
    return doubts


def _judge_response(model, flow) -> Optional[list]:
    found = _sink_exprs(model, flow)
    if not found:
        return ["the call at this line could not be read"] if flow.source is not None else None
    verdicts = [_judge_one(model, flow, expr, values[0]) for expr, values in found if values]
    kept = [v for v in verdicts if v is not None]
    return min(kept, key=len) if kept else None


def _sent_to(symbol: str) -> str:
    member = symbol.rstrip("=").rsplit("#", 1)[-1].rsplit(":", 1)[-1]
    if symbol.startswith("return:"):
        return "the response the handler returns"
    return {"Response": "new Response", "NextResponse": "new NextResponse"}.get(
        member, member.replace("Context.", "ctx.").replace("Response.", "res.").replace("Reply.", "reply.")
        .replace("ServerResponse.", "res."))


def _finding(model, routes, rule, severity, title, text, file, line, certain, source=None):
    route = _route_of(model, routes, source) or _route_of(model, routes, (file, line))
    return js_finding(rule, severity, title, text, file, line, model=model, route=route,
                      api_surface=bool(route and route.meta.get("api_surface")),
                      confidence=None if certain else "REVIEW")


def _by_line(flows: list, judge) -> dict:
    """{(file, line): [(certain, flow, doubts)]} of the flows `judge` keeps."""
    out: dict = {}
    for flow in flows:
        added = judge(flow)
        if added is None:
            continue
        certain = bool(flow.certain) and flow.source is not None and not added
        doubts = list(dict.fromkeys([*flow.doubts, *added]))
        if not certain and not doubts and flow.source is not None:
            doubts = ["a step of the way could not be proven"]
        out.setdefault((flow.file, flow.line), []).append((certain, flow, doubts))
    return out


def _best(found: list) -> tuple:
    certain, flow, doubts = max(found, key=lambda x: (x[0], x[1].source is not None, -len(x[2])))
    others = len({f.source for _, f, _ in found if f.source is not None} - {flow.source})
    return certain, flow, doubts, others


def _responses(model, routes: list, flows: list) -> list:
    out = []
    kept = _by_line([f for f in flows if f.sink.rule == RESPONSE_RULE], lambda f: _judge_response(model, f))
    lookups: dict = {}  # one finding for a file: an app answers with records in many places
    for (file, line), found in sorted(kept.items()):
        certain, flow, doubts, others = _best(found)
        if not certain and any(d.endswith(_UNTRACED_MODEL) for d in doubts):
            lookups.setdefault(file, []).append((line, flow, doubts, others))
            continue
        out.append((file, line, certain, flow, doubts, others, []))
    out += [(file, found[0][0], False, *found[0][1:], [n for n, *_ in found[1:]])
            for file, found in lookups.items()]
    findings = []
    for file, line, certain, flow, doubts, others, more in sorted(out, key=lambda x: x[:2]):
        text = _describe(flow, certain, doubts, others).replace(
            f"reaches {flow.sink.symbol.rsplit('#', 1)[-1]}", f"reaches {_sent_to(flow.sink.symbol)}")
        if flow.source is None:
            severity, title = "medium", "HTML built from a value that was not traced"
            text = f"HTML is built around a value and sent with {_sent_to(flow.sink.symbol)}; where the value " \
                   "comes from was not traced. Check that it is escaped."
        else:
            severity, title = "high", "Cross-site scripting: request data in an HTML response"
        if more:
            text += f" The same holds on line{'s' if len(more) > 1 else ''} {', '.join(map(str, more[:20]))}" \
                    f"{' and others' if len(more) > 20 else ''}."
        findings.append(_finding(model, routes, RESPONSE_RULE, severity, title, text, file, line, certain,
                                 flow.source and flow.source[:2]))
    return findings


# -- dangerouslySetInnerHTML ------------------------------------------------------

_REQUEST_READ = re.compile(rf"^({_REQUEST}\b|searchParams\b|params\b|props\.(searchParams|params)\b)")


def _reads_request(scope: Scope, e, depth: int = 0) -> bool:
    """Does the expression visibly read the request, escaped parts apart?"""
    e = _strip(e)
    if not e or depth > 4:
        return False
    if e.get("k") == "call" and _escaper(scope, e.get("callee") or {}):
        return False
    if e.get("k") in ("name", "member", "call"):
        if _REQUEST_READ.match(render(e)):
            return True
        if e.get("k") == "name":
            init, _ = scope.binding(e.get("id"))
            return isinstance(init, dict) and _reads_request(scope, init, depth + 1)
    return any(_reads_request(scope, v, depth + 1) for v in _children(e))


def _children(e: dict):
    for value in e.values():
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, dict):
                if "k" in v:
                    yield v
                elif isinstance(v.get("value"), dict):  # a property of an object
                    yield v["value"]


def _inner_html(model, routes: list) -> list:
    served = {r.source_file for r in routes}
    out = []
    for rel in sorted(model.ir):
        if "dangerouslySetInnerHTML" not in "\n".join(read_lines(model, rel)):
            continue
        if any(re.match(r"\s*['\"]use client['\"]", line) for line in read_lines(model, rel)[:5]):
            continue  # it runs in the browser
        for fn in model.ir[rel].functions:
            for d in iter_exprs(fn.body):
                if d.get("k") != "obj":
                    continue
                for p in d.get("props") or []:
                    if p.get("key") != "dangerouslySetInnerHTML":
                        continue
                    scope = Scope(model, rel, d.get("line", fn.line))
                    held = _strip(_start(scope, p.get("value")))
                    value = next((q.get("value") for q in held.get("props") or [] if q.get("key") == "__html"), held)
                    if not _reads_request(scope, value):
                        continue
                    text = render(_strip(value))
                    if rel not in served and not text.startswith(("req.", "request.", "ctx.", "c.req")):
                        continue
                    line = _strip(value).get("line") or d.get("line") or fn.line
                    out.append(_finding(
                        model, routes, RESPONSE_RULE, "high",
                        "Cross-site scripting: request data in dangerouslySetInnerHTML",
                        "The value given to dangerouslySetInnerHTML reads the request, and React writes it "
                        "into the page as it is. Not certain: the data-flow analysis does not follow values "
                        "into JSX attributes.", rel, line, False))
    return out


# -- templates --------------------------------------------------------------------

_ENGINES = {".ejs": "ejs", ".hbs": "handlebars", ".handlebars": "handlebars", ".mustache": "handlebars",
            ".pug": "pug", ".jade": "pug", ".njk": "nunjucks", ".nunjucks": "nunjucks", ".html": "html"}
_WORDS = {"true", "false", "null", "undefined", "this", "locals", "new", "typeof", "in", "of", "if", "else",
          "JSON", "Math", "String", "Number", "Object", "Array", "Date", "safe", "it"}
_QUIET = re.compile(r"^\s*(include\b|partial\b|layout\b|block\b|body\s*$|yield\b|content_for\b|>|"
                    r"contentFor\b|defineContent\b|super\(\))")


class Output(NamedTuple):
    line: int
    text: str
    names: frozenset
    quiet: str = ""  # "layout": filled by the engine unless passed; else the function it is wrapped in
    doubt: str = ""  # a filter or helper of the engine that the value goes through


def _templates(model) -> dict:
    """{path: its text} of the template files of the project: no links, vendored or generated folders,
    minified or large files."""
    if "js_templates" in model.cache:
        return model.cache["js_templates"]
    out: dict = {}
    for folder, dirs, names in walk(model.root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in sorted(names):
            ext = posixpath.splitext(name)[1].lower()
            if ext not in _ENGINES or ".min." in name:
                continue
            path = os.path.join(folder, name)
            try:
                st = os.lstat(path)
                if is_link(st) or st.st_size > MAX_BYTES:
                    continue
                with open(path, "rb") as handle:
                    text = handle.read().decode("utf-8", errors="replace")
            except OSError:
                continue
            out[os.path.relpath(path, model.root).replace(os.sep, "/")] = text
    model.cache["js_templates"] = out
    return out


def _setup(model) -> dict:
    """What the code says about the template engines."""
    out = {"engine": None, "raw_nunjucks": False, "nunjucks": False}
    for f in model.ir.values():
        if any(i.spec == "nunjucks" for i in f.imports):
            out["nunjucks"] = True
        for fn in f.functions:
            for c in iter_calls(fn):
                name, args = render(c.get("callee")), c.get("args") or []
                if name.endswith(".set") and len(args) == 2 and _constant(args[0]) == "view engine":
                    out["engine"] = _constant(args[1])
                if re.search(r"(^|\.)(configure|Environment)$", name) and any(
                        p.get("key") == "autoescape" and (p.get("value") or {}).get("v") is False
                        for a in args if a.get("k") == "obj" for p in a.get("props") or []):
                    out["raw_nunjucks"] = True
    return out


def _names(text: str) -> frozenset:
    bare = re.sub(r"'(\\.|[^'\\])*'|\"(\\.|[^\"\\])*\"|`(\\.|[^`\\])*`", "''", text)
    bare = re.sub(r"\blocals\.", "", bare)
    found = re.findall(r"(?<![\w.$])([A-Za-z_$][\w$]*)\b(?!\s*[(:])", bare)
    return frozenset(n for n in found if n not in _WORDS)


def _wrapped_in_escaper(text: str) -> str:
    """The function, when the whole expression is one call of something named as an escaper; else ""."""
    text = text.strip().rstrip(";").strip()
    head = re.match(r"([\w$.]+)\s*\(", text)
    if not head or not _ESCAPER_NAME.search(head.group(1)) or not text.endswith(")"):
        return ""
    depth = 0
    for i, c in enumerate(text[head.end() - 1:], head.end() - 1):
        depth += 1 if c == "(" else -1 if c == ")" else 0
        if depth == 0:
            return head.group(1) if i == len(text) - 1 else ""
    return ""


# a `replace` whose pattern plainly cannot match `<`, so every `<` is still there afterwards
_KEEPS_LT = re.compile(r"""\.\s*replace(?:All)?\s*\(\s*(?:/(?:\\[rnts]|[\w |+*?()^$:]|\[(?:\\[rnts]|[\w ])+\])+/[a-z]*"""
                       r"""|'(?:\\[rnt]|[^'\\<])*'|"(?:\\[rnt]|[^"\\<])*")\s*,""")
_CALL = re.compile(r"(?:(\.)\s*)?(JSON\s*\.\s*stringify|[\w$]+|[\])])\s*(?:\?\.\s*)?\(")
_QUOTED = re.compile(r"""'(\\.|[^'\\])*'|"(\\.|[^"\\])*\"""" + '"')
# filters of nunjucks that leave the characters of a text as markup
_KEEPING_FILTERS = {"safe", "trim", "lower", "upper", "title", "capitalize", "nl2br", "string", "default", "join"}


def _joined_as_is(text: str, held: list) -> bool:
    """Is one of the names that hold the data a whole part of a `+` chain, so nothing touches it there?"""
    terms, depth, term = [], 0, ""
    for c in _QUOTED.sub("''", text):
        depth += 1 if c in "([{" else -1 if c in ")]}" else 0
        if depth == 0 and c in "?|&,=<>":
            return False
        if depth == 0 and c == "+":
            terms.append(term)
            term = ""
        else:
            term += c
    return any(re.fullmatch(r"[\w$]+(\.[\w$]+)*", t) and t.split(".")[0] in held and not t.endswith(".length")
               for t in (x.strip() for x in [*terms, term]))


def _given_a_name(text: str, start: int) -> bool:
    """Is there a name among the arguments that begin at `start`?"""
    depth, end = 1, start
    while end < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[end], 0)
        end += 1
    return bool(re.search(r"[A-Za-z_$]", text[start:end]))


def _view_doubt(output: Output, data: Optional[dict], keys: list) -> str:
    """Why a written expression is not plainly the value itself: it is rewritten or goes through a function
    that cannot be judged from the template. `data`: the render data, when all of it is written out;
    `keys`: its names that hold the request data."""
    if _joined_as_is(output.text, keys):
        return output.doubt
    text = _QUOTED.sub("''", _KEEPS_LT.sub(".trim(", output.text))
    called = False
    for found in _CALL.finditer(text):
        dot, name = found.group(1), "".join(found.group(2).split())
        if name in ("replace", "replaceAll"):
            return "the text is rewritten by `replace`"
        if not (dot and name in _STRING_METHODS or not dot and name in ("String", "JSON.stringify")):
            shown = f"`{name}`" if name not in (")", "]") else "a function"
            return f"{shown} is called in the template and is not shown to escape"
        if dot and _given_a_name(text, found.end()):
            return f"`{name}` is given a value in the template and is not shown to be the method of a string"
        called = True
    if re.search(r"""\[\s*['"]replace""", output.text):
        return "the text is rewritten by `replace`"
    if called and data is not None and not _names(text) <= set(data):
        return "a method is called in the template on something the render call does not pass"
    return output.doubt


def _line_of(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _pug_expression(rest: str, attribute: bool) -> str:
    if not attribute:
        return rest.strip()
    depth = 0
    for i, c in enumerate(rest):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return rest[:i].strip()
            depth -= 1
        elif c == "," and depth == 0:
            return rest[:i].strip()
    return rest.strip()


def _pug_outputs(text: str):
    skipped = None  # the indent of a comment or of script text whose lines are not pug
    for number, line in enumerate(text.splitlines(), 1):
        body = line.lstrip()
        indent = len(line) - len(body)
        if skipped is not None:
            if not body or indent > skipped:
                continue
            skipped = None
        if body.startswith("//"):
            skipped = indent
            continue
        if re.match(r"(-|if\b|else\b|unless\b|each\b|for\b|while\b|case\b|when\b)", body):
            continue
        for found in re.finditer(r"!\{", line):
            depth, i = 1, found.end()
            while i < len(line) and depth:
                depth += 1 if line[i] == "{" else -1 if line[i] == "}" else 0
                i += 1
            yield number, line[found.end():i - 1]
        for found in re.finditer(r"(?<![!=<>])!=(?!=)", line):
            before = line[:found.start()]
            attribute = before.count("(") > before.count(")")
            yield number, _pug_expression(line[found.end():], attribute)


def _outputs(path: str, text: str, setup: dict) -> list:
    """The unescaped outputs of a template."""
    ext = posixpath.splitext(path)[1].lower()
    engine = _ENGINES.get(ext, "ejs")
    if engine == "html":
        engine = "ejs" if "<%" in text else "nunjucks" if setup["nunjucks"] else "handlebars"
    found: list = []
    if engine == "ejs":
        found = [(_line_of(text, m.start()), m.group(1)) for m in re.finditer(r"(?<!<)<%-(.*?)[-_]?%>", text, re.S)]
    elif engine == "handlebars":
        plain = re.sub(r"\{\{!--.*?--\}\}", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)
        found = [(_line_of(plain, m.start()), m.group(1) or m.group(2)) for m in
                 re.finditer(r"(?<![{\\])\{\{\{(?!\{)~?(.*?)~?\}\}\}|\{\{~?&(.*?)~?\}\}", plain, re.S)]
    elif engine == "pug":
        found = list(_pug_outputs(text))
    else:
        plain = re.sub(r"\{#.*?#\}", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)
        off = [(m.start(), m.end()) for m in
               re.finditer(r"\{%-?\s*autoescape\s+false\s*-?%\}.*?\{%-?\s*endautoescape", plain, re.S)]
        for m in re.finditer(r"\{\{-?(.*?)-?\}\}", plain, re.S):
            expr = m.group(1)
            filters = [p.strip().split("(")[0] for p in expr.split("|")[1:]]
            other = next((f for f in filters if f not in _KEEPING_FILTERS | {"escape", "e"}), None)
            safe = "safe" in filters and not {"escape", "e"} & set(filters[:filters.index("safe")])
            raw = (setup["raw_nunjucks"] or any(a <= m.start() < b for a, b in off)) \
                and not {"escape", "e"} & set(filters)
            if safe or raw:
                doubt = f"the filter `{other}` is not shown to escape" if other else ""
                found.append((_line_of(plain, m.start()), expr.split("|")[0], doubt))
    out = []
    for line, expr, *doubt in found:
        expr = " ".join(expr.split())
        if not expr or re.fullmatch(r"'[^']*'|\"[^\"]*\"|\d+", expr):
            continue
        names = _names(expr)
        if names:
            quiet = "layout" if _QUIET.match(expr) else _wrapped_in_escaper(expr)
            if quiet not in _GLOBAL_ESCAPERS:  # `escape`, `encodeURIComponent`: the engine's own
                if engine == "handlebars" and len(_QUOTED.sub("''", expr).split()) > 1 and quiet != "layout":
                    doubt = ["a helper is called in the template and is not shown to escape"]
                out.append(Output(line, expr, names, quiet, *doubt))
    return out


def _find_template(model, name: str, source: str, setup: dict) -> tuple[list, bool]:
    """(the files a view name may stand for, whether it is one of them for certain)."""
    files = _templates(model)
    name = posixpath.normpath(name.replace("\\", "/")).lstrip("./")
    ext = posixpath.splitext(name)[1].lower()
    wanted = [name] if ext in _ENGINES else [name + e for e in _ENGINES] + [f"{name}/index{e}" for e in _ENGINES]
    found = sorted(p for p in files if any(p == w or p.endswith("/" + w) for w in wanted))
    if len(found) > 1 and setup["engine"]:
        found = [p for p in found if p.endswith("." + setup["engine"])] or found
    if len(found) > 1:
        views = [p for p in found if "views" in p.split("/") or "templates" in p.split("/")]
        found = views or found
    if len(found) > 1:  # the one in the same package as the code
        near = max(len(posixpath.commonpath([p, source])) for p in found)
        found = [p for p in found if len(posixpath.commonpath([p, source])) == near]
    return found, len(found) == 1


_INCLUDES = re.compile(r"include\(\s*['\"]([^'\"]+)['\"]|^\s*(?:include|extends)\s+([^\s'\"{%]+)\s*$|"
                       r"\{%-?\s*(?:include|extends|from|import)\s+['\"]([^'\"]+)['\"]|\{\{>\s*([\w./-]+)", re.M)


def _with_included(model, path: str, setup: dict) -> list:
    """The template and what it includes, which sees the same data."""
    files, todo, out = _templates(model), [path], []
    while todo and len(out) < 50:
        current = todo.pop()
        if current in out:
            continue
        out.append(current)
        for found in _INCLUDES.finditer(files.get(current, "")):
            name = next(g for g in found.groups() if g)
            near = posixpath.normpath(posixpath.join(posixpath.dirname(current), name))
            hit = next((c for c in (near, near + posixpath.splitext(current)[1]) if c in files), None)
            if hit is None:
                matches, sure = _find_template(model, name.lstrip("/"), current, setup)
                hit = matches[0] if sure else None
            if hit:
                todo.append(hit)
    return out


def _view_name(scope: Scope, call: dict) -> Optional[str]:
    args = call.get("args") or []
    if not args:
        return None
    first = _strip(scope.follow(args[0]))
    if _constant(first) is not None:
        return _constant(first)
    if first.get("k") == "call" and re.match(r"path\.(join|resolve)$", render(first.get("callee"))):
        texts = [_constant(a) for a in first.get("args") or []]
        tail = []
        for text in reversed(texts):
            if text is None:
                break
            tail.insert(0, text)
        return posixpath.join(*tail) if tail else None
    return None


def _entries(scope: Scope, data) -> tuple[dict, Optional[str], Optional[dict]]:
    """(name -> value of the render data, how other names are held: "request" | "unknown" | None, the
    expression that holds them)."""
    data = _strip(_start(scope, data))
    if data.get("k") == "obj":
        named, other, held = {}, None, None
        for p in data.get("props") or []:
            if p.get("spread") or p.get("key") is None:
                value = _strip(p.get("value"))
                other = "request" if _WHOLE_PARTS.match(render(scope.follow(value))) else "unknown"
                held = value
            else:
                named[p["key"]] = p.get("value")
        return named, other, held
    if _WHOLE_PARTS.match(render(data)):
        return {}, "request", data
    return {}, "unknown", data


def _holds(scope: Scope, e, flow) -> bool:
    """Can the value `e` hold what the flow carries?"""
    if flow.source is None:
        return False
    value = _strip(scope.follow(e))
    if value.get("k") == "call" and (_escaper(scope, value.get("callee") or {}) or _records(scope, value)):
        return False
    return reads(scope, e, flow)


def _at_path(scope: Scope, named: dict, text: str) -> dict:
    """The render data, with the name that `text` reads a property of (`block.html`) narrowed to the
    property, when the object is written out."""
    path = text.strip().rstrip(";").split(".")
    if len(path) < 2 or not all(re.fullmatch(r"[\w$]+", p) for p in path) or path[0] not in named:
        return named
    value = named[path[0]]
    for prop in path[1:]:
        held = _strip(scope.follow(value))
        found = [q.get("value") for q in held.get("props") or [] if q.get("key") == prop] if held.get("k") == "obj" \
            else []
        if not found:
            break
        value = found[-1]
    return {**named, path[0]: value}


def _local_escaper(model, scope: Scope, name: str, named: dict) -> bool:
    """Is the function a template calls given to it as a known escaper?"""
    head, _, rest = name.partition(".")
    given = [(scope, named[head])] if head in named else []
    for rel, f in model.ir.items():
        for fn in f.functions:
            for s in _walk(fn.body):
                target = s.get("target") or {}
                if s.get("k") == "assign" and target.get("prop") == head \
                        and render(target.get("obj")).endswith(".locals"):
                    given.append((Scope(model, rel, s.get("line", fn.line)), s.get("value")))
    for where, value in given:
        value = _strip(value)
        if rest:
            value = {"k": "member", "obj": value, "prop": rest}
        if _escaper(where, value):
            return True
    return False


def _traced_outputs(model, call: dict, flows: list, setup: dict) -> tuple[list, list]:
    """For one render call: [(certain, flow, doubts, template, output)] and the outputs covered."""
    flow = flows[0]
    scope = Scope(model, flow.file, flow.line)
    args = call.get("args") or []
    symbol = flow.sink.symbol
    name = _view_name(scope, call)
    if name is None:
        return [], []
    if symbol == "npm:ejs#render":
        templates, sure = [None], True
        outputs = {None: _outputs("inline.ejs", name, setup)}
    else:
        found, sure = _find_template(model, name, flow.file, setup)
        templates = [t for f in found for t in _with_included(model, f, setup)]
        outputs = {t: _outputs(t, _templates(model)[t], setup) for t in templates}
    if len(args) < 2:
        return [], []
    named, other, held = _entries(scope, args[1])
    hits, covered = [], []
    for template in templates:
        for output in outputs[template]:
            best = None
            names, rest = output.names, other
            here = _at_path(scope, named, output.text)
            if output.quiet == "layout":  # only what the render call passes by that name
                names, rest = names & {re.match(r"\s*([\w$]*)", output.text).group(1)}, None
            elif output.quiet and _local_escaper(model, scope, output.quiet, named):
                covered.append((template, output))
                continue
            for f in flows:
                doubts = []
                if output.quiet not in ("", "layout"):
                    doubts.append(f"`{output.quiet}` is not shown to escape")
                keys = [k for k in names if k in named and _holds(scope, here[k], f)]
                if not output.quiet:
                    # a value made into a number is not the request data as it came
                    doubt = _view_doubt(output, named if held is None else None,
                                        [k for k in keys if _plain(scope, here[k])])
                    if doubt:
                        doubts.append(doubt)
                if keys:
                    if not any(_plain(scope, here[k]) for k in keys):
                        doubts.append("what the template is given under this name is not proven to be the "
                                      "request data itself")
                elif rest and any(k not in named for k in names) \
                        and (held is not None and _holds(scope, held, f)):
                    if rest != "request":
                        doubts.append("which template value holds the request data is not clear")
                else:
                    continue
                if not sure:
                    doubts.append("which template file is rendered is not clear")
                all_doubts = list(dict.fromkeys([*f.doubts, *doubts]))
                certain = bool(f.certain) and not doubts
                if best is None or (certain, -len(all_doubts)) > (best[0], -len(best[2])):
                    best = (certain, f, all_doubts)
            if best:
                hits.append((*best, template, output))
                covered.append((template, output))
    return hits, covered


def _template_findings(model, routes: list, flows: list) -> list:
    setup = _setup(model)
    groups: dict = {}
    for f in flows:
        if f.sink.rule == TEMPLATE_RULE and f.source is not None:
            groups.setdefault((f.file, f.line), []).append(f)
    out, covered = [], set()
    for (file, line), found in sorted(groups.items()):
        hits = []
        for call in _calls_at(model, found[0]):
            got, seen = _traced_outputs(model, call, found, setup)
            hits += got
            covered.update(seen)
        if not hits:
            continue
        certain, flow, doubts, _, _ = max(hits, key=lambda h: (h[0], -len(h[2])))
        where = "; ".join(dict.fromkeys(
            f"`{o.text}` ({t}:{o.line})" if t else f"`{o.text}`" for _, _, _, t, o in hits))
        text = f"A template writes request data without escaping it: {where}. " \
               f"Source: {flow.source[2]} ({flow.source[0]}:{flow.source[1]})."
        if not certain and doubts:
            text += " Not certain: " + "; ".join(doubts) + "."
        out.append(_finding(model, routes, TEMPLATE_RULE, "high",
                            "Cross-site scripting: request data written unescaped by a template",
                            text, file, line, certain, flow.source[:2]))
    for path, content in sorted(_templates(model).items()):
        if posixpath.splitext(path)[1].lower() == ".html" and not {"views", "templates"} & set(path.split("/")):
            continue  # a page of its own, not a server template
        rest = [o for o in _outputs(path, content, setup) if not o.quiet and (path, o) not in covered]
        if not rest:
            continue
        shown = "; ".join(f"`{o.text}` (line {o.line})" for o in rest[:8])
        if len(rest) > 8:
            shown += f"; and {len(rest) - 8} more"
        out.append(js_finding(
            TEMPLATE_RULE, "medium", "Unescaped template output",
            f"This template writes values without escaping them: {shown}. No request data was traced to "
            "them; check that none can hold text a user wrote.", path, rest[0].line, model=model,
            confidence="REVIEW"))
    return out


# -- JS-LOG-001 -------------------------------------------------------------------

def _text_format(model) -> bool:
    """Does the project set winston up to write plain text?"""
    cache = model.cache
    if "js_text_format" not in cache:
        cache["js_text_format"] = any(
            re.search(r"(^|\.)format\.(simple|printf|cli|prettyPrint)$", render(d.get("callee")))
            or re.fullmatch(r"printf|simple", render(d.get("callee")))
            for f in model.ir.values() if any(i.spec == "winston" for i in f.imports)
            for fn in f.functions for d in iter_calls(fn))
    return cache["js_text_format"]


def _own_nest_logger(model) -> bool:
    """Does the app give Nest a logger of its own? It may write JSON."""
    cache = model.cache
    if "js_own_nest_logger" not in cache:
        cache["js_own_nest_logger"] = any(
            _sets_a_logger(d) for f in model.ir.values() for fn in f.functions for d in iter_calls(fn))
    return cache["js_own_nest_logger"]


def _sets_a_logger(call) -> bool:
    callee = call.get("callee") or {}
    if callee.get("prop") in ("useLogger", "overrideLogger"):
        return True
    if not re.search(r"(^|\.)NestFactory\.create\w*$", render(callee)):
        return False
    for options in [a for a in (call.get("args") or [])[1:] if a.get("k") != "new"]:
        if options.get("k") != "obj":
            return True
        props = options.get("props") or []
        if any(p.get("key") == "logger" and (p.get("value") or {}).get("k") not in ("arr", "bool") or not p.get("key")
               for p in props):
            return True
    return False


# what each way of writing a line break in a pattern is sure to match on its own
_BREAKS = {r"\r": "r", r"\n": "n", r"\r?\n": "n", r"\r\n?": "r", r"\r\n": "", r"\n\r": "", r"\s": "rn"}
_MAY_BREAK = re.compile(r"\\[nrsSWDcxu]|\[\^|[\r\n]")


def _removes_line_breaks(scope: Scope, args: list) -> bool:
    """Surely a replacement of every line break, both characters, by text without one."""
    if len(args) != 2:
        return False
    regex = _regex(_strip(scope.follow(args[0])))
    text = _constant(_strip(scope.follow(args[1])))
    if not regex or "g" not in regex[1] or text is None or set("\r\n$") & set(text):
        return False
    source = regex[0]
    group = re.fullmatch(r"\((?:\?:)?([^()]*)\)[+*]?", source)
    covered = ""
    for way in (group[1] if group else source).split("|"):
        way = re.sub(r"(?<=.)[+*]$", "", way)
        held = _CLASS.fullmatch(way)
        if held:
            covered += "".join(_BREAKS.get(t, "") for t in re.findall(r"\\.|.", held[1], re.S))
        elif way in _BREAKS:
            covered += _BREAKS[way]
        else:
            return False
    return {"r", "n"} <= set(covered)


def _quoted(scope: Scope, e, depth: int = 0) -> bool:
    """Is the value written to the log so that a line break in it cannot start a line?"""
    value = _strip(_start(scope, e))
    if value.get("k") in ("obj", "arr", "str", "num", "bool", "null"):
        return True
    if depth > 6:
        return False
    if value.get("k") == "tpl" and not value.get("tag"):
        return all(isinstance(p, str) or _quoted(scope, p, depth + 1) or free(scope, p)
                   for p in value.get("parts") or [])
    if value.get("k") == "bin" and value.get("op") == "+":
        return all(_quoted(scope, x, depth + 1) or free(scope, x) for x in (value.get("l"), value.get("r")))
    if _WHOLE_PARTS.match(render(value)) or _records(scope, value):
        return True
    if value.get("k") != "call":
        return False
    name = render(value.get("callee"))
    if name in ("JSON.stringify", "util.inspect", "encodeURIComponent", "encodeURI", "Number", "parseInt"):
        return True
    callee = value.get("callee") or {}
    args = value.get("args") or []
    if callee.get("prop") in ("replace", "replaceAll") and args:
        return _removes_line_breaks(scope, args)
    return False


def _formatted(symbol: str, scope: Scope, args: list) -> set:
    """The arguments that the format string writes quoted or as a number."""
    if not symbol.startswith(("global:console.", "node:console#", "npm:log4js#")) or not args:
        return set()
    first = _constant(_strip(scope.follow(args[0])))
    if first is None:
        return set()
    specs = [s for s in re.findall(r"%[sdifjoOc%]", first) if s != "%%"]
    return {i for i, s in enumerate(specs, 1) if s != "%s"}


def _judge_log(model, flow) -> Optional[list]:
    if flow.source is None:
        return None
    if any("it is read as `" in d or "is handed on as a value" in d for d in flow.doubts):
        return None  # the object is not known to be a logger
    if flow.sink.symbol.startswith("npm:winston#") and not _text_format(model):
        return None  # the default format is JSON
    decoded = any(_DECODES.search("\n".join(read_lines(model, f)[n - 1:n])) for f, n, _ in flow.steps)
    if _ONE_LINE.search(flow.source[2]) and not decoded:
        return None
    scope = Scope(model, flow.file, flow.line)
    calls = _calls_at(model, flow)
    if not calls:
        return []
    for call in calls:
        args = call.get("args") or []
        held = [i for i, a in enumerate(args) if _holds(scope, a, flow)] or range(len(args))
        safe = _formatted(flow.sink.symbol, scope, args)
        if not all(i in safe or _quoted(scope, args[i]) for i in held):
            if flow.sink.symbol.startswith("npm:@nestjs/common#") and _own_nest_logger(model):
                return ["the app sets a logger of its own, which may write JSON"]
            return []
    return None


def _logs(model, routes: list, flows: list) -> list:
    """One finding for each file: an app logs request data in many places for one reason."""
    kept = _by_line([f for f in flows if f.sink.kind == "log"], lambda f: _judge_log(model, f))
    files: dict = {}
    for (file, line), found in sorted(kept.items()):
        files.setdefault(file, []).append((line, _best(found)))
    out = []
    for file, lines in sorted(files.items()):
        line, (certain, flow, doubts, others) = max(lines, key=lambda x: (x[1][0], -len(x[1][2]), -x[0]))
        text = _describe(flow, certain, doubts, others)
        text += " A line break in the value starts a new log line, so entries can be forged."
        more = [str(n) for n, _ in lines if n != line]
        if more:
            text += f" Request data is logged in the same way on line{'s' if len(more) > 1 else ''} " \
                    f"{', '.join(more[:20])}{' and others' if len(more) > 20 else ''}."
        out.append(_finding(model, routes, "JS-LOG-001", "low", "Log injection: request data in a log line",
                            text, file, line, certain, flow.source[:2]))
    return out


def check(model, routes: list) -> list:
    from checks.jsengine import taint

    flows = taint.flows(model, routes, OUTPUT_SINKS, OUTPUT_SANITIZERS, OUTPUT_MODELS)
    return (_responses(model, routes, flows) + _inner_html(model, routes)
            + _template_findings(model, routes, flows) + _logs(model, routes, flows))
