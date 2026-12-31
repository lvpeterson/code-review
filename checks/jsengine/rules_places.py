"""JS-PATH-001 path traversal and zip slip, JS-SSRF-001, JS-REDIR-001 open redirect (server side) and
JS-INJ-006 header injection.

The data flows of `taint.py` are followed there. Here the call at the sink is read: where in an address
the request data can be, which header is written, whether a file name can leave its directory. What is
read here may drop a flow that cannot matter or make it doubtful; nothing here makes a flow more certain.

Two things are found without a flow: the calls the older pattern detectors reported, on objects the
data-flow analysis does not know (REVIEW, one for each line), and archive entry names that are written to
disk (REVIEW).
"""
from __future__ import annotations

import posixpath
import re
from typing import NamedTuple, Optional

from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, iter_calls, iter_exprs
from checks.jsengine.rules_injection import _constant, _label, _member, _route_of
from checks.jsengine.taint_sources import entries
from checks.jsengine.taint_tables_places import (HEADER, PATH, PLACE_MODELS, PLACE_SANITIZERS, PLACE_SINKS,
                                                 REDIRECT, SSRF)

# how much reading of the code the rules may do for one project, so that a large or minified file cannot stall
WORK_BUDGET = 1_000_000
_SPENT = "the work limit of the path and address rules was reached; "

_TITLES = {
    "JS-PATH-001": "Path traversal: request data names a file",
    "JS-SSRF-001": "Server-side request forgery: request data sets the address of an outbound call",
    "JS-REDIR-001": "Open redirect: request data sets where the visitor is sent",
    "JS-INJ-006": "Header injection: request data in a response header",
}
_UNTRACED = {
    "JS-PATH-001": "File path built from a value that was not traced",
    "JS-SSRF-001": "Outbound address built from a value that was not traced",
    "JS-REDIR-001": "Redirect target built from a value that was not traced",
}
_SEVERITY = {"JS-PATH-001": "high", "JS-SSRF-001": "high", "JS-REDIR-001": "medium", "JS-INJ-006": "medium"}
_LOOKUPS = {"stat", "lstat", "access", "exists", "realpath", "readlink", "readdir", "opendir", "pathExists"}


class Verdict(NamedTuple):
    rule: str
    severity: str
    doubts: tuple = ()


# -- reading the code around a sink ----------------------------------------------

class _Spent(Exception):
    pass


def _cache(model) -> dict:
    return model.cache.setdefault("js_places", {})


def _tick(model, n: int = 1) -> None:
    cache = _cache(model)
    cache["work"] = cache.get("work", 0) + n
    if cache["work"] > WORK_BUDGET:
        raise _Spent()


_WRITE_METHODS = {"push", "unshift", "splice", "fill"}


class _Decls:
    """What the statements of one function declare and write, read once."""

    def __init__(self, fn=None):
        self.fn = fn
        self.nodes = list(_walk(fn.body)) if fn else []
        self.params = {p.name for p in fn.params} if fn else set()
        self.found: dict = {}  # name -> the expressions it is declared with
        self.reassigned: dict = {}  # name -> the assignments to it
        self.filled: set = set()  # names of objects and lists that are written into
        self.writes: dict = {}  # name -> (property, assignment)
        self.built: dict = {}  # line -> the texts that are put together there
        self.conditions: list = []
        for d in self.nodes:
            self._read(d)

    def __bool__(self):
        return self.fn is not None

    def _read(self, d: dict) -> None:
        k = d.get("k")
        if k == "var":
            self._declare(d)
        elif k in ("assign", "assignx"):
            e = d.get("target") or {}
            if e.get("k") == "name":
                self.reassigned.setdefault(e.get("id"), []).append(d)
            elif e.get("k") == "member":
                if (e.get("obj") or {}).get("k") == "name" and e.get("prop"):
                    self.writes.setdefault(e["obj"].get("id"), []).append((e["prop"], d))
                self._fill(e)
        elif k == "call":
            callee = d.get("callee") or {}
            args = d.get("args") or []
            if render(callee) == "Object.assign":
                self._fill(args[0] if args else {})
            elif callee.get("k") == "member" and callee.get("prop") in _WRITE_METHODS \
                    and any(a.get("k") not in ("str", "num", "bool", "null") for a in args):
                self._fill(callee.get("obj") or {})
        elif k in ("tpl", "bin"):
            self.built.setdefault(d.get("line"), []).append(d)
        if k in ("if", "cond", "switch"):
            test = d.get("cond") or d.get("test") or d.get("e")
            if test:
                self.conditions.append(test)

    def _fill(self, e: dict) -> None:
        while e.get("k") == "member":
            e = e.get("obj") or {}
        if e.get("id"):
            self.filled.add(e["id"])

    def _declare(self, s: dict) -> None:
        if s.get("name"):
            self.found.setdefault(s["name"], []).append(s.get("init"))
            return
        pattern, init = s.get("pattern"), s.get("init")
        if not isinstance(pattern, dict):
            return
        direct = {}
        if pattern.get("k") == "obj":
            for p in pattern.get("props") or []:
                value = p.get("value") or {}
                if value.get("k") == "name" and p.get("key") and init:
                    direct[value.get("id")] = {"k": "member", "obj": init, "prop": p["key"], "line": s.get("line")}
        elif pattern.get("k") == "arr" and init:
            for i, value in enumerate(pattern.get("items") or []):
                if isinstance(value, dict) and value.get("k") == "name":
                    direct[value.get("id")] = {"k": "member", "obj": init, "prop": None,
                                               "computed": {"k": "num", "v": i}, "line": s.get("line")}
        # any other name of a pattern hides an outer one, with a value that is not followed
        for d in _walk(pattern):
            if d.get("k") == "name":
                self.found.setdefault(d.get("id"), []).append(direct.get(d.get("id")))


_NONE = _Decls()


def _decls(model, fn) -> _Decls:
    cache = _cache(model).setdefault("decls", {})
    if fn.id not in cache:
        cache[fn.id] = _Decls(fn)
    return cache[fn.id]


class Scope:
    """The names that are visible on one line of a file."""

    def __init__(self, model, rel: str, line: int):
        self.model, self.rel, self.line = model, rel, line
        cache = _cache(model).setdefault("around", {})
        if (rel, line) not in cache:
            f = model.ir[rel]
            _tick(model)
            around = [fn for fn in f.functions if fn.id == f.top or fn.line <= line <= (fn.end_line or fn.line)]
            # innermost first
            cache[rel, line] = sorted(around,
                                      key=lambda fn: (fn.id == f.top, (fn.end_line or fn.line) - fn.line))
        self.functions = cache[rel, line]

    def binding(self, name: str):
        """(expression the name starts with, what the function that declares it declares and writes)."""
        _tick(self.model)
        for fn in self.functions:
            decls = _decls(self.model, fn)
            if name in decls.params:
                return None, _NONE
            found = decls.found.get(name)
            if found:
                init = found[0] if len(found) == 1 else None
                if isinstance(init, dict) and init.get("k") in ("obj", "arr") and name in decls.filled:
                    init = None  # what it holds by now is not what it is written with
                return init, decls
        return None, _NONE

    def follow(self, e, depth: int = 0):
        """`e`, or what the name `e` is set to once."""
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        if isinstance(e, dict) and e.get("k") == "name" and depth < 4:
            init, decls = self.binding(e.get("id"))
            if isinstance(init, dict) and not _reassigned(decls, e.get("id")):
                return self.follow(init, depth + 1)
        return e if isinstance(e, dict) else {}


def _reassigned(decls: _Decls, name: str) -> list:
    return decls.reassigned.get(name, [])


def render(e) -> str:
    """`a.b.c`, `c.req.query('x')`; "?" for what has no such text."""
    if not isinstance(e, dict):
        return "?"
    k = e.get("k")
    if k == "name":
        return e.get("id", "?")
    if k == "member":
        prop = e.get("prop")
        if prop is None:
            computed = e.get("computed") or {}
            if computed.get("k") != "str":
                return render(e.get("obj")) + ".*"
            prop = computed.get("v")
        return f"{render(e.get('obj'))}.{prop}"
    if k in ("call", "new"):
        args = e.get("args") or []
        literal = f"'{args[0]['v']}'" if args and args[0].get("k") == "str" else ""
        return f"{render(e.get('callee'))}({literal})"
    if k == "await":
        return render(e.get("e"))
    return "?"


def _holders(flow) -> set:
    """The names the trace says hold the request data."""
    out = set()
    for _, _, text in flow.steps:
        found = re.fullmatch(r"assigned to `([^`]+)`", text)
        if found:
            out.add(found[1])
    return out


def reads(scope: Scope, e, flow, depth: int = 0) -> bool:
    """Does the expression visibly read the request data of the flow?"""
    if flow.source is None or not isinstance(e, dict):
        return False
    source = flow.source[2]
    if source.startswith("@") and ") " in source:
        source = source.split(") ", 1)[1]
    holders = _holders(flow)
    for d in iter_exprs([e]):
        _tick(scope.model)
        if d["k"] not in ("name", "member", "call"):
            continue
        text = render(d)
        if text == source or text.startswith(source + ".") or "." in text and source.startswith((text + ".", text + "(")):
            return True
        if d["k"] == "name":
            if d.get("id") in holders:
                return True
            if depth < 3:
                init, _ = scope.binding(d.get("id"))
                if isinstance(init, dict) and reads(scope, init, flow, depth + 1):
                    return True
    return False


_REQUEST_ROOTS = {"req", "request", "ctx", "c", "event"}


def free(scope: Scope, e, depth: int = 0) -> bool:
    """Surely no request data: constants, the environment and what is imported as configuration."""
    if not isinstance(e, dict) or depth > 5:
        return False
    _tick(scope.model)
    k = e.get("k")
    if k in ("str", "num", "bool", "null", "regex"):
        return True
    if k == "tpl":
        return not e.get("tag") and all(isinstance(p, str) or free(scope, p, depth + 1) for p in e.get("parts") or [])
    if k in ("bin", "cond"):
        sides = [e.get("l"), e.get("r")] if k == "bin" else [e.get("then"), e.get("else")]
        return all(free(scope, x, depth + 1) for x in sides)
    text = render(e)
    if text.startswith(("process.env.", "import.meta.env.")) or text in ("process.env", "process.cwd()", "process.execPath"):
        return True
    if k == "name":
        if e.get("id") in ("__dirname", "__filename", "undefined"):
            return True
        init, nodes = scope.binding(e.get("id"))
        if isinstance(init, dict):
            return not _reassigned(nodes, e.get("id")) and free(scope, init, depth + 1)
        return not nodes and _imported_value(scope, e.get("id"))
    if k == "member":
        root = e
        while root.get("k") == "member":
            root = root.get("obj") or {}
        if root.get("k") != "name" or root.get("id") in _REQUEST_ROOTS:
            return False
        init, nodes = scope.binding(root.get("id"))
        if not nodes:
            return _imported_value(scope, root.get("id"))
        return free(scope, init, depth + 1)
    if k == "obj":
        return all(not p.get("spread") and not p.get("computed") and free(scope, p.get("value"), depth + 1)
                   for p in e.get("props") or [])
    if k == "arr":
        return all(free(scope, x, depth + 1) for x in e.get("items") or [])
    if k == "call" and (e.get("callee") or {}).get("k") == "member":
        owner = render(e["callee"].get("obj"))
        if owner == "path" and e["callee"].get("prop") in ("join", "resolve", "normalize", "dirname"):
            return all(free(scope, x, depth + 1) for x in e.get("args") or [])
    return False


def _imports(model, rel: str) -> dict:
    """local name -> the import records that make it."""
    cache = _cache(model).setdefault("imports", {})
    if rel not in cache:
        out: dict = {}
        for i in model.ir[rel].imports:
            for n in i.names:
                out.setdefault(n.get("local"), []).append(i)
        cache[rel] = out
    return cache[rel]


def _imported_value(scope: Scope, name: str) -> bool:
    return name not in _REQUEST_ROOTS and name in _imports(scope.model, scope.rel)


def _encoded(scope: Scope, e) -> bool:
    e = scope.follow(e)
    return e.get("k") == "call" and render(e.get("callee")) == "encodeURIComponent"


def _calls_at(model, flow) -> list[dict]:
    """The calls on the sink's line that name the sink; else the ones that could be it."""
    f = model.ir.get(flow.file)
    if f is None:
        return []
    cache = _cache(model).setdefault("calls", {})
    if flow.file not in cache:
        by_line = cache[flow.file] = {}
        for fn in f.functions:
            for c in iter_calls(fn):
                by_line.setdefault(c.get("line"), []).append(c)
    on_line = cache[flow.file].get(flow.line, [])
    _tick(model, len(on_line))
    name = _member(flow.sink.symbol)

    def names_it(c: dict) -> bool:
        callee = c.get("callee") or {}
        sym = str(callee.get("sym") or c.get("sym") or "")
        return name in (callee.get("prop"), callee.get("id")) or sym.endswith("#" + name)

    return [c for c in on_line if names_it(c)] \
        or [c for c in on_line if c.get("args") and (c.get("callee") or {}).get("k") == "name"] \
        or [c for c in on_line if c.get("args")]


# -- the shape of an address ------------------------------------------------------

# stands for "whatever host the second argument of `new URL` has": the path does not change it
_SAME_HOST = "https://same.host.invalid"

WHOLE, FIXED, HOST, UNCLEAR = "whole", "fixed", "host", "unclear"


def parts(scope: Scope, e, depth: int = 0) -> list:
    """An address as a list of constant texts and expressions."""
    while isinstance(e, dict) and e.get("k") == "await":
        e = e.get("e")
    if not isinstance(e, dict):
        return []
    _tick(scope.model)
    k = e.get("k")
    if k == "str":
        return [e.get("v", "")]
    if depth > 6:
        return [e]
    if k == "tpl" and not e.get("tag"):
        return [x for p in e.get("parts") or [] for x in ([p] if isinstance(p, str) else parts(scope, p, depth + 1))]
    if k == "bin" and e.get("op") == "+":
        return parts(scope, e.get("l"), depth + 1) + parts(scope, e.get("r"), depth + 1)
    if k == "name":
        init, nodes = scope.binding(e.get("id"))
        if not isinstance(init, dict):
            return [e]
        start = parts(scope, init, depth + 1)
        changes = _reassigned(nodes, e.get("id"))
        if not changes:
            return start if len(start) > 1 or start and isinstance(start[0], str) else [e]
        if start and isinstance(start[0], str) and all(c.get("op") == "+=" for c in changes):
            return start + [c.get("value") for c in changes]
        return [{"k": "unknown", "text": "reassigned"}, e]
    if k in ("new", "call") and render(e.get("callee")) == "URL":
        args = e.get("args") or []
        if not args:
            return [e]
        first = parts(scope, args[0], depth + 1)
        if len(args) > 1 and _same_host_path(scope, first):
            return [_SAME_HOST, *first]
        return first
    if k == "call":
        callee = e.get("callee") or {}
        if callee.get("k") == "member" and callee.get("prop") == "toString":
            return parts(scope, callee.get("obj"), depth + 1)
    if k == "member" and e.get("prop") == "href":
        return parts(scope, e.get("obj"), depth + 1)
    return [e]


def _same_host_path(scope: Scope, items: list) -> bool:
    """A path that starts with one `/` whatever follows: read with a base, it keeps the base's host."""
    text, i = "", 0
    while i < len(items):
        piece = items[i] if isinstance(items[i], str) else _constant(items[i])
        if piece is None:
            break
        text, i = text + piece, i + 1
    if re.match(r"/[^/\\]", text):
        return True
    return text == "/" and (i == len(items) or _encoded(scope, items[i]))


def shape(scope: Scope, e, flow) -> tuple[str, list]:
    """Where in the address `e` the request data can be, and the expressions that follow a fixed host.
    WHOLE: the address is the value itself. FIXED: the host is written in the code. HOST: the request
    data is in the host. UNCLEAR: the address is put together and which part holds the data is not seen."""
    items = parts(scope, e)
    prefix, i = "", 0
    while i < len(items):
        text = items[i] if isinstance(items[i], str) else _constant(items[i])
        if text is None:
            break
        prefix, i = prefix + text, i + 1
    rest = [x for x in items[i:] if not isinstance(x, str)]
    if prefix:
        if re.match(r"([a-z][a-z0-9+.-]*:)?//[^/\\?#]+[/?#]", prefix, re.I) or prefix == _SAME_HOST:
            return FIXED, rest
        closed = not (re.match(r"([a-z][a-z0-9+.-]*:|[/\\]{2})", prefix, re.I) or prefix in ("/", "\\")) \
            and (re.match(r"/[^/\\]", prefix) or re.search(r"[/?#]", prefix) and not prefix.startswith(("/", "\\")))
        if closed:
            return FIXED, rest
        return (HOST, rest) if rest else (FIXED, [])
    if not rest or len(items) == 1:
        return WHOLE, rest
    first = items[0]
    following = items[1] if isinstance(items[1], str) else ""
    if (free(scope, first) or _own_url(scope, first)) and following.startswith(("/", "?", "#")):
        return FIXED, rest[1:]
    if reads(scope, first, flow) and not free(scope, first):
        return HOST, rest
    return UNCLEAR, rest


_HOST_PARTS = ("host", "hostname", "href", "protocol", "port")


def _own_url(scope: Scope, e, depth: int = 0) -> bool:
    """The address of the request itself, so its host is this server's."""
    if not isinstance(e, dict) or depth > 3:
        return False
    if re.fullmatch(r"(req|request)\.(url|nextUrl(\.origin|\.clone\(\))?)", render(e)):
        return True
    if e.get("k") == "member" and e.get("prop") == "origin":
        return _own_url(scope, e.get("obj"), depth + 1)
    if e.get("k") in ("new", "call") and render(e.get("callee")) == "URL":
        args = e.get("args") or []
        return len(args) == 1 and _own_url(scope, args[0], depth + 1)
    if e.get("k") == "name":
        init, nodes = scope.binding(e.get("id"))
        moved = any(prop in _HOST_PARTS for prop, _ in nodes.writes.get(e.get("id"), []))
        return not moved and not _reassigned(nodes, e.get("id")) and _own_url(scope, init, depth + 1)
    return False


def _composed_before(model, flow) -> bool:
    """Is the value put into a text with a fixed host somewhere on its way to the sink?"""
    for file, line, _ in flow.steps:
        if (file, line) == (flow.file, flow.line) or file not in model.ir:
            continue
        scope = Scope(model, file, line)
        for fn in scope.functions:
            for s in _decls(model, fn).built.get(line, []):
                if shape(scope, s, flow)[0] == FIXED:
                    return True
    return False


_ADDRESS_KEYS = ("url", "uri", "baseURL", "baseUrl", "prefixUrl", "origin", "href", "host", "hostname", "socketPath")
# calls whose argument may be an object of options that also holds what is sent
_CONFIG_SINKS = re.compile(r"npm:axios#(default|request|create)$|npm:(got|request|request-promise)#default$|"
                           r"node:https?#(request|get)$|npm:undici#(request|Client|Pool)$")


_URL_PARTS = ("href", "host", "hostname")
_HOST_BEARING = ("host", "hostname", "origin", "href")


def _is_url(e) -> bool:
    return isinstance(e, dict) and e.get("k") in ("new", "call") \
        and (render(e.get("callee")) == "URL" or render(e).endswith(".nextUrl.clone()"))


def _inner(e: dict) -> Optional[dict]:
    """What an address is written from: `x` in `x.href`, `x.toString()`, `String(x)`, `${x}..` and `x + ..`."""
    k = e.get("k")
    if k == "await":
        return e.get("e")
    if k == "member" and e.get("prop") == "href":
        return e.get("obj")
    if k == "bin" and e.get("op") == "+":
        return e.get("l")
    if k == "tpl" and not e.get("tag"):
        return next((p for p in e.get("parts") or [] if p != ""), None)
    if k == "call":
        callee = e.get("callee") or {}
        if callee.get("prop") == "toString":
            return callee.get("obj")
        if render(callee) == "String" and e.get("args"):
            return e["args"][0]
    return None


def _written(scope: Scope, e, depth: int = 0) -> list:
    """The values, not constants, written to the host of the URL object that `e` is, after it is made."""
    if not isinstance(e, dict) or depth > 4:
        return []
    if e.get("k") == "name":
        init, decls = scope.binding(e.get("id"))
        if _is_url(init):
            return [w.get("value") for prop, w in decls.writes.get(e.get("id"), [])
                    if prop in _URL_PARTS and w.get("line", 0) <= scope.line and not free(scope, w.get("value"))]
        return _written(scope, init, depth + 1)
    return _written(scope, _inner(e), depth + 1)


def _judge_written(scope: Scope, flow, values: list) -> tuple:
    if any(reads(scope, v, flow) for v in values):
        return ()
    return ("a part of the URL is written after it is made; which part holds the request data is not clear",)


def _names_of(scope: Scope, e, depth: int = 0) -> set:
    """The texts that stand for the address `e` or for what its URL object is made from."""
    if not isinstance(e, dict) or depth > 4:
        return set()
    out = {render(e)} - {"?"}
    if _is_url(e):
        for a in (e.get("args") or [])[:1]:
            out |= _names_of(scope, a, depth + 1)
    elif e.get("k") == "name":
        init, _ = scope.binding(e.get("id"))
        out |= _names_of(scope, init, depth + 1)
    else:
        out |= _names_of(scope, _inner(e), depth + 1)
    return out


def _tests_of_hosts(scope: Scope, fn) -> list:
    """(URL object, what it is made with) for each host that a condition of the function reads."""
    cache = _cache(scope.model).setdefault("tested", {})
    if fn.id not in cache:
        out = cache[fn.id] = []
        for test in _decls(scope.model, fn).conditions:
            while test.get("k") == "unary" and test.get("op") == "!":
                test = test.get("e") or {}
            if test.get("k") in ("name", "member"):
                continue  # only that there is a host
            for d in iter_exprs([test]):
                _tick(scope.model)
                if d["k"] == "name":
                    d = scope.binding(d.get("id"))[0]  # `const {hostname} = new URL(t)`
                if not isinstance(d, dict) or d.get("k") != "member" or d.get("prop") not in _HOST_BEARING:
                    continue
                made = scope.follow(d.get("obj"))
                if _is_url(made) and made.get("args"):
                    out.append((d.get("obj"), made))
    return cache[fn.id]


def _host_tested(scope: Scope, e) -> bool:
    """Is there a test of the host of the same address? Whether it limits every way here is not proven."""
    tests = [t for fn in scope.functions for t in _tests_of_hosts(scope, fn)]
    if not tests:
        return False
    wanted = _names_of(scope, e)
    return any(wanted & (_names_of(scope, obj) | _names_of(scope, made)) for obj, made in tests)


_TESTED = "a test reads the host of this address; whether it limits every way to this call is not proven"


def _judge_address(model, scope, flow, e) -> Optional[tuple]:
    """The doubts about an address that is one expression, or None when the request data cannot
    change where the call goes."""
    written = _written(scope, e)
    if written:
        return _judge_written(scope, flow, written)
    where, tail = shape(scope, e, flow)
    if where == FIXED:
        if all(_encoded(scope, x) or free(scope, x) for x in tail):
            return None
        return ("the host is written in the code; the request data can only change the path or the query",)
    if where == UNCLEAR:
        return ("which part of the address holds the request data is not clear",)
    if where == WHOLE and _composed_before(model, flow):
        return ("the value is put into an address with a fixed host on the way; which part of it the request "
                "data can change is not clear",)
    return ()


def _judge_options(model, scope, flow, options: dict) -> Optional[tuple]:
    """`request({url, headers, data})`, `request({hostname, path})`."""
    props = options.get("props") or []
    values = {p.get("key"): p.get("value") for p in props if p.get("key") is not None and not p.get("spread")}
    verdicts = []
    for key in _ADDRESS_KEYS:
        value = values.get(key)
        if key not in values or free(scope, value):
            continue
        if key in ("host", "hostname", "socketPath"):
            verdicts.append(() if reads(scope, value, flow) else
                            ("whether the request data is in the host is not clear",))
            continue
        got = _judge_address(model, scope, flow, value)
        if got is not None:
            if not got and not reads(scope, value, flow):
                got = (f"whether the request data is in `{key}` is not clear",)
            verdicts.append(got)
    if verdicts:
        return min(verdicts, key=len)
    if any(p.get("spread") or p.get("key") is None for p in props):
        return ("the options of the call cannot all be read",)
    for key in ("path", "port"):
        if key in values and not free(scope, values[key]) and not _encoded(scope, values[key]):
            return (f"the request data can only change the {key}, not the host",)
    return None


def _judge_base(scope, flow, url, options: dict) -> Optional[tuple]:
    """`axios.get('/x', {baseURL})`: the doubts, or None when the options do not move the call."""
    if options.get("k") != "obj":
        return None
    base = next((p.get("value") for p in options.get("props") or [] if p.get("key") == "baseURL"), None)
    if base is None or free(scope, base) or not reads(scope, base, flow):
        return None
    first = parts(scope, url)
    if first and isinstance(first[0], str) and re.match(r"([a-z][a-z0-9+.-]*:)?//", first[0], re.I):
        return None  # an absolute address does not use it
    if free(scope, url):
        return ()
    return ("an absolute address as the first argument would not use `baseURL`",)


def _judge_ssrf(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return Verdict("JS-SSRF-001", "high", ("the argument at this call could not be read",))
    scope = Scope(model, flow.file, flow.line)
    e = args[pos]
    target = scope.follow(e)
    symbol = flow.sink.symbol
    if target.get("k") == "func":
        return None
    if pos and symbol.startswith("npm:axios#"):
        got = _judge_base(scope, flow, args[0], target)
        return None if got is None else Verdict("JS-SSRF-001", "high" if not got else "medium", got)
    if target.get("k") == "obj":
        got = _judge_options(model, scope, flow, target)
    elif re.match(r"node:(net|tls)#", symbol):
        if pos == 0 and len(args) > 1 and free(scope, args[1]):
            got = ("the host is written in the code; the request data can only change the port",)
        else:
            got = ()
    elif re.match(r"node:https?#", symbol) and pos == 1:
        got = ("whether the request data is in an address among the options is not clear",)
    else:
        got = _judge_address(model, scope, flow, e)
        if got == () and _CONFIG_SINKS.match(symbol) and target.get("k") == "name" \
                and (target.get("id") in scope.binding(target.get("id"))[1].filled or not reads(scope, e, flow)):
            got = ("the argument may be an object of options; whether the request data is in its address "
                   "is not clear",)
    if got is not None:
        addresses = [e]
        if target.get("k") == "obj":
            addresses = [p.get("value") for p in target.get("props") or [] if p.get("key") in _ADDRESS_KEYS]
        if any(_host_tested(scope, x) for x in addresses):
            got = (*got, _TESTED)
    return None if got is None else Verdict("JS-SSRF-001", "high" if not got else "medium", got)


def _target_of(model, scope, flow, e) -> Optional[tuple]:
    """The doubts about a redirect target, or None when it cannot leave the site."""
    if _own_url(scope, e) and not re.fullmatch(r"(req|request)\.url", render(scope.follow(e))):
        return None
    if _encoded(scope, e):
        return None
    tested = (_TESTED,) if _host_tested(scope, e) else ()
    written = _written(scope, e)
    if written:
        return _judge_written(scope, flow, written) + tested
    where, _ = shape(scope, e, flow)
    if where == FIXED:
        return None
    items = parts(scope, e)
    if items and not isinstance(items[0], str) and _encoded(scope, items[0]) and reads(scope, items[0], flow):
        return None
    source = flow.source[2] if flow.source else ""
    if re.search(r"referr?er", source, re.I):
        return ("the Referer header names the page the visitor came from",)
    if re.search(r"(headers\.host|\.hostname|\.host|get\('host'\)|header\('host'\))$", source, re.I):
        return ("the Host header is the one the visitor's browser sends",)
    if re.search(r"\b(req|request|ctx)\.(url|originalUrl|path)$", source):
        return ("this is the path of the request itself; it leaves the site only when the path starts with `//`",)
    if where == UNCLEAR:
        return ("which part of the address holds the request data is not clear",)
    if where == WHOLE and _composed_before(model, flow):
        return ("the value is put into an address with a fixed start on the way",)
    return tested


def _judge_redirect(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    scope = Scope(model, flow.file, flow.line)
    if flow.sink.args:
        args = args[flow.sink.args[0]:flow.sink.args[0] + 1]
    urls = [a for a in args if a.get("k") != "num"]
    if not urls:
        return None
    e = next((a for a in urls if reads(scope, a, flow)), urls[-1])
    got = _target_of(model, scope, flow, e)
    return None if got is None else Verdict("JS-REDIR-001", "medium", got)


# -- headers ------------------------------------------------------------------------

def _header_value(model, scope, flow, name: Optional[str], value) -> Optional[Verdict]:
    """One header that is written; `name` None when it is computed."""
    low = name.lower() if name else None
    if low in ("location", "refresh"):
        got = _target_of(model, scope, flow, value)
        return None if got is None else Verdict("JS-REDIR-001", "medium", got)
    if all(_encoded(scope, x) or free(scope, x) for x in parts(scope, value) if not isinstance(x, str)):
        return None
    if low == "set-cookie":
        return Verdict("JS-INJ-006", "medium")
    if low is None:
        return Verdict("JS-INJ-006", "medium", ("the name of the header is computed",))
    if low == "access-control-allow-origin":
        return Verdict("JS-INJ-006", "medium", (
            "the request chooses which origin may read the response; check it against a list",))
    return Verdict("JS-INJ-006", "low", (
        "current Node refuses line breaks in header values, so no header can be added; check what reads "
        "this header",))


def _header_object(model, scope, flow, obj: dict) -> Optional[Verdict]:
    named, rest = [], []
    for p in obj.get("props") or []:
        value = p.get("value")
        if p.get("spread") or p.get("key") is None:
            rest.append(value)
        elif not free(scope, value):
            named.append((p["key"], value))
    seen = [(k, v) for k, v in named if reads(scope, v, flow)]
    found = [v for v in (_header_value(model, scope, flow, k, x) for k, x in seen or named) if v is not None]
    if not seen:
        found = [v._replace(doubts=v.doubts or ("which header holds the request data is not clear",)) for v in found]
    if any(not free(scope, x) for x in rest):
        found.append(Verdict("JS-INJ-006", "medium", ("which headers the object holds is not known",)))
    order = {"high": 0, "medium": 1, "low": 2}
    return min(found, key=lambda v: (bool(v.doubts), order[v.severity])) if found else None


# calls whose argument says which headers the response they make has
_MAKES_RESPONSE = re.compile(r"(global:Response|npm:next/server#NextResponse)(\.json)?$|"
                             r"npm:hono#Context\.(body|text|json|html)$")


def _judge_init(model, scope, flow, value) -> Optional[Verdict]:
    """The `{status, headers}` argument of a response, or Hono's headers argument after the status."""
    target = scope.follow(value)
    if target.get("k") in ("num", "str", "tpl"):
        return None  # a status
    if flow.sink.symbol.startswith("npm:hono#") and flow.sink.args[0] == 2:
        headers = target
    else:
        if target.get("k") != "obj":
            return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))
        props = target.get("props") or []
        headers = next((p.get("value") for p in props if p.get("key") == "headers"), None)
        if headers is None:
            if any(p.get("spread") and not free(scope, p.get("value")) for p in props):
                return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))
            return None
        headers = scope.follow(headers)
    if headers.get("k") == "obj":
        return _header_object(model, scope, flow, headers)
    if free(scope, headers):
        return None
    return Verdict("JS-INJ-006", "low", ("which headers the response is given is not known",))


def _judge_header(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return None
    scope = Scope(model, flow.file, flow.line)
    if _MAKES_RESPONSE.match(flow.sink.symbol):
        return _judge_init(model, scope, flow, args[pos])
    member = _member(flow.sink.symbol)
    target = scope.follow(args[pos])
    if member in ("writeHead", "headers") or pos == 0:
        if target.get("k") == "obj":
            return _header_object(model, scope, flow, target)
        if member == "writeHead":
            if pos == 1 and len(args) > 2:
                return None  # the status message
            return Verdict("JS-INJ-006", "low", ("which headers the object holds is not known",))
        if len(args) > 1:  # the request chooses the name of the header
            return None if _constant(target) is not None else Verdict("JS-INJ-006", "medium")
        unsure = () if reads(scope, args[pos], flow) else ("which headers the object holds is not known",)
        return Verdict("JS-INJ-006", "medium", unsure)
    return _header_value(model, scope, flow, _constant(scope.follow(args[0])), args[pos])


# -- paths ------------------------------------------------------------------------

_ROOTED = {"sendFile": 1, "sendfile": 1, "download": 1}
_SENDERS = ("npm:send#", "npm:koa-send#")


def _root_option(scope: Scope, flow, call) -> Optional[tuple]:
    """For the senders that keep a name inside a `root`: None when a fixed root does so, else doubts."""
    args = call.get("args") or []
    member = _member(flow.sink.symbol)
    options = args[2:3] if flow.sink.symbol.startswith(_SENDERS) else args[_ROOTED.get(member, len(args)):]
    for a in options:
        target = scope.follow(a)
        if target.get("k") in ("func", "str", "tpl"):
            continue
        if target.get("k") == "obj":
            props = {p.get("key"): p.get("value") for p in target.get("props") or [] if not p.get("spread")}
            if "root" in props:
                return () if reads(scope, props["root"], flow) else None
            if not any(p.get("spread") for p in target.get("props") or []):
                continue
        return ("the options of the call, which may set a `root`, cannot be read",)
    if flow.sink.symbol.startswith("npm:koa-send#"):
        return ("`koa-send` keeps the file inside the working directory, which may hold the app's own files",)
    if flow.sink.symbol.startswith("npm:fastify#") and member == "sendFile":
        return None  # @fastify/static always sends from its root
    return ()


def _judge_root(scope: Scope, flow, call) -> Optional[Verdict]:
    """The request data is in an argument after the file name: it counts when it is the `root`."""
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args):
        return None
    target = scope.follow(args[pos])
    if target.get("k") == "obj":
        root = next((p.get("value") for p in target.get("props") or [] if p.get("key") == "root"), None)
        if root is None or not reads(scope, root, flow):
            return None
        return Verdict("JS-PATH-001", "high")
    if flow.sink.symbol.startswith("npm:fastify#") and _member(flow.sink.symbol) == "sendFile" \
            and target.get("k") != "func":
        return Verdict("JS-PATH-001", "high")  # the second argument is the root itself
    return None


def _leaves(body) -> bool:
    return bool(body) and body[-1].get("k") in ("return", "throw")


def _is_prefix_test(scope: Scope, c, name: str, flow) -> bool:
    """`name.startsWith(base + path.sep)`."""
    if not isinstance(c, dict) or c.get("k") != "call" or render(c.get("callee")) != f"{name}.startsWith":
        return False
    args = c.get("args") or []
    if len(args) != 1:
        return False
    base = args[0]
    if base.get("k") == "name":
        init, _ = scope.binding(base.get("id"))
        base = init if isinstance(init, dict) else base
    items = parts(scope, base)
    if not items:
        return False
    last = items[-1]
    closed = last.endswith("/") if isinstance(last, str) else render(last) in ("path.sep", "sep")
    return closed and all(isinstance(x, str) or render(x) in ("path.sep", "sep") or not reads(scope, x, flow)
                          for x in items)


def _prefix_guard(scope: Scope, s: dict, name: str, flow) -> tuple:
    """(branches of the `if` in which the name is inside, whether it leaves the function when it is not)."""
    cond, negated = s.get("cond") or {}, False
    while cond.get("k") == "unary" and cond.get("op") == "!":
        cond, negated = cond.get("e") or {}, not negated
    if cond.get("k") == "bin" and cond.get("op") == "||" and not negated:
        # `if (!inside(p) || other) return`
        for side in (cond.get("l") or {}, cond.get("r") or {}):
            if side.get("k") == "unary" and side.get("op") == "!" \
                    and _is_prefix_test(scope, side.get("e"), name, flow):
                return ("else",), _leaves(s.get("then"))
        return (), False
    if not _is_prefix_test(scope, cond, name, flow):
        return (), False
    if negated:
        return ("else",), _leaves(s.get("then"))
    return ("then",), _leaves(s.get("else"))


def _inside_after(scope: Scope, stmts: list, name: str, flow) -> bool:
    """Is the name surely inside once one of these statements has completed?"""
    for s in stmts:
        _tick(scope.model)
        k = s.get("k")
        if k == "if":
            if _prefix_guard(scope, s, name, flow)[1]:
                return True
            if all(_leaves(b) or _inside_after(scope, b, name, flow)
                   for b in (s.get("then") or [], s.get("else") or [])):
                return True
        elif k == "block" and _inside_after(scope, s.get("body") or [], name, flow):
            return True
        elif k == "try":
            if _inside_after(scope, s.get("finally") or [], name, flow):
                return True
            caught = s.get("catch")
            if _inside_after(scope, s.get("body") or [], name, flow) \
                    and (caught is None or _leaves(caught) or _inside_after(scope, caught, name, flow)):
                return True
    return False


def _substatements(s: dict) -> list:
    out = [(label, s[label]) for label in ("then", "else", "body", "catch", "finally") if isinstance(s.get(label), list)]
    return out + [("case", c.get("body") or []) for c in s.get("cases") or []]


def _ways(model, rel: str, fn) -> tuple:
    """(id of a node -> the statements around it as (list, index, branch), the `if`s), for a function and
    the functions written in it."""
    cache = _cache(model).setdefault("ways", {})
    if fn.id not in cache:
        functions = {f.id: f for f in model.ir[rel].functions}
        ways, ifs, seen = {}, [], {fn.id}
        stack = [(fn.body, ())]
        while stack:
            stmts, above = stack.pop()
            for i, s in enumerate(stmts):
                _tick(model)
                if s.get("k") == "if":
                    ifs.append(s)
                here = above + ((stmts, i, ""),)
                own = [v for key, v in s.items() if key not in ("then", "else", "body", "catch", "finally", "cases")]
                for d in _walk(own + [c.get("test") for c in s.get("cases") or []]):
                    ways[id(d)] = here
                    ref = d.get("ref")
                    if d.get("k") == "func" and ref in functions and ref not in seen:
                        seen.add(ref)
                        stack.append((functions[ref].body, here))
                for label, inner in _substatements(s):
                    stack.append((inner, above + ((stmts, i, label),)))
        cache[fn.id] = ways, ifs
    return cache[fn.id]


def _prefix_check(model, flow, call) -> tuple:
    """`const p = path.resolve(base, x); if (!p.startsWith(base + path.sep)) return ...; read(p)`.
    (does a check cover every way to the call, the line of a check that does not)."""
    args = call.get("args") or []
    pos = flow.sink.args[0]
    if pos >= len(args) or args[pos].get("k") != "name":
        return False, None
    name = args[pos]["id"]
    scope = Scope(model, flow.file, flow.line)
    init, decls = scope.binding(name)
    if not isinstance(init, dict) or _reassigned(decls, name) or init.get("k") != "call" \
            or render(init.get("callee")) not in ("path.resolve", "path.join", "path.normalize"):
        return False, None
    ways, ifs = _ways(model, flow.file, decls.fn)
    known = _cache(model).setdefault("inside", {})
    for stmts, i, branch in ways.get(id(call), ()):
        # the first statement of each list after which the name is inside, found once
        key = (flow.file, id(stmts), name)
        if key not in known:
            known[key] = next((j for j, s in enumerate(stmts) if _inside_after(scope, [s], name, flow)),
                              len(stmts))
        if known[key] < i or branch and stmts[i].get("k") == "if" \
                and branch in _prefix_guard(scope, stmts[i], name, flow)[0]:
            return True, None
    for s in ifs:
        inside, leaves = _prefix_guard(scope, s, name, flow)
        if leaves or "then" in inside:
            return False, s.get("line")
    return False, None


def _leading_slash_normalize(scope: Scope, e, depth: int = 0) -> bool:
    """`normalize('/' + x)`: a common way to drop `..`, which works for `/` but not for every system."""
    for d in iter_exprs([e]):
        if d["k"] == "call" and render(d.get("callee")).endswith("normalize"):
            got = parts(scope, (d.get("args") or [{}])[0])
            if got and isinstance(got[0], str) and got[0].startswith("/"):
                return True
        if d["k"] == "name" and depth < 3:
            init, _ = scope.binding(d.get("id"))
            if isinstance(init, dict) and _leading_slash_normalize(scope, init, depth + 1):
                return True
    return False


def _parsed_pathname(scope: Scope, e, depth: int = 0) -> bool:
    """`new URL(..).pathname`, which has no `..` left in it unless it is decoded afterwards."""
    for d in iter_exprs([e]):
        if d["k"] == "call" and render(d.get("callee")).startswith("decodeURI"):
            return False
        if d["k"] == "member" and d.get("prop") == "pathname":
            made = scope.follow(d.get("obj"))
            if made.get("k") in ("new", "call") and render(made.get("callee")) == "URL":
                return True
        if d["k"] == "name" and depth < 3:
            init, _ = scope.binding(d.get("id"))
            if isinstance(init, dict) and _parsed_pathname(scope, init, depth + 1):
                return True
    return False


# Where an upload library put the file: only on the objects the library fills, never on a field of the body
# that happens to be called `file`.
_GENERATED = re.compile(r"^((req|request|ctx|ctx\.request)\.files?|@UploadedFiles?\(\) \w+)(\.\w+|\.\*)*"
                        r"\.(path|destination|filename|tempFilePath|filepath)$")


def _judge_path(model, flow, call) -> Optional[Verdict]:
    args = call.get("args") or []
    member = _member(flow.sink.symbol)
    pos = flow.sink.args[0]
    scope = Scope(model, flow.file, flow.line)
    severity = "medium" if member.removesuffix("Sync") in _LOOKUPS else "high"
    doubts: tuple = ()
    source = flow.source[2]
    if _GENERATED.search(flow.source[2]):
        return None  # the client does not choose it
    if re.search(r"\.files?\b.*\.originalname$", source):
        doubts = ("multer removes the directories from the file name unless `preservePath` is set",)
    if member in _ROOTED or flow.sink.symbol.startswith(_SENDERS):
        if pos >= (2 if flow.sink.symbol.startswith(_SENDERS) else 1):
            return _judge_root(scope, flow, call)
        got = _root_option(scope, flow, call)
        if got is None:
            return None
        doubts += got
    if pos < len(args):
        e = args[pos]
        target = scope.follow(e)
        if target.get("k") == "member" and _GENERATED.search(render(target)):
            return None
        covered, partly = _prefix_check(model, flow, call)
        if covered and all("is checked on line" in d or "the simpler parser" in d for d in flow.doubts):
            return None
        if partly is not None and not covered:
            doubts += (f"the prefix check on line {partly} does not cover every way to this call",)
        if _parsed_pathname(scope, e):
            doubts += ("`new URL` removes `..` from a pathname; only an encoded form can be left",)
        if _leading_slash_normalize(scope, e):
            doubts += ("`normalize('/' + ...)` removes `..`, though not every form on every system",)
    return Verdict("JS-PATH-001", severity, doubts)


_JUDGES = {PATH: _judge_path, SSRF: _judge_ssrf, REDIRECT: _judge_redirect, HEADER: _judge_header}
_GENERIC = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "connect", "create",
            "default", "del"}
_CLIENT_NAMES = re.compile(r"axios|http|client|^api$|got|request|superagent|needle|fetch|agent", re.I)


def _not_a_client(flow) -> bool:
    """A call matched by a method name that any object may have (`cache.get`)."""
    if flow.sink.kind != SSRF or _member(flow.sink.symbol) not in _GENERIC:
        return False
    for doubt in flow.doubts:
        found = re.match(r"the object `(.*)` is not traced", doubt)
        if found:
            return not _CLIENT_NAMES.search(found[1].rsplit(".", 1)[-1])
    return False


def _redirects(fn) -> bool:
    """Is the method marked `@Redirect`, so that the `url` it returns is where the visitor goes?"""
    return any(render(d.get("callee")) == "Redirect" or str((d.get("callee") or {}).get("sym")).endswith("#Redirect")
               for d in fn.decorators)


def _prop(scope: Scope, e: dict, name: str) -> Optional[dict]:
    """The value written as `name` in the object `e` is."""
    e = scope.follow(e)
    if e.get("k") != "obj":
        return None
    return next((p.get("value") for p in e.get("props") or [] if p.get("key") == name), None)


def _judge_return(model, flow) -> Optional[Verdict]:
    """A redirect made from what the handler returns: `@Redirect` in NestJS, `redirect.destination` in Next.js."""
    target, _, path = flow.sink.symbol.removeprefix("return:").partition("#")
    scope = Scope(model, flow.file, flow.line)
    unread = ("which part of the returned value holds the request data is not clear",)
    found = None
    for fn in scope.functions:
        found = next((s for s in _decls(model, fn).nodes
                      if s.get("k") == "return" and s.get("line") == flow.line and s.get("e")), None)
        if found:
            break
    if target == "nestjs" and (found is None or not _redirects(fn)):
        return None
    if found is None:
        return Verdict("JS-REDIR-001", "medium", unread)
    value = scope.follow(found["e"])
    if not path:  # a value returned whole; one written out is for the sink of its property
        return None if value.get("k") == "obj" else Verdict("JS-REDIR-001", "medium", unread)
    for name in path.split("."):
        value = _prop(scope, value, name)
        if value is None:
            return Verdict("JS-REDIR-001", "medium", unread)
    got = _target_of(model, scope, flow, value)
    return None if got is None else Verdict("JS-REDIR-001", "medium", got)


def _judge(model, flow) -> Optional[Verdict]:
    if flow.sink.symbol.startswith("return:"):
        return _judge_return(model, flow)
    calls = _calls_at(model, flow)
    if not calls:
        return Verdict(flow.sink.rule, _SEVERITY[flow.sink.rule], ("the call at this line could not be read",))
    found = [_JUDGES[flow.sink.kind](model, flow, c) for c in calls]
    kept = [v for v in found if v is not None]
    # in doubt between calls of one line, report
    return min(kept, key=lambda v: len(v.doubts)) if kept else None


# -- what the older pattern detectors reported ---------------------------------------

_OLD_FS = {"readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "createReadStream",
           "createWriteStream"}
_OLD_VERBS = {"get", "post", "put", "patch", "delete", "request"}
_OLD_CLIENTS = {"axios", "http", "https"}
_SET_HEADER = {"set", "header", "append", "setHeader"}
_OLD_SUFFIXES = (".js", ".ts")
_BUILD_SCRIPT = re.compile(r"(^|/)(scripts|tools|build)/|(^|/)[^/]*(\.config|gulpfile|gruntfile)[^/]*\.[cm]?[jt]s$", re.I)


class _Nothing:
    source = None
    steps = ()


def _harmless(model, rel: str, line: int, rule: str, e) -> bool:
    """Surely not something a client chooses."""
    scope = Scope(model, rel, line)
    if free(scope, e):
        return True
    if rule == "JS-PATH-001":
        target = scope.follow(e)
        return target.get("k") == "call" and render(target.get("callee")) == "path.basename"
    if _written(scope, e):
        return False
    where, tail = shape(scope, e, _Nothing)
    if rule == "JS-REDIR-001":
        return where == FIXED or _encoded(scope, e) or _own_url(scope, e)
    return where == FIXED and all(_encoded(scope, x) or free(scope, x) for x in tail)


def _old_rule(call: dict) -> Optional[tuple[str, str]]:
    """(rule, what is called) for a call an older detector reported when its first argument was built."""
    if call.get("k") != "call":
        return None
    callee = call.get("callee") or {}
    member = callee.get("k") == "member"
    name = callee.get("prop") if member else callee.get("id")
    if name in _OLD_FS:
        return "JS-PATH-001", name
    if not member:
        return None  # a bare `fetch` is the global one, which the analysis knows
    owner = callee.get("obj") or {}
    if name in _OLD_VERBS and owner.get("k") == "name" and owner.get("id") in _OLD_CLIENTS:
        return "JS-SSRF-001", f"{owner['id']}.{name}"
    if name == "redirect":
        return "JS-REDIR-001", "redirect"
    args = call.get("args") or []
    if name in _SET_HEADER and len(args) > 1 and (_constant(args[0]) or "").lower() == "location":
        return "JS-REDIR-001", f"{name}('Location', ...)"
    return None


def _package(spec: str) -> str:
    spec = spec.removeprefix("node:")
    return "/".join(spec.split("/")[:2 if spec.startswith("@") else 1])


# the packages the tables say something about; for the others a quiet line would be a guess
_KNOWN_PACKAGES = {_package(entry.symbol.split("#")[0].split(":", 1)[1])
                   for entry in (*PLACE_SINKS, *PLACE_SANITIZERS, *PLACE_MODELS)
                   if entry.symbol.startswith(("npm:", "node:"))}


def _from_package(model, rel: str, call: dict) -> bool:
    """Is the called thing one the data-flow analysis knows by its package? Then what it says stands."""
    e = call.get("callee") or {}
    while e.get("k") in ("member", "call"):
        e = e.get("obj") or e.get("callee") or {}
    sym = str(e.get("sym") or "")
    if sym.startswith(("npm:", "node:")):
        return _package(sym.split("#")[0].split(":", 1)[1]) in _KNOWN_PACKAGES
    return any(not i.resolved and not i.spec.startswith((".", "/")) and _package(i.spec) in _KNOWN_PACKAGES
               for i in _imports(model, rel).get(e.get("id"), []))


def _known_response(model, rel: str, line: int, call: dict, handlers) -> bool:
    """Is the object what answers the request: the response parameter of an Express, Fastify or pages API
    handler, or the context of a Koa or Hono one? The analysis knows those and what it says stands."""
    e = call.get("callee") or {}
    while e.get("k") in ("member", "call"):
        e = e.get("obj") or e.get("callee") or {}
    for fn in Scope(model, rel, line).functions:
        for i, p in enumerate(fn.params):
            if p.name != e.get("id"):
                continue
            entry = handlers.get(fn.id)
            if entry is None or p.decorators:
                return False
            if entry.framework in ("koa", "hono"):
                return i == 0
            typed = entry.framework in ("express", "fastify") \
                or entry.framework == "nextjs" and entry.kind == "pages_api"
            return typed and i > 0
    return False


def _old_calls(model, routes: list):
    """(rule, what, file, line) on objects that are not known by their package."""
    handlers = entries(model, routes)
    for rel in sorted(model.ir):
        if not rel.endswith(_OLD_SUFFIXES):
            continue
        for fn in model.ir[rel].functions:
            for call in iter_calls(fn):
                got = _old_rule(call)
                args = call.get("args") or []
                if got and got[1].endswith("('Location', ...)"):
                    args = args[1:]
                if not got or not args or _from_package(model, rel, call):
                    continue
                line = call.get("line", 0)
                if got[0] == "JS-REDIR-001" and _known_response(model, rel, line, call, handlers):
                    continue
                if not _harmless(model, rel, line, got[0], args[0]):
                    yield (*got, rel, line)


def _old_flow(model, flow) -> bool:
    """A sink reached by a value that was not traced counts only where an older detector looked."""
    if not flow.file.endswith(_OLD_SUFFIXES):
        return False
    member = _member(flow.sink.symbol)
    symbol = flow.sink.symbol
    if flow.sink.args and flow.sink.args[0] and symbol.startswith("npm:axios#"):
        return False  # the options; the address has its own entry
    if flow.sink.kind == PATH:
        wanted = member in _OLD_FS
    elif flow.sink.kind == SSRF:
        wanted = symbol == "global:fetch" or bool(re.match(r"(npm:axios|node:https?)#", symbol)) \
            and member in _OLD_VERBS
    else:
        wanted = flow.sink.kind == REDIRECT and member == "redirect"
    return wanted and any(
        c.get("args") and not _harmless(model, flow.file, flow.line, flow.sink.rule, c["args"][0])
        for c in _calls_at(model, flow))


# -- archive entries --------------------------------------------------------------

_ARCHIVES = {"adm-zip", "unzipper", "tar", "tar-stream", "yauzl", "unzip", "unzip-stream", "jszip", "decompress",
             "node-stream-zip", "yauzl-promise", "@zip.js/zip.js"}
_ENTRY_PROPS = {"entryName", "fileName"}  # names only an archive entry has
_ENTRY_OF = re.compile(r"(^|\.)(entry|header|zipEntry|file)\.(path|name)$", re.I)
_WRITES = {"createWriteStream", "writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync",
           "outputFile", "outputFileSync", "ensureDir", "ensureDirSync", "symlink", "symlinkSync"}


def _entry_name(scope: Scope, e, depth: int = 0) -> Optional[str]:
    """The text of the entry name that `e` is built from."""
    if not isinstance(e, dict) or depth > 4:
        return None
    if e.get("k") == "call" and render(e.get("callee")) in ("path.basename", "basename"):
        return None
    if e.get("k") == "member":
        text = render(e)
        if e.get("prop") in _ENTRY_PROPS or _ENTRY_OF.search(text):
            return text
    if e.get("k") == "name":
        init, _ = scope.binding(e.get("id"))
        return _entry_name(scope, init, depth + 1)
    for value in e.values():
        for child in value if isinstance(value, list) else [value]:
            got = _entry_name(scope, child, depth + 1) if isinstance(child, dict) else None
            if got:
                return got
    return None


def _checks_a_path(body) -> bool:
    return any(d.get("k") == "call" and render(d.get("callee")).rpartition(".")[2] in ("startsWith", "relative")
               or d.get("k") == "str" and d.get("v") == ".." for d in _walk(body))


def _zip_slip(model) -> list:
    """(file, line, entry name, checked) for entry names that are part of a path that is written."""
    out = []
    for rel in sorted(model.ir):
        f = model.ir[rel]
        if not any(i.spec in _ARCHIVES for i in f.imports):
            continue
        for fn in f.functions:
            for call in iter_calls(fn):
                callee = call.get("callee") or {}
                name = callee.get("prop") or callee.get("id")
                args = call.get("args") or []
                if name not in _WRITES or not args:
                    continue
                line = call.get("line", 0)
                scope = Scope(model, rel, line)
                used = args[:2 if "symlink" in name else 1]
                entry = next((x for x in (_entry_name(scope, a) for a in used) if x), None)
                if entry is not None:
                    known = _cache(model).setdefault("checks", {})
                    for g in scope.functions:
                        if g.id not in known:
                            known[g.id] = _checks_a_path(g.body)
                    checked = any(known[g.id] for g in scope.functions if g.id != f.top)
                    out.append((rel, line, entry, checked))
    return out


# -- the findings ------------------------------------------------------------------

def _describe(flow, certain: bool, doubts: list, others: int) -> str:
    file, line, read = flow.source
    what = "the redirect made from what the handler returns" if flow.sink.symbol.startswith("return:") \
        else _label(flow.sink.symbol)
    text = f"Request data reaches {what}. Source: {read} ({file}:{line})."
    if flow.steps:
        text += " Steps: " + " -> ".join(f"{step} ({f}:{n})" for f, n, step in flow.steps) + "."
    if not certain and doubts:
        text += " Not certain: " + "; ".join(doubts) + "."
    if others:
        text += f" Reached by {others} other traced value{'s' if others > 1 else ''} too."
    return text


def findings_of(model, routes: list, flows: list) -> list:
    """One finding for each rule and sink line from the flows that were traced; then, on lines with no
    such finding, at most one REVIEW for a value that was not traced."""
    spots: dict = {}
    untraced: dict = {}
    _cache(model)["work"] = 0
    spent = False

    def gap(rel, line, what):
        # one for each file
        noted = model.cache.setdefault("js_taint_gaps", {})
        if not any(r == rel and w == _SPENT + what for r, _, w in noted):
            noted[rel, line, _SPENT + what] = None

    for flow in flows:
        if flow.source is None:
            try:
                if not spent and _old_flow(model, flow):
                    untraced.setdefault((flow.file, flow.line), (flow.sink.rule, _label(flow.sink.symbol)))
            except _Spent:
                spent = True
            if spent:
                gap(flow.file, flow.line, "calls given a value that was not traced were not looked at")
            continue
        if _not_a_client(flow):
            continue
        try:
            verdict = None if spent else _judge(model, flow)
        except _Spent:
            spent = True
        if spent:
            gap(flow.file, flow.line, "what is done with request data at the calls after this was not read")
            verdict = Verdict(flow.sink.rule, _SEVERITY[flow.sink.rule], ("the call was not looked at",))
        if verdict is None:
            continue
        certain = bool(flow.certain) and not verdict.doubts
        doubts = list(dict.fromkeys([*flow.doubts, *verdict.doubts]))
        if not certain and not doubts:
            doubts = ["a step of the way could not be proven"]
        spots.setdefault((verdict.rule, flow.file, flow.line), []).append((certain, flow, verdict, doubts))

    out, taken = [], set()

    def add(rule, severity, title, text, file, line, source, confidence):
        route = _route_of(model, routes, source) or _route_of(model, routes, (file, line))
        out.append(js_finding(rule, severity, title, text, file, line, model=model, route=route,
                              api_surface=bool(route and route.meta.get("api_surface")), confidence=confidence))

    order = {"high": 0, "medium": 1, "low": 2}
    for (rule, file, line), found in sorted(spots.items()):
        certain, flow, verdict, doubts = min(
            found, key=lambda x: (not x[0], order[x[2].severity], len(x[3]), str(x[1].source)))
        others = len({f.source for _, f, _, _ in found} - {flow.source})
        taken.add((file, line))
        add(rule, verdict.severity, _TITLES[rule], _describe(flow, certain, doubts, others), file, line,
            flow.source[:2], None if certain else "REVIEW")

    try:
        for rule, what, file, line in _old_calls(model, routes):
            untraced.setdefault((file, line), (rule, what))
    except _Spent:
        for rel in sorted(model.ir):
            gap(rel, 1, "calls on objects that are not known were not all looked at")
    for (file, line), (rule, what) in sorted(untraced.items()):
        if (file, line) in taken or rule == "JS-PATH-001" and _BUILD_SCRIPT.search(file):
            continue
        add(rule, "low", _UNTRACED[rule],
            f"{what} is given a value that is not a constant, and where it comes from was not traced. "
            "Check that no request data can reach it.", file, line, None, "REVIEW")

    try:
        entries_written = _zip_slip(model)
    except _Spent:
        entries_written = []
        for rel in sorted(model.ir):
            gap(rel, 1, "archive entry names were not all looked at")
    for file, line, entry, checked in entries_written:
        if (file, line) in taken:
            continue
        why = "A check of the path is in this function; make sure it refuses every name that leaves the " \
              "target directory." if checked else "No check of the resulting path is in this function."
        add("JS-PATH-001", "medium" if checked else "high",
            "Zip slip: an archive entry name is part of a written path",
            f"`{posixpath.basename(entry)}` is the name stored in an archive and may hold `../`. {why} "
            "Whether the archive can come from a user is not known.", file, line, None, "REVIEW")
    return sorted(out, key=lambda f: (f.file, f.line, f.check_id))


def check(model, routes: list) -> list:
    from checks.jsengine import taint

    flows = taint.flows(model, routes, PLACE_SINKS, PLACE_SANITIZERS, PLACE_MODELS)
    return findings_of(model, routes, flows)
