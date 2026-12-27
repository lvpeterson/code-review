"""Resource consumption rules (spec "Resources").

  http_timeouts                        code rule            PY-RES-001
  regex_literals / lambda_regex        framework / Lambda   PY-RES-004 (constant pattern)
  pagination / lambda_pagination       framework / Lambda   PY-RES-003
  decompression / lambda_decompression framework / Lambda   PY-RES-005

The last three need to know which values the client sent, so they read `valueflow` per route
(or Lambda handler) and only look at REQUEST-marked values. A cap or bound counts only when it
covers that value on the path to the sink; what cannot be read is REVIEW.
"""
from __future__ import annotations

import ast
import re
from typing import Iterator, Optional

from checks.py import taint_tables as T
from checks.py import valueflow as vf
from checks.py.callgraph import _dotted, class_bases, find_method, resolve_call
from checks.py.config_model import django_settings, read_value
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import app_modules, call_sites, py_finding
from checks.py.rules_crypto import _FUNCS, _Out, _arg, _keywords, _kw, _lib, _splat, _tree, _values_of
from checks.py.rules_taint import caller_text, dedupe_routes, pick_route, with_callers
from checks.py.parse import quiet_parse

try:  # Python 3.11+
    from re import _constants as _sre
    from re import _parser as _sre_parser
except ImportError:  # pragma: no cover - 3.10
    import sre_constants as _sre
    import sre_parse as _sre_parser

# -- HTTP clients ---------------------------------------------------------------------------------

_SESSIONS = frozenset({"requests.Session", "requests.session", "requests.sessions.Session"})
_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


def _lib_of(ctor: str) -> str:
    return ctor.split(".", 1)[0]


class _Client:
    """One way a receiver can be an outbound HTTP client: its library, and either the constructor
    call or the project subclass."""

    def __init__(self, lib: str, module: str, call: Optional[ast.Call] = None, cls: Optional[Symbol] = None):
        self.lib, self.module, self.call, self.cls = lib, module, call, cls

    @property
    def key(self) -> int:
        return id(self.call) if self.call is not None else id(self.cls.node)


def _with_items(project: PyProject, module: str) -> dict:
    cache = project.__dict__.setdefault("_with_binds", {})
    hit = cache.get(module)
    if hit is None:
        hit = cache[module] = {}
        for n in _tree(project, module).nodes:
            if isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    d = _dotted(item.optional_vars) if item.optional_vars is not None else ""
                    if d:
                        hit.setdefault(d, []).append((n, item.context_expr))
    return hit


def _enclosing(project: PyProject, module: str, node, kind) -> Optional[ast.AST]:
    return next((p for p in _tree(project, module).up(node) if isinstance(p, kind)), None)


_PROPERTIES = frozenset({"property", "cached_property"})


def _class_layers(project: PyProject, module: str, cls: ast.ClassDef, attr: str) -> Iterator[list]:
    """(module, value) for what `self.attr` can hold: one non-empty list per class that assigns it
    (body, `self.attr =`, or a property's returns), `cls` first and then its project bases."""
    chain = [(module, cls)]
    for b in cls.bases:
        base = project.resolve(module, _dotted(b)) if _dotted(b) else None
        if base is not None and base.kind == "class":
            chain += [(s.module, s.node) for s in [base] + class_bases(project, base) if s.node is not cls]
    for index, (mod, node) in enumerate(chain):
        out: list = []
        for n in ast.walk(node):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                    if _dotted(t) in (f"self.{attr}", f"cls.{attr}") or (n in node.body and isinstance(t, ast.Name) and t.id == attr):
                        out.append((mod, n.value))
        for m in node.body:
            if isinstance(m, _FUNCS) and m.name == attr \
                    and any(_dotted(d).rsplit(".", 1)[-1] in _PROPERTIES for d in m.decorator_list):
                out += [(mod, r.value) for r in ast.walk(m) if isinstance(r, ast.Return) and r.value is not None]
        if index == 0:
            out += [(mod, item[1]) for item in _with_items(project, mod).get(f"self.{attr}", ())]
        if out:
            yield out


def _class_values(project: PyProject, module: str, cls: ast.ClassDef, attr: str) -> list:
    """(module, value) of the nearest class that assigns `self.attr`."""
    return next(_class_layers(project, module, cls, attr), [])


def _class_client(project: PyProject, sym: Symbol) -> Optional[_Client]:
    """A project class that subclasses an HTTP client."""
    for cls in [sym] + class_bases(project, sym):
        for b in cls.node.bases:
            q = project.qualify(cls.module, _dotted(b)) if _dotted(b) else ""
            if q in T.HTTP_CLIENT_CTORS:
                return _Client(_lib_of(q), sym.module, cls=sym)
    return None


def _uses_http(project: PyProject) -> bool:
    """Some module imports an HTTP client library; without one there is no client to find."""
    hit = project.__dict__.get("_uses_http")
    if hit is None:
        hit = project.__dict__["_uses_http"] = any(
            b.split(".", 1)[0] in ("requests", "httpx", "aiohttp", "urllib3")
            for m in project.iter_modules(include_tests=True)
            for b in list(project._bindings.get(m.name, {}).values()) + list(project._stars.get(m.name, ())))
    return hit


def clients_of(project: PyProject, module: str, node, depth: int = 0) -> list:
    """The HTTP clients `node` can be; empty when it is not known to be one."""
    if node is None or depth > 4 or not _uses_http(project):
        return []
    if isinstance(node, ast.Await):
        return clients_of(project, module, node.value, depth)
    if isinstance(node, (ast.BoolOp, ast.IfExp)):
        parts = node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse]
        return [c for p in parts for c in clients_of(project, module, p, depth + 1)]
    if isinstance(node, ast.Call):
        q = _lib(project, module, node.func)
        if q in T.HTTP_CLIENT_CTORS:
            return [_Client(_lib_of(q), module, node)]
        d = _dotted(node.func)
        sym = project.resolve(module, d) if d else None
        if sym is None and isinstance(node.func, ast.Attribute) and _dotted(node.func.value) == "self":
            cls = _enclosing(project, module, node, ast.ClassDef)
            own = project.symbols(module).get(cls.name) if cls is not None else None
            sym = find_method(project, own, node.func.attr) if own is not None else None
        if sym is None:
            return []
        if sym.kind == "class":
            found = _class_client(project, sym)
            return [found] if found is not None else []
        if sym.kind in ("function", "method"):
            return [c for r in ast.walk(sym.node) if isinstance(r, ast.Return) and r.value is not None
                    for c in clients_of(project, sym.module, r.value, depth + 1)]
        return []
    d = _dotted(node)
    if not d:
        return []
    if d == "self":
        cls = _enclosing(project, module, node, ast.ClassDef)
        sym = project.symbols(module).get(cls.name) if cls is not None else None
        found = _class_client(project, sym) if sym is not None and sym.kind == "class" else None
        return [found] if found is not None else []
    values: list = []
    scopes = [p for p in _tree(project, module).up(node) if isinstance(p, _FUNCS)]
    if d.startswith("self.") and d.count(".") == 1:
        cls = _enclosing(project, module, node, ast.ClassDef)
        # the nearest class whose value is a client: `self.s = None` below does not hide the base's
        for layer in _class_layers(project, module, cls, d[5:]) if cls is not None else ():
            found = [c for m, v in layer for c in clients_of(project, m, v, depth + 1)]
            if found:
                return found
    else:
        if isinstance(node, ast.Name):
            values = [v for v in _tree(project, module).bindings(node) if v is not None]
        for stmt, value in _with_items(project, module).get(d, ()):
            outer = _enclosing(project, module, stmt, _FUNCS)
            if outer is None or outer in scopes:
                values.append(value)
    if not values and isinstance(node, ast.Name):
        for fn in scopes:
            a = fn.args
            for p in a.posonlyargs + a.args + a.kwonlyargs:
                if p.arg == node.id and p.annotation is not None:
                    for n in ast.walk(p.annotation):
                        q = _lib(project, module, n)
                        if q in T.HTTP_CLIENT_CTORS:
                            return [_Client(_lib_of(q), module, cls=None, call=ast.Call(n, [], []))]
    out = [c for v in values for c in clients_of(project, module, v, depth + 1)]
    if not values:
        sym = project.resolve(module, d)
        if sym is not None and sym.kind == "assign" and getattr(sym.node, "value", None) is not None \
                and sym.node.value is not node:
            return clients_of(project, sym.module, sym.node.value, depth + 1)
    return out


# -- PY-RES-001 -----------------------------------------------------------------------------------

_REQUESTS_CALLS = frozenset({f"requests.{v}" for v in _VERBS | {"request"}}
                            | {f"requests.api.{v}" for v in _VERBS | {"request"}})
_URLOPEN = frozenset({"urllib.request.urlopen", "urllib3.request"})
_HTTPX_CALLS = frozenset({f"httpx.{v}" for v in _VERBS | {"request", "stream"}} | {"aiohttp.request"})
_TIMEOUT_TYPES = frozenset({"httpx.Timeout", "aiohttp.ClientTimeout", "urllib3.Timeout", "urllib3.util.Timeout",
                            "urllib3.util.timeout.Timeout"})


def _may_be_none(project: PyProject, module: str, node, depth: int = 0) -> bool:
    """Some value this unreadable expression can hold is None (or an unset variable)."""
    if node is None or depth > 3:
        return False
    if isinstance(node, ast.Constant):
        return node.value is None
    if isinstance(node, ast.IfExp):
        return any(_may_be_none(project, module, x, depth + 1) for x in (node.body, node.orelse))
    v = read_value(project, module, node)
    if v.state == "env":
        return v.optional
    if isinstance(node, ast.Call):
        inner = list(node.args) + [k.value for k in node.keywords]
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and len(node.args) == 1:
            return True
        return any(_may_be_none(project, module, x, depth + 1) for x in inner)
    if isinstance(node, ast.Name):
        for fn in _tree(project, module).up(node):
            if isinstance(fn, _FUNCS):
                a = fn.args
                pos = a.posonlyargs + a.args
                defaults = dict(zip([p.arg for p in pos][len(pos) - len(a.defaults):], a.defaults))
                defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
                if node.id in defaults:
                    d = defaults[node.id]
                    return isinstance(d, ast.Constant) and d.value is None
        return any(_may_be_none(project, module, x, depth + 1)
                   for x in _tree(project, module).bindings(node) if x is not None and x is not node)
    d = _dotted(node)
    if d.startswith("self.") and d.count(".") == 1:
        cls = _enclosing(project, module, node, ast.ClassDef)
        if cls is not None:
            return any(_may_be_none(project, m, x, depth + 1)
                       for m, x in _class_values(project, module, cls, d[5:]))
    return False


def _timeout_state(project: PyProject, module: str, node, depth: int = 0) -> str:
    """"set", "none" (no timeout) or "unsure" for a `timeout=` value."""
    if isinstance(node, ast.Constant):
        return "none" if node.value is None else "set"
    if isinstance(node, ast.Tuple):
        states = {_timeout_state(project, module, x, depth + 1) for x in node.elts}
        return "none" if "none" in states else "unsure" if "unsure" in states else "set"
    if isinstance(node, ast.Call):
        q = _lib(project, module, node.func)
        if q in _TIMEOUT_TYPES:
            given = list(node.args) + [k.value for k in node.keywords]
            states = {_timeout_state(project, module, x, depth + 1) for x in given}
            if q == "httpx.Timeout" and (node.args or any(k.arg == "timeout" for k in node.keywords)):
                first = node.args[0] if node.args else _kw(node, "timeout")
                if len(given) == 1:
                    return _timeout_state(project, module, first, depth + 1)
            if given and states == {"none"}:
                return "none"
            return "unsure" if "unsure" in states else "set"
    v = read_value(project, module, node)
    if v.state == "const":
        x = v.value
        if x is None or (isinstance(x, (tuple, list)) and None in x):
            return "none"
        return "set"
    if isinstance(node, ast.Name) and depth < 3:
        values = [x for x in _tree(project, module).bindings(node) if x is not None and x is not node]
        states = {_timeout_state(project, module, x, depth + 1) for x in values}
        if states == {"none"}:
            return "none"
        if states & {"none", "unsure"}:
            return "unsure"
    return "unsure" if _may_be_none(project, module, node) else "set"


def _mentions_timeout(node: ast.AST) -> bool:
    for n in ast.walk(node):
        name = (n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute)
                else n.arg if isinstance(n, (ast.arg, ast.keyword)) else
                n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None)
        if name and "timeout" in name.lower():
            return True
    return False


def _sets_timeout_by_class(project: PyProject, sym: Symbol) -> bool:
    return any(_mentions_timeout(c.node) for c in [sym] + class_bases(project, sym))


def _patched_sessions(project: PyProject) -> set:
    """Keys of the sessions that something else may give a timeout: a mounted adapter that sets
    one (or cannot be read), or a replaced `request` / `send`."""
    out: set = set()
    for site in call_sites(project):
        func = site.call.func
        if not (isinstance(func, ast.Attribute) and func.attr == "mount" and len(site.call.args) == 2):
            continue
        sessions = [c for c in clients_of(project, site.module, func.value) if c.lib == "requests"]
        if not sessions:
            continue
        sets = False
        for value in _values_of(project, site.module, site.call.args[1]):
            made = value.func if isinstance(value, ast.Call) else value
            q = _lib(project, site.module, made)
            if q == "requests.adapters.HTTPAdapter":
                continue
            sym = project.resolve(site.module, _dotted(made)) if _dotted(made) else None
            sets = sets or sym is None or sym.kind != "class" or _sets_timeout_by_class(project, sym)
        if sets:
            out |= {c.key for c in sessions}
    for mod in app_modules(project):
        for n in _tree(project, mod.name).nodes:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr in ("request", "send"):
                        out |= {c.key for c in clients_of(project, mod.name, t.value)}
    return out


def _timeout_finding(out: _Out, rel: str, line: int, review: bool) -> None:
    out.add("PY-RES-001", "low", "Outbound HTTP request without a timeout",
            "A slow or silent upstream holds the worker until the connection drops, which can exhaust "
            "the server. Pass timeout= (on the call or on the client).", rel, line, "REVIEW" if review else None)


def http_timeouts(project: PyProject) -> list:
    out = _Out()
    patched = _patched_sessions(project)
    default_socket = any(_lib(project, s.module, s.call.func) == "socket.setdefaulttimeout"
                         for s in call_sites(project))
    for site in call_sites(project):
        module, call = site.module, site.call
        func = call.func
        q = _lib(project, module, func)
        attr = func.attr if isinstance(func, ast.Attribute) else ""
        given = dict(_keywords(project, module, call))
        node = given.get("timeout")
        required = False       # the library has no default timeout
        review = False
        if q in _REQUESTS_CALLS:
            required = True
        elif q in _URLOPEN:
            required = True
            if node is None and q == "urllib.request.urlopen" and len(call.args) > 2 and not _splat(call):
                node = call.args[2]
            review = default_socket
        elif q in _HTTPX_CALLS or q in ("httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
                                        "aiohttp.client.ClientSession"):
            pass
        elif attr in _VERBS | {"request", "send", "urlopen", "stream", "ws_connect"}:
            found = clients_of(project, module, func.value)
            if not found:
                continue
            open_ones = []
            for c in found:
                if c.lib == "requests":
                    required = True
                    review = review or c.key in patched or (c.cls is not None and _sets_timeout_by_class(project, c.cls))
                elif c.lib == "urllib3":
                    ctor = c.call
                    if ctor is None or _kw(ctor, "timeout") is None:
                        open_ones.append(c)
                        required = True
                    elif _timeout_state(project, c.module, _kw(ctor, "timeout")) == "none":
                        _timeout_finding(out, project.module(c.module).pf.rel, ctor.lineno, False)
        else:  # `to_thread(requests.get, url)`, `partial(...)`: the call happens elsewhere
            handed = any(_lib(project, module, a) in _REQUESTS_CALLS | _URLOPEN for a in call.args
                         if isinstance(a, (ast.Name, ast.Attribute)))
            if handed and "timeout" not in given:
                _timeout_finding(out, project.module(module).pf.rel, call.lineno, True)
            continue
        rel = project.module(module).pf.rel
        if node is None:
            if required:
                _timeout_finding(out, rel, call.lineno, review or _splat(call))
            continue
        state = _timeout_state(project, module, node)
        if state == "none":
            _timeout_finding(out, rel, call.lineno, review)
        elif state == "unsure" or (required and any(k.arg is None for k in call.keywords)):
            _timeout_finding(out, rel, call.lineno, True)
    return out.list()


# -- request-marked sites ---------------------------------------------------------------------------


class _Unit:
    """One route or Lambda handler and its value flow."""

    def __init__(self, project: PyProject, flow, route=None, caller: str = "", api=None, framework: str = ""):
        self.project, self.flow, self.route, self.caller, self.api = project, flow, route, caller, api
        self.framework = framework

    def request(self, frame, node) -> bool:
        return node is not None and vf.REQUEST in vf.expr_marks(self.project, self.flow, frame, node)

    def frames(self) -> Iterator:
        for frame in self.flow.frames:
            if isinstance(frame.fn.node, _FUNCS):
                yield frame


def _units(project: PyProject, routes: list, framework: str) -> Iterator[_Unit]:
    for route in routes:
        flow = vf.route_flow(project, route, framework)
        yield _Unit(project, flow, route, caller_text(route), route.meta.get("api_surface"), framework)


def _lambda_units(project: PyProject, entry_points: list) -> Iterator[_Unit]:
    from checks.py.rules_object import _trigger
    for ep in entry_points:
        flow = vf.lambda_flow(project, ep)
        file = str(ep.file).replace("\\", "/")
        yield _Unit(project, flow, None, f"Lambda handler {ep.handler_name} ({file}:{ep.line})",
                    _trigger(project, ep) == "api", "lambda")


class _Hits:
    """One finding per (id, file, line) over every unit that reaches it."""

    def __init__(self, project: PyProject):
        self.project = project
        self.found: dict = {}

    def add(self, unit: _Unit, module: str, line: int, cid: str, sev: str, title: str, desc: str,
            review: bool) -> None:
        rel = self.project.module(module).pf.rel
        hit = self.found.setdefault((cid, rel, line), {"sev": sev, "title": title, "desc": desc, "review": review,
                                                       "routes": [], "callers": [], "api": []})
        hit["review"] = hit["review"] and review
        if unit.route is not None:
            hit["routes"].append(unit.route)
        hit["callers"].append(unit.caller)
        hit["api"].append(unit.api)

    def findings(self) -> list:
        out = []
        for (cid, rel, line), h in sorted(self.found.items()):
            routes = dedupe_routes(h["routes"])
            route = pick_route(routes)
            if route is not None:
                api = route.meta.get("api_surface")
            else:
                api = any(h["api"]) if h["api"] else None
            title = ("Review: " if h["review"] else "") + h["title"]
            out.append(py_finding(cid, h["sev"], title,
                                  with_callers(h["desc"], list(dict.fromkeys(h["callers"]))), rel, line,
                                  route=route, confidence="REVIEW" if h["review"] else None, api_surface=api))
        return out


# -- PY-RES-004: a constant pattern that backtracks ----------------------------------------------------

_MAX_PATTERN = 20000
_REPEATS = (_sre.MAX_REPEAT, _sre.MIN_REPEAT)
_POSSESSIVE = getattr(_sre, "POSSESSIVE_REPEAT", None)
_ATOMIC = getattr(_sre, "ATOMIC_GROUP", None)
_BIG = 10
_MAX_PAIRS = 200  # distinct variable parts compared across iterations
_BUDGET = 2_000_000
LOW = "low"  # `catastrophic`: bad only by the plain check, and only for a repeated alternation
_CHARS = (_sre.LITERAL, _sre.NOT_LITERAL, _sre.ANY, _sre.IN, _sre.RANGE, _sre.CATEGORY)

_CATEGORY = {
    "DIGIT": str.isdigit,
    "SPACE": str.isspace,
    "WORD": lambda c: c.isalnum() or c == "_",
    "LINEBREAK": lambda c: c == "\n",
}


class _Regex:
    """Ambiguity test on the parsed pattern; the pattern is never run."""

    def __init__(self, pattern: str, flags: int = 0):
        self.tree = _sre_parser.parse(pattern, flags)
        self.ignore = bool(self.tree.state.flags & re.IGNORECASE)
        self.sample = frozenset(range(128)) | frozenset(map(ord, pattern)) | {0xE9, 0x661, 0xA0}
        self.cache: dict = {}
        self.budget = _BUDGET
        self.linear = False  # set only while `picked` reads an alternation
        self.doubtful = 0  # alternations whose alternative is not picked by the first character

    def chars(self, op, arg) -> frozenset:
        """The sample characters one single-character token can match."""
        key = (op, str(arg))
        hit = self.cache.get(key)
        if hit is None:
            hit = self.cache[key] = self._chars(op, arg)
        return hit

    def _chars(self, op, arg) -> frozenset:
        if op is _sre.LITERAL:
            out = {arg}
        elif op is _sre.NOT_LITERAL:
            out = self.sample - {arg}
        elif op is _sre.ANY:
            return self.sample
        elif op is _sre.CATEGORY:
            name = str(arg).replace("CATEGORY_", "").replace("UNI_", "").replace("LOC_", "")
            negate = name.startswith("NOT_")
            test = _CATEGORY.get(name[4:] if negate else name)
            if test is None:
                return self.sample
            return frozenset(c for c in self.sample if test(chr(c)) != negate)
        elif op is _sre.RANGE:
            out = {c for c in self.sample if arg[0] <= c <= arg[1]}
        elif op is _sre.IN:
            negate = bool(arg) and arg[0][0] is _sre.NEGATE
            out = set()
            for o, a in arg[1 if negate else 0:]:
                out |= self.chars(o, a)
            return frozenset(self.sample - out if negate else out)
        else:
            return self.sample
        if self.ignore:
            out = set(out) | {ord(chr(c).swapcase()) for c in out if len(chr(c).swapcase()) == 1}
        return frozenset(out)

    def spend(self, amount: int = 1) -> None:
        self.budget -= amount
        if self.budget < 0:
            raise RecursionError

    def scan(self, seq, out: list) -> None:
        """One iteration of a repeat, in order: (True, chars) for a character every iteration must
        consume, (False, chars) for a part whose length can vary."""
        for op, arg in seq:
            self.spend()
            if op is _sre.SUBPATTERN:
                self.scan(arg[3], out)
            elif op in _REPEATS:
                low, high, sub = arg
                inner: list = []
                self.scan(sub, inner)
                every = frozenset().union(*(c for _m, c in inner))
                out.extend(x for x in inner if low >= 1 or not x[0])
                if high > low and high > 1 or (low == 0 and high == 1 and every):
                    out.append((False, every))
            elif op is _sre.BRANCH:
                self.branch(arg[1], out)
            elif op is _ATOMIC or (_POSSESSIVE is not None and op is _POSSESSIVE):
                inner = []
                self.scan(arg if op is _ATOMIC else arg[2], inner)
                out.extend(x for x in inner if x[0])  # it never gives characters back, so it adds no choice
            elif op in _CHARS:
                out.append((True, self.chars(op, arg)))
            elif op is _sre.GROUPREF:
                out.append((False, self.sample))

    def first(self, seq) -> Optional[frozenset]:
        """The characters `seq` must start with; None when it can start in a way not read here."""
        for op, arg in seq:
            self.spend()
            if op in (_sre.AT, _sre.ASSERT, _sre.ASSERT_NOT):
                continue
            if op in _CHARS:
                return self.chars(op, arg)
            if op is _sre.SUBPATTERN and not arg[1]:
                return self.first(arg[3])
            if op in _REPEATS and arg[0] >= 1:
                return self.first(arg[2])
            if op is _sre.BRANCH:
                parts = [self.first(b) for b in arg[1]]
                return None if None in parts else frozenset().union(*parts)
            return None
        return None

    def parse(self, alternatives) -> list:
        """Each alternative element by element, so that what ends a variable part can be seen."""
        parsed: list = []
        for b in alternatives:
            elements = list(b)
            while len(elements) == 1 and elements[0][0] is _sre.SUBPATTERN:
                elements = list(elements[0][1][3])
            items: list = []
            for element in elements:
                got: list = []
                self.scan([element], got)
                items.append(got)
            parsed.append(items)
        return parsed

    def picked(self, alternatives) -> Optional[frozenset]:
        """The starting characters of an alternation whose first character picks the alternative
        and whose variable parts all end inside it; None otherwise."""
        linear, self.linear = self.linear, True
        doubtful = self.doubtful
        parsed = self.parse(alternatives)
        starts = [self.first(b) for b in alternatives]
        self.linear = linear
        if doubtful == self.doubtful and None not in starts and _disjoint(starts):
            every_start = frozenset().union(*starts)
            if all(self.ends(items, every_start) for items in parsed):
                return every_start
        return None

    def alternation_only(self, seq) -> bool:
        """The whole body of a repeat is one such alternation, with nothing beside it."""
        elements = list(seq)
        while len(elements) == 1 and elements[0][0] is _sre.SUBPATTERN and not elements[0][1][1]:
            elements = list(elements[0][1][3])
        return len(elements) == 1 and elements[0][0] is _sre.BRANCH and self.picked(elements[0][1][1]) is not None

    def branch(self, alternatives, out: list) -> None:
        if self.linear:  # an alternation inside the one `picked` is reading
            start = self.picked(alternatives)
            if start is not None:
                out.append((True, start))
                return
            self.doubtful += 1
        branches = [[x for got in items for x in got] for items in self.parse(alternatives)]
        out.extend(x for b in branches for x in b if not x[0])
        every = frozenset().union(*(c for b in branches for _m, c in b))
        needed = [[c for m, c in b if m] for b in branches]
        variable = [any(not m for m, _c in b) for b in branches]
        lengths = {(len(n), v) for n, v in zip(needed, variable)}
        firsts = [n[0] for n in needed if n]
        if len(lengths) == 1 and all(needed) and _disjoint(firsts):
            out.append((True, frozenset().union(*firsts)))
        elif len(lengths) == 1 and all(len(n) == 1 for n in needed) and not any(variable):
            out.append((False, every))  # (.|\s): two ways to read one character
            out.append((True, every))
        else:
            out.append((False, every))

    def ends(self, items: list, starts: frozenset) -> bool:
        """No variable part of an alternative can run into the next iteration or into another
        variable part of the same alternative."""
        flat = [x for got in items for x in got]
        open_: set = set()  # variable parts that nothing mandatory has closed yet
        for mandatory, chars in flat:
            self.spend(len(open_) + 1)
            if mandatory:
                open_ = {v for v in open_ if v & chars}
            elif any(v & chars for v in open_):
                return False
            elif chars:
                open_.add(chars)
        after: set = set()  # the mandatory characters that follow in this alternative
        for mandatory, chars in reversed(flat):
            if mandatory:
                after.add(chars)
            elif chars & starts:
                self.spend(len(after))
                if not any(not (m & chars) for m in after):
                    return False
        return True

    def laid_out(self, seq) -> list:
        """One iteration with each alternative of an alternation in its place, parts in order:
        `branch` sums an alternation up and loses where its variable parts sit."""
        def flat(part):
            for op, arg in part:
                if op is _sre.SUBPATTERN:
                    yield from flat(arg[3])
                else:
                    yield op, arg

        elements = list(flat(seq))
        out: list = []
        for i, (op, arg) in enumerate(elements):
            if op is _sre.BRANCH:
                before: list = []
                after: list = []
                self.scan(elements[:i], before)
                self.scan(elements[i + 1:], after)
                for b in arg[1]:
                    items: list = []
                    self.scan(b, items)
                    self.spend(len(before) + len(after))
                    out.append(before + items + after)
        return out

    def flanked(self, *iterations) -> bool:
        """A variable part at the end of one iteration and one at the start of the next can share
        characters, with nothing mandatory between them that stops it: `(\\s*,\\s*)*`."""
        def sides(seq) -> set:
            found: set = set()
            seen: frozenset = frozenset()
            for mandatory, chars in seq:
                if mandatory:
                    if chars not in seen:
                        self.spend(len(seen))
                        seen = seen | {chars}
                elif chars:
                    found.add((chars, seen))
            return found

        lead = set().union(*(sides(items) for items in iterations))
        trail = set().union(*(sides(reversed(items)) for items in iterations))
        if len(lead) > _MAX_PAIRS or len(trail) > _MAX_PAIRS:
            raise RecursionError
        for end, after in trail:
            for start, before in lead:
                shared = end & start
                if shared:
                    self.spend(len(after) + len(before))
                    if all(m & shared for m in after) and all(m & shared for m in before):
                        return True
        return False

    def repeated(self, sub) -> bool:
        """One iteration of an unbounded repeat can be read in more than one way."""
        items: list = []
        self.scan(sub, items)
        mandatory = {c for m, c in items if m}
        for v in {c for m, c in items if not m}:
            self.spend(len(mandatory))
            if v and not any(not (m & v) for m in mandatory):
                return True
        if self.flanked(items):
            return True
        laid = self.laid_out(sub)
        return bool(laid) and self.flanked(*laid)

    def walk(self, seq, lenient: bool = False) -> bool:
        """`lenient` passes over a repeat of nothing but an alternation that `picked` accepts."""
        for op, arg in seq:
            if op in _REPEATS:
                low, high, sub = arg
                if high >= _BIG and not (lenient and self.alternation_only(sub)) and self.repeated(sub):
                    return True
                if self.walk(sub, lenient):
                    return True
            elif op is _sre.SUBPATTERN:
                if self.walk(arg[3], lenient):
                    return True
            elif op is _sre.BRANCH:
                if any(self.walk(b, lenient) for b in arg[1]):
                    return True
            elif op is _ATOMIC:
                if self.walk(arg, lenient):
                    return True
            elif _POSSESSIVE is not None and op is _POSSESSIVE:
                if self.walk(arg[2], lenient):
                    return True
            elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
                if self.walk(arg[1], lenient):
                    return True
        return False

    def redundant(self, seq, repeated: bool = False) -> bool:
        """Inside an unbounded repeat: two equal alternatives, or two unbounded repeats of the same
        class side by side. One string then has several readings, which `walk` does not see."""
        def flat(part):
            for op, arg in part:
                if op is _sre.SUBPATTERN:
                    yield from flat(arg[3])
                else:
                    yield op, arg

        before = None  # the class of the unbounded repeat just passed
        for op, arg in flat(seq):
            self.spend()
            unbounded = str(arg[2]) if op in _REPEATS and arg[1] >= _BIG else None
            if repeated and unbounded is not None and unbounded == before:
                return True
            before = unbounded
            if op in _REPEATS:
                if self.redundant(arg[2], repeated or unbounded is not None):
                    return True
            elif op is _sre.BRANCH:
                if repeated and len({str(list(b)) for b in arg[1]}) < len(arg[1]):
                    return True
                if any(self.redundant(b, repeated) for b in arg[1]):
                    return True
        return False

    def judge(self):
        """True, False, or LOW. The lenient walk only ever lowers a True; it never clears."""
        if not self.walk(self.tree):
            return LOW if self.redundant(self.tree) else False
        self.budget = _BUDGET
        try:
            return True if self.walk(self.tree, lenient=True) else LOW
        except (RecursionError, OverflowError):
            return True


def _disjoint(sets: list) -> bool:
    seen: set = set()
    for chars in sets:
        if not seen.isdisjoint(chars):
            return False
        seen |= chars
    return True


def catastrophic(pattern, flags: int = 0):
    """True when the pattern has a nested quantifier that can backtrack exponentially; LOW when the
    only ambiguity is a repeated alternation whose alternatives start differently, or a repeated
    group with duplicate alternatives or side-by-side repeats of one class; None when it
    cannot be judged (too large to analyse). Parsed only, never run."""
    if isinstance(pattern, bytes):
        pattern = pattern.decode("latin-1")
    if len(pattern) > _MAX_PATTERN:
        return None
    try:
        return _Regex(pattern, flags).judge()
    except re.error:
        return False
    except (RecursionError, OverflowError):
        return None


# re function -> position of the subject string
_RE_SUBJECT = {"match": 1, "search": 1, "fullmatch": 1, "findall": 1, "finditer": 1, "split": 1, "sub": 2, "subn": 2}


# re function -> position of its flags
_RE_FLAGS = {"match": 2, "search": 2, "fullmatch": 2, "findall": 2, "finditer": 2, "split": 3, "sub": 4, "subn": 4,
             "compile": 1}


def _flag_value(project: PyProject, module: str, node, depth: int = 0) -> Optional[int]:
    """The value of a `flags` expression, None when it cannot be read."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
        parts = [_flag_value(project, module, x, depth + 1) for x in (node.left, node.right)]
        return None if None in parts else parts[0] | parts[1]
    if isinstance(node, (ast.Name, ast.Attribute)):
        q = _lib(project, module, node)
        if q.startswith("re."):
            flag = getattr(re, q[3:].removeprefix("RegexFlag."), None)
            return int(flag) if isinstance(flag, re.RegexFlag) else None
    if isinstance(node, ast.Name) and depth < 3:
        values = [x for x in _tree(project, module).bindings(node) if x is not node]
        if values:
            found = {None if x is None else _flag_value(project, module, x, depth + 1) for x in values}
            return found.pop() if len(found) == 1 else None
    v = read_value(project, module, node)
    return v.value if v.state == "const" and type(v.value) is int else None


def _with_flags(project: PyProject, module: str, call: ast.Call, leaf: str) -> list:
    """(pattern, flags or None) for the constant pattern of an `re.<leaf>(...)` call."""
    v = read_value(project, module, _arg(call, 0, "pattern"))
    if v.state != "const" or not isinstance(v.value, (str, bytes)):
        return []
    node = _arg(call, _RE_FLAGS[leaf], "flags")
    if node is not None:
        flags = _flag_value(project, module, node)
    else:
        flags = None if any(k.arg is None for k in call.keywords) else 0
    return [(v.value, flags)]


def _judge(pattern, flags: Optional[int]):
    """`catastrophic`, where flags that cannot be read leave anything not already bad unjudged."""
    if flags is None:
        return True if catastrophic(pattern) is True else None
    return catastrophic(pattern, flags)


def _pattern_of(project: PyProject, module: str, node, depth: int = 0) -> list:
    """(pattern, flags) for the constant patterns a compiled-regex expression can hold."""
    if depth > 3:
        return []
    if isinstance(node, ast.Call) and _lib(project, module, node.func) == "re.compile":
        return _with_flags(project, module, node, "compile")
    if isinstance(node, ast.Name):
        values = [x for x in _tree(project, module).bindings(node) if x is not None and x is not node]
        if values:
            return [p for x in values for p in _pattern_of(project, module, x, depth + 1)]
    d = _dotted(node)
    if d.startswith("self.") and d.count(".") == 1:
        cls = _enclosing(project, module, node, ast.ClassDef)
        if cls is not None:
            return [p for m, x in _class_values(project, module, cls, d[5:])
                    for p in _pattern_of(project, m, x, depth + 1)]
    sym = project.resolve(module, d) if d else None
    if sym is not None and sym.kind == "assign" and getattr(sym.node, "value", None) is not None:
        return _pattern_of(project, sym.module, sym.node.value, depth + 1)
    return []


def _regex(project: PyProject, units) -> list:
    hits = _Hits(project)
    judged: dict = {}
    for unit in units:
        for frame in unit.frames():
            module = frame.fn.module
            for call in ast.walk(frame.fn.node):
                if not (isinstance(call, ast.Call) and isinstance(call.func, (ast.Attribute, ast.Name))):
                    continue
                q = _lib(project, module, call.func)
                leaf = q[3:] if q.startswith("re.") else ""
                if leaf in _RE_SUBJECT:
                    patterns = _with_flags(project, module, call, leaf)
                    subject = _arg(call, _RE_SUBJECT[leaf], "string")
                elif isinstance(call.func, ast.Attribute) and call.func.attr in _RE_SUBJECT:
                    patterns = _pattern_of(project, module, call.func.value)
                    subject = _arg(call, _RE_SUBJECT[call.func.attr] - 1, "string")
                else:
                    continue
                for p in patterns:
                    if p not in judged:
                        judged[p] = _judge(*p)
                verdicts = [judged[p] for p in patterns]
                if not any(v is not False for v in verdicts) or not unit.request(frame, subject):
                    continue
                low = True not in verdicts and None not in verdicts
                hits.add(unit, module, call.lineno, "PY-RES-004", "low" if low else "medium",
                         "Regular expression with nested quantifiers runs on request data",
                         "A nested quantifier can take exponential time on a crafted string and stall the "
                         "worker. Rewrite the pattern so each character can only match one way, use atomic "
                         "groups or possessive quantifiers, and limit the input length.",
                         True not in verdicts)
    return hits.findings()


def regex_literals(project: PyProject, routes: list, framework: str) -> list:
    return _regex(project, _units(project, routes, framework))


def lambda_regex(project: PyProject, entry_points: list) -> list:
    return _regex(project, _lambda_units(project, entry_points))


# -- PY-RES-003: pagination ---------------------------------------------------------------------------

CAPPED, UNSURE, OPEN = 0, 1, 2
_PASS = frozenset({"int", "float", "abs", "round", "str"})
_BOUNDED = frozenset({"len", "find", "rfind", "index", "rindex", "count", "bool", "ord"})
_REQUEST_ROOTS = frozenset({"request", "event"})
_UPPER = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
_PARAM_MARKERS = frozenset({"Query", "Path", "Body", "Form", "Header", "Cookie", "Field"})
_LIMIT = re.compile(r"(?i)\blimit\s+(?:(?P<pos>%s|\?)|:(?P<named>\w+)|%\((?P<fmt>\w+)\)s)"
                    r"|\blimit\s+(?:%s|\?|:\w+|\d+)\s*,\s*(?P<second>%s|\?)")


def _leaf(node) -> str:
    return _dotted(node).rsplit(".", 1)[-1]


def _strip_int(node):
    while isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _PASS and node.args:
        node = node.args[0]
    return node


class _Caps:
    """Whether a client-chosen number is capped where it is used."""

    def __init__(self, unit: _Unit):
        self.unit, self.project = unit, unit.project

    # -- constants and tests ----------------------------------------------------------------

    def limit_value(self, frame, node) -> bool:
        """A cap: a constant, or an upper-case setting."""
        if isinstance(node, ast.UnaryOp):
            node = node.operand
        v = read_value(self.project, frame.fn.module, node)
        if v.state in ("const", "env") and v.value is not None:
            return True
        return bool(_UPPER.match(_leaf(node))) and not self.unit.request(frame, node)

    def above(self, frame, test, key: str) -> bool:
        """`test` is true whenever `key` is too large."""
        if isinstance(test, ast.BoolOp):
            return isinstance(test.op, ast.Or) and any(self.above(frame, v, key) for v in test.values)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.below(frame, test.operand, key)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, op, right = _strip_int(test.left), test.ops[0], _strip_int(test.comparators[0])
            if ast.unparse(left) == key:
                if isinstance(op, (ast.Gt, ast.GtE)):
                    return self.limit_value(frame, right)
                return isinstance(op, ast.NotIn)
            if ast.unparse(right) == key and isinstance(op, (ast.Lt, ast.LtE)):
                return self.limit_value(frame, left)
        return False

    def below(self, frame, test, key: str) -> bool:
        """`test` is true only when `key` is small enough."""
        if isinstance(test, ast.BoolOp):
            parts = [self.below(frame, v, key) for v in test.values]
            return any(parts) if isinstance(test.op, ast.And) else all(parts)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.above(frame, test.operand, key)
        if not isinstance(test, ast.Compare):
            return False
        items = [_strip_int(x) for x in [test.left] + test.comparators]
        for left, op, right in zip(items, test.ops, items[1:]):
            if ast.unparse(left) == key:
                if isinstance(op, (ast.Lt, ast.LtE, ast.Eq)) and self.limit_value(frame, right):
                    return True
                if isinstance(op, ast.In):
                    return True
            if ast.unparse(right) == key and isinstance(op, (ast.Gt, ast.GtE, ast.Eq)) \
                    and self.limit_value(frame, left):
                return True
        return False

    def guarded(self, frame, at, key: str, after: int) -> bool:
        """A check on `key`, made after line `after` on every path to `at`, rules out large values."""
        from checks.py.rules_object import _shape
        shape = _shape(self.project, frame.fn.node)
        node = shape.statement(at) or at
        chain = [node] + [p for p in shape.up(node)]
        for child, parent in zip(chain, chain[1:]):
            if isinstance(parent, (ast.If, ast.While)) and parent.lineno > after:
                if child in parent.body and self.below(frame, parent.test, key):
                    return True
                if child in parent.orelse and isinstance(parent, ast.If) and self.above(frame, parent.test, key):
                    return True
        for child in chain:
            block, i = shape.block.get(id(child), ([], 0))
            for st in block[:i]:
                if not isinstance(st, ast.If) or st.lineno <= after:
                    continue
                if self.above(frame, st.test, key) and (_leaves(st.body) or self.clamps(frame, st.body, key)):
                    return True
                if self.below(frame, st.test, key) and st.orelse \
                        and (_leaves(st.orelse) or self.clamps(frame, st.orelse, key)):
                    return True
        return False

    def clamps(self, frame, body: list, key: str) -> bool:
        for st in body:
            if isinstance(st, ast.Assign) and any(ast.unparse(t) == key for t in st.targets):
                v = st.value
                if self.limit_value(frame, v):
                    return True
                if isinstance(v, ast.Call) and _leaf(v.func) == "min" \
                        and any(self.limit_value(frame, a) for a in v.args):
                    return True
        return False

    # -- the value --------------------------------------------------------------------------

    def state(self, frame, node, at, depth: int = 0) -> int:
        if node is None or isinstance(node, ast.Constant) or not self.unit.request(frame, node):
            return CAPPED
        if depth > 12:
            return UNSURE

        def of(x, where=at):
            return self.state(frame, x, where, depth + 1)

        if isinstance(node, (ast.Await, ast.NamedExpr)):
            return of(node.value)
        if isinstance(node, ast.UnaryOp):
            return of(node.operand)
        if isinstance(node, ast.Compare):
            return CAPPED
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod) and self.limit_value(frame, node.right):
                return CAPPED
            return max(of(node.left), of(node.right))
        if isinstance(node, ast.BoolOp):
            return max(of(v) for v in node.values)
        if isinstance(node, ast.IfExp):
            out = CAPPED
            for branch, test in ((node.body, self.below), (node.orelse, self.above)):
                if not test(frame, node.test, ast.unparse(_strip_int(branch))):
                    out = max(out, of(branch))
            return out
        if isinstance(node, ast.Call):
            return self.call_state(frame, node, at, depth)
        if isinstance(node, ast.Name):
            return self.name_state(frame, node.id, at, depth)
        if isinstance(node, ast.Attribute):
            key = ast.unparse(node)
            if self.guarded(frame, at, key, 0) or self.model_capped(frame, node):
                return CAPPED
            if _dotted(node).split(".", 1)[0] in _REQUEST_ROOTS or _dotted(node).startswith("self.request"):
                return OPEN
            base = of(node.value)
            return UNSURE if base == CAPPED else base
        if isinstance(node, ast.Subscript):
            if self.guarded(frame, at, ast.unparse(node), 0):
                return CAPPED
            base = of(node.value)
            return UNSURE if base == CAPPED else base
        return UNSURE

    def call_state(self, frame, node: ast.Call, at, depth: int) -> int:
        def of(x):
            return self.state(frame, x, at, depth + 1)

        func = node.func
        leaf = _leaf(func) or (func.attr if isinstance(func, ast.Attribute) else "")
        if leaf == "min" and isinstance(func, ast.Name):
            if any(self.limit_value(frame, a) for a in node.args):
                return CAPPED
            states = [of(a) for a in node.args]
            if len(node.args) == 1:
                return states[0]
            if all(self.unit.request(frame, a) for a in node.args):
                return CAPPED if all(s == CAPPED for s in states) else max(states)
            return UNSURE  # min with a value that is not a known constant
        if leaf == "max" and isinstance(func, ast.Name):
            return max((of(a) for a in node.args), default=CAPPED)
        if leaf in _BOUNDED:
            return CAPPED
        if leaf in _PASS and isinstance(func, ast.Name):
            return of(node.args[0]) if node.args else CAPPED
        dotted = _dotted(func)
        if dotted.split(".", 1)[0] in _REQUEST_ROOTS or dotted.startswith("self.request"):
            return OPEN
        for child in self.unit.flow.frames:
            if child.call is node and child.caller is frame and isinstance(child.fn.node, _FUNCS):
                returns = [r for r in ast.walk(child.fn.node) if isinstance(r, ast.Return) and r.value is not None]
                return max((self.state(child, r.value, r, depth + 1) for r in returns), default=UNSURE)
        if isinstance(func, ast.Attribute) and func.attr in ("get", "pop", "getlist", "strip"):
            base = of(func.value)
            return UNSURE if base == CAPPED else base
        return UNSURE

    def name_state(self, frame, name: str, at, depth: int) -> int:
        from checks.py.rules_object import _bindings_of, _shape
        shape = _shape(self.project, frame.fn.node)
        here = shape.statement(at) or at
        above = {id(p) for p in shape.up(here)}
        bound = sorted(((st, v) for st, v in _bindings_of(shape, name) if st.lineno < here.lineno),
                       key=lambda x: x[0].lineno)
        reaching: list = []
        dominated = False
        for st, value in reversed(bound):
            reaching.append((st, value))
            if id(shape.parent.get(id(st))) in above and not isinstance(st, ast.AugAssign):
                dominated = True
                break
        last = max((st.lineno for st, v in reaching
                    if v is None or not (isinstance(v, ast.Constant) or self.limit_value(frame, v))), default=0)
        if self.guarded(frame, at, name, last):
            return CAPPED
        out = CAPPED
        for st, value in reaching:
            if value is None:
                value = getattr(st, "value", None)
                if value is None:
                    out = max(out, UNSURE)
                    continue
            out = max(out, self.state(frame, value, st, depth + 1))
        if not dominated:
            out = max(out, self.entry_state(frame, name, at, depth, bool(reaching)))
        return out

    def entry_state(self, frame, name: str, at, depth: int, rebound: bool) -> int:
        """The value `name` has on entry: a parameter, or something bound in another way."""
        fn = frame.fn.node
        a = fn.args
        params = a.posonlyargs + a.args + a.kwonlyargs
        param = next((p for p in params if p.arg == name), None)
        if param is None:
            for n in ast.walk(fn):
                if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)) \
                        and any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(n.target)):
                    return self.state(frame, n.iter, at, depth + 1) and UNSURE
            return CAPPED if rebound else UNSURE
        default = self.default_of(fn, name)
        if self.annotation_capped(frame.fn.module, param.annotation, default):
            return CAPPED
        if isinstance(default, ast.Call) and _leaf(default.func) in ("Depends", "Security") \
                or "Depends" in (ast.unparse(param.annotation) if param.annotation is not None else ""):
            return UNSURE
        if frame.caller is None or frame.call is None:
            return OPEN
        call = frame.call
        pos = [p.arg for p in a.posonlyargs + a.args]
        if pos and pos[0] in ("self", "cls"):
            pos = pos[1:]
        arg = next((k.value for k in call.keywords if k.arg == name), None)
        if arg is None and name in pos and len(call.args) > pos.index(name) \
                and not any(isinstance(x, ast.Starred) for x in call.args):
            arg = call.args[pos.index(name)]
        if arg is None:
            if default is not None and not any(k.arg is None for k in call.keywords) \
                    and not any(isinstance(x, ast.Starred) for x in call.args):
                return CAPPED
            return UNSURE
        return self.state(frame.caller, arg, call, depth + 1)

    @staticmethod
    def default_of(fn, name: str):
        a = fn.args
        pos = a.posonlyargs + a.args
        for p, d in zip(pos[len(pos) - len(a.defaults):], a.defaults):
            if p.arg == name:
                return d
        return next((d for p, d in zip(a.kwonlyargs, a.kw_defaults) if p.arg == name), None)

    def annotation_capped(self, module: str, ann, default, depth: int = 0) -> bool:
        """`Query(le=)`, `Annotated[..]`, `conint(le=)`, `Literal[..]` or an Enum."""
        if isinstance(default, ast.Call) and _leaf(default.func) in _PARAM_MARKERS | {"conint", "confloat"}:
            if self.has_upper(default):
                return True
        if ann is None or depth > 4:
            return False
        if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
            try:
                ann = quiet_parse(ann.value, mode="eval").body
            except SyntaxError:
                return False
        if isinstance(ann, ast.Call):
            return _leaf(ann.func) in ("conint", "confloat") and self.has_upper(ann)
        if isinstance(ann, ast.BinOp):
            sides = [x for x in (ann.left, ann.right) if not (isinstance(x, ast.Constant) and x.value is None)]
            return all(self.annotation_capped(module, x, None, depth + 1) for x in sides)
        if isinstance(ann, ast.Subscript):
            base = _leaf(ann.value)
            parts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
            if base == "Literal":
                return True
            if base == "Optional":
                return self.annotation_capped(module, parts[0], None, depth + 1)
            if base == "Annotated":
                return (any(isinstance(p, ast.Call) and self.has_upper(p) for p in parts[1:])
                        or self.annotation_capped(module, parts[0], None, depth + 1))
            return False
        sym = self.project.resolve(module, _dotted(ann)) if _dotted(ann) else None
        if sym is None:
            return False
        if sym.kind == "class":
            return any(_leaf(b).endswith(("Enum", "Choices")) for c in [sym] + class_bases(self.project, sym)
                       for b in c.node.bases)
        if sym.kind == "assign" and getattr(sym.node, "value", None) is not None:
            return self.annotation_capped(sym.module, sym.node.value, None, depth + 1)
        return False

    @staticmethod
    def has_upper(call: ast.Call) -> bool:
        return any(k.arg in ("le", "lt") and not (isinstance(k.value, ast.Constant) and k.value.value is None)
                   for k in call.keywords)

    def model_capped(self, frame, node: ast.Attribute) -> bool:
        """`params.limit` where `params` is annotated with a model that bounds the field."""
        if not isinstance(node.value, ast.Name):
            return False
        a = frame.fn.node.args
        param = next((p for p in a.posonlyargs + a.args + a.kwonlyargs if p.arg == node.value.id), None)
        if param is None or param.annotation is None:
            return False
        ann = param.annotation
        if isinstance(ann, ast.Subscript) and _leaf(ann.value) == "Annotated" and isinstance(ann.slice, ast.Tuple):
            ann = ann.slice.elts[0]
        cls = self.project.resolve(frame.fn.module, _dotted(ann)) if _dotted(ann) else None
        if cls is None or cls.kind != "class":
            return False
        for c in [cls] + class_bases(self.project, cls):
            for st in c.node.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == node.attr:
                    return self.annotation_capped(c.module, st.annotation, st.value)
        return False


def _leaves(body: list) -> bool:
    """The block does not fall through to what follows."""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    return isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) \
        and _leaf(last.value.func) in ("abort", "exit", "_exit")


def _slice_width(project: PyProject, frame, node: ast.Slice):
    """The part of `lower:upper` that sets how many items come back."""
    upper, lower = node.upper, node.lower
    if lower is None:
        return upper

    def follow(x):
        if isinstance(x, ast.Name):
            values = [v for v in _tree(project, frame.fn.module).bindings(x) if v is not None]
            if len(values) == 1:
                return values[0]
        return x

    low = ast.dump(lower)
    full = follow(upper)
    if isinstance(full, ast.BinOp) and isinstance(full.op, ast.Add):
        if ast.dump(full.left) == low:
            return full.right
        if ast.dump(full.right) == low:
            return full.left
    low_full = follow(lower)
    if isinstance(full, ast.BinOp) and isinstance(full.op, ast.Mult) and isinstance(low_full, ast.BinOp) \
            and isinstance(low_full.op, ast.Mult):
        for page, size in ((full.left, full.right), (full.right, full.left)):
            for below, other in ((low_full.left, low_full.right), (low_full.right, low_full.left)):
                if isinstance(below, ast.BinOp) and isinstance(below.op, ast.Sub) \
                        and ast.dump(below.left) == ast.dump(page) and ast.dump(other) == ast.dump(size):
                    return size
    return upper


def _sql_limit(project: PyProject, module: str, call: ast.Call) -> list:
    """(value node, unsure) for the parameters bound to a LIMIT placeholder."""
    if not (isinstance(call.func, ast.Attribute) and call.func.attr in ("execute", "raw", "text", "exec_driver_sql")) \
            or not call.args:
        return []
    query = call.args[0]
    if isinstance(query, ast.Call) and query.args and _leaf(query.func) == "text":
        query = query.args[0]
    if isinstance(query, ast.JoinedStr):
        out, before = [], ""
        for part in query.values:
            if isinstance(part, ast.Constant):
                before += str(part.value)
            elif re.search(r"(?i)\blimit\s+$", before):
                out.append((part.value, False))
        return out
    v = read_value(project, module, query)
    if v.state != "const" or not isinstance(v.value, str):
        return []
    m = _LIMIT.search(v.value)
    if m is None:
        return []
    params = call.args[1] if len(call.args) > 1 else (_kw(call, "params") or _kw(call, "vars"))
    if params is None:
        return []
    name = m.group("named") or m.group("fmt")
    if name and isinstance(params, ast.Dict):
        return [(value, False) for k, value in zip(params.keys, params.values)
                if isinstance(k, ast.Constant) and k.value == name]
    if not name and isinstance(params, (ast.Tuple, ast.List)):
        group = "pos" if m.group("pos") else "second"
        index = len(re.findall(r"%s|\?", v.value[:m.start(group)]))
        return [(params.elts[index], False)] if index < len(params.elts) else []
    return [(params, True)]


def _page_sizes(project: PyProject, frame, node) -> Iterator[tuple]:
    """(value, unsure) for every number of items `node` asks for."""
    module = frame.fn.module
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        if node.slice.upper is not None:
            yield _slice_width(project, frame, node.slice), False
        return
    if not isinstance(node, ast.Call):
        return
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    cap = _kw(node, "max_per_page")
    capped = cap is not None and not (isinstance(cap, ast.Constant) and cap.value is None)
    if attr == "limit" and len(node.args) == 1:
        yield node.args[0], False
    if not capped:
        for k in node.keywords:
            if k.arg in ("per_page", "page_size", "limit"):
                yield k.value, False
        if attr == "paginate" and len(node.args) > 1:
            yield node.args[1], False
    if _leaf(node.func) == "Paginator" and len(node.args) > 1:
        yield node.args[1], False
    yield from _sql_limit(project, module, node)


def _request_pagination(project: PyProject, units, hits: _Hits) -> None:
    for unit in units:
        caps = _Caps(unit)
        for frame in unit.frames():
            for node in ast.walk(frame.fn.node):
                if not isinstance(node, (ast.Call, ast.Subscript)):
                    continue
                for value, unsure in _page_sizes(project, frame, node):
                    if not unit.request(frame, value):
                        continue
                    state = caps.state(frame, value, node)
                    if state == CAPPED:
                        continue
                    hits.add(unit, frame.fn.module, node.lineno, "PY-RES-003", "medium",
                             "Client-chosen page size has no upper limit",
                             "A client can ask for any number of rows or items in one request. Cap the value "
                             "(min(x, MAX), a check that rejects larger values, or le= on the parameter).",
                             unsure or state == UNSURE)


# DRF list views and paginators

_LIST_BASES = frozenset({"ListAPIView", "ListCreateAPIView", "ModelViewSet", "ReadOnlyModelViewSet",
                         "ListModelMixin"})
_PAGINATORS = {"PageNumberPagination": "page", "LimitOffsetPagination": "offset", "CursorPagination": "cursor"}


def _chain(project: PyProject, cls: Symbol) -> list:
    return [cls] + class_bases(project, cls)


def _class_value(project: PyProject, cls: Symbol, name: str) -> Optional[tuple]:
    """(owner, value) of the first class attribute `name` along the project bases."""
    for c in _chain(project, cls):
        for st in c.node.body:
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                if any(isinstance(t, ast.Name) and t.id == name for t in targets):
                    return c, st.value
    return None


def _base_leaves(project: PyProject, cls: Symbol) -> set:
    return {_leaf(b) for c in _chain(project, cls) for b in c.node.bases}


def _is_none(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _sizes_pages(project: PyProject, pager: Optional[Symbol], kind: str, page_size: bool) -> bool:
    """The paginator returns pages: it has a size of its own or takes PAGE_SIZE."""
    if page_size or kind == "":
        return True
    if pager is None:
        return False
    got = _class_value(project, pager, "default_limit" if kind == "offset" else "page_size")
    return got is not None and not _is_none(got[1])


def _pager(project: PyProject, module: str, node) -> tuple:
    """(project class or None, "page" | "offset" | "cursor" | "" when unknown)."""
    name = _dotted(node)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        name = node.value
    if not name:
        return None, ""
    sym = project.resolve(module, name)
    if sym is None and "." in name:
        owner, _, leaf = name.rpartition(".")
        mod = project.module(owner)
        sym = project.symbols(mod.name).get(leaf) if mod is not None else None
    if sym is not None and sym.kind == "class":
        leaves = _base_leaves(project, sym)
        return sym, next((v for k, v in _PAGINATORS.items() if k in leaves), "")
    q = project.qualify(module, name)
    if q.startswith("rest_framework."):
        return None, _PAGINATORS.get(q.rsplit(".", 1)[-1], "")
    return None, ""


def _drf_settings(project: PyProject) -> tuple:
    """(default pagination class node or None, its module, PAGE_SIZE is set, settings were readable)."""
    views = django_settings(project)
    pager, module, size, readable = None, "", False, bool(views)
    for view in views:
        v = view.get("REST_FRAMEWORK")
        readable = readable and view.complete
        value = v.value if v.state == "const" else v.full
        if v.state == "absent":
            continue
        if not isinstance(value, dict):
            readable = False
            continue
        default = value.get("DEFAULT_PAGINATION_CLASS")
        if isinstance(default, str):
            pager, module = ast.Constant(default), view.module
        elif default is not None:
            readable = False
        page_size = value.get("PAGE_SIZE")
        if page_size is not None:
            size = True
    return pager, module, size, readable


def _drf(project: PyProject, routes: list, hits: _Hits) -> None:
    default, default_module, page_size, readable = _drf_settings(project)
    seen: set = set()
    for route in routes:
        sym = _view_class(project, route)
        kind = str(route.meta.get("view_kind", ""))
        if sym is None or (kind and kind != "list" and kind != "view" and not kind.startswith("action:list")):
            continue
        leaves = _base_leaves(project, sym)
        if not leaves & _LIST_BASES:
            continue
        if kind == "view" and leaves & {"ModelViewSet", "ReadOnlyModelViewSet"}:
            continue
        unit = _Unit(project, None, route, caller_text(route), route.meta.get("api_surface"))
        own = _class_value(project, sym, "pagination_class")
        paged, review, pager, style = True, False, None, ""
        if own is not None:
            if _is_none(own[1]):
                paged = False
            else:
                pager, style = _pager(project, own[0].module, own[1])
                paged = _sizes_pages(project, pager, style, page_size)
                review = not paged and not readable
        else:
            if default is not None:
                pager, style = _pager(project, default_module, default)
                paged = _sizes_pages(project, pager, style, page_size)
            else:
                paged = False
            review = not paged and not readable
        listing = next((m for c in _chain(project, sym) for m in c.node.body
                        if isinstance(m, _FUNCS) and m.name == "list"), None)
        if paged and listing is not None and not any(
                isinstance(n, (ast.Name, ast.Attribute)) and _leaf(n) in ("paginate_queryset", "super")
                or isinstance(n, ast.Call) and _leaf(n.func) == "super" for n in ast.walk(listing)):
            paged, review = False, True
        # DRF's own LimitOffsetPagination has no max_limit: `?limit=` asks for any number of rows
        builtin = pager is None and style == "offset"
        if builtin:
            module, line = sym.module, sym.node.lineno
            if own is None:  # the global default: one finding, where it is set
                at = next((n.lineno for n in _tree(project, default_module).nodes
                           if isinstance(n, ast.Constant) and n.value == default.value), None)
                module, line = (default_module, at) if at else (module, line)
            if own is not None or "drf-default" not in seen:
                if own is None:
                    seen.add("drf-default")
                hits.add(unit, module, line, "PY-RES-003", "medium", "Paginator lets the client choose any page size",
                         "rest_framework.pagination.LimitOffsetPagination has no max_limit, so the client sets the "
                         "page size. Subclass it and set max_limit.", False)
        if not paged:
            hits.add(unit, sym.module, sym.node.lineno, "PY-RES-003", "low", "List view returns every row",
                     "The view has no pagination class, or no page size, so one request returns the whole "
                     "table. Set DEFAULT_PAGINATION_CLASS with PAGE_SIZE, or a pagination_class with a size.",
                     review)
        if pager is not None and (pager.module, pager.qualname) not in seen:
            seen.add((pager.module, pager.qualname))
            _unbounded_pager(project, pager, unit, hits)


def _unbounded_pager(project: PyProject, pager: Symbol, unit: _Unit, hits: _Hits) -> None:
    leaves = _base_leaves(project, pager)
    if "LimitOffsetPagination" in leaves:
        cap = "max_limit"
    else:
        got = _class_value(project, pager, "page_size_query_param")
        if got is None or _is_none(got[1]):
            return
        cap = "max_page_size"
    got = _class_value(project, pager, cap)
    if got is not None and not _is_none(got[1]):
        return
    hits.add(unit, pager.module, pager.node.lineno, "PY-RES-003", "medium",
             "Paginator lets the client choose any page size",
             f"The client sets the page size and the paginator has no {cap}. Set {cap}.", False)


def _view_class(project: PyProject, route) -> Optional[Symbol]:
    from checks.py import entry as pyentry
    sym = pyentry.handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = pyentry._unalias(project, sym)
    if sym is None:
        return None
    if sym.kind == "method":
        sym = project.symbols(sym.module).get(sym.qualname.rpartition(".")[0])
    return sym if sym is not None and sym.kind == "class" else None


def pagination(project: PyProject, routes: list, framework: str) -> list:
    hits = _Hits(project)
    _request_pagination(project, _units(project, routes, framework), hits)
    if framework == "django":
        _drf(project, routes, hits)
    return hits.findings()


def lambda_pagination(project: PyProject, entry_points: list) -> list:
    hits = _Hits(project)
    _request_pagination(project, _lambda_units(project, entry_points), hits)
    return hits.findings()


# -- PY-RES-005: decompression ------------------------------------------------------------------------

_ONE_SHOT = frozenset({"gzip.decompress", "zlib.decompress", "bz2.decompress", "lzma.decompress"})
_DECOMPRESSORS = frozenset({"zlib.decompressobj", "bz2.BZ2Decompressor", "lzma.LZMADecompressor"})
_ARCHIVES = {  # constructor -> (names of the source argument, kind)
    "zipfile.ZipFile": (("file",), "zip"),
    "tarfile.open": (("fileobj", "name"), "tar"),
    "tarfile.TarFile": (("fileobj", "name"), "tar"),
    "gzip.GzipFile": (("fileobj", "filename"), "stream"),
    "gzip.open": (("filename",), "stream"),
    "bz2.BZ2File": (("filename",), "stream"),
    "bz2.open": (("filename",), "stream"),
    "lzma.LZMAFile": (("filename",), "stream"),
    "lzma.open": (("filename",), "stream"),
}
_WHOLE_READERS = frozenset({"shutil.copyfileobj", "json.load", "yaml.load", "yaml.safe_load", "pickle.load"})
_SIZE_ATTRS = frozenset({"file_size", "size"})


def _source(project: PyProject, module: str, call: ast.Call):
    """The node holding the compressed data of an archive constructor opened for reading."""
    q = _lib(project, module, call.func)
    names, kind = _ARCHIVES[q]
    mode = _arg(call, 1, "mode")
    if mode is not None and isinstance(mode, ast.Constant) and isinstance(mode.value, str) \
            and set(mode.value) & set("wax"):
        return None, kind
    for name in names:
        value = _kw(call, name)
        if value is not None:
            return value, kind
    return (call.args[0] if call.args else None), kind


def _unbounded_read(call: ast.Call) -> bool:
    if not call.args and not call.keywords:
        return True
    n = call.args[0] if call.args else call.keywords[0].value
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
        return True
    return isinstance(n, ast.Constant) and (n.value is None or n.value == -1)


def _names_in(fn, node, depth: int = 0, seen=None) -> tuple:
    """Names and attributes `node` depends on, through the local bindings."""
    seen = set() if seen is None else seen
    names: set = set()
    attrs: set = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            attrs.add(n.attr)
        if isinstance(n, ast.Name) and n.id not in seen:
            seen.add(n.id)
            names.add(n.id)
            if depth > 4:
                continue
            for st in ast.walk(fn):
                values = []
                if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and st.value is not None:
                    targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                    if any(isinstance(t, ast.Name) and t.id == n.id for t in targets):
                        values.append(st.value)
                elif isinstance(st, (ast.For, ast.AsyncFor, ast.comprehension)) \
                        and any(isinstance(t, ast.Name) and t.id == n.id for t in ast.walk(st.target)):
                    values.append(st.iter)
                for v in values:
                    more_names, more_attrs = _names_in(fn, v, depth + 1, seen)
                    names |= more_names
                    attrs |= more_attrs
    return names, attrs


def _size_check(project: PyProject, frame, at, archive: str) -> str:
    """"total" when a denying check on the archive's total size precedes `at`, "entry" when only
    each entry is checked, else ""."""
    from checks.py.rules_object import _shape
    fn = frame.fn.node
    shape = _shape(project, fn)
    here = shape.statement(at) or at
    out = ""
    preceding: list = []
    for node in [here] + list(shape.up(here)):
        block, i = shape.block.get(id(node), ([], 0))
        preceding.extend(block[:i])
    todo = [(st, False) for st in preceding]
    while todo:
        st, in_loop = todo.pop()
        if isinstance(st, (ast.For, ast.AsyncFor)):
            todo.extend((s, True) for s in st.body)
            continue
        if not isinstance(st, ast.If) or not _leaves(st.body):
            continue
        for test in ast.walk(st.test):
            if not (isinstance(test, ast.Compare) and isinstance(test.ops[0], (ast.Gt, ast.GtE, ast.Lt, ast.LtE))):
                continue
            subject = test.left if isinstance(test.ops[0], (ast.Gt, ast.GtE)) else test.comparators[0]
            names, attrs = _names_in(fn, subject)
            if archive not in names or not attrs & _SIZE_ATTRS:
                continue
            total = any(isinstance(n, ast.Call) and _leaf(n.func) == "sum" for n in ast.walk(subject))
            for name in [n.id for n in ast.walk(subject) if isinstance(n, ast.Name)]:
                for s in ast.walk(fn):
                    if isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name) and s.target.id == name:
                        total = True
                    if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in s.targets) \
                            and isinstance(s.value, ast.Call) and _leaf(s.value.func) == "sum":
                        total = True
            if total:
                return "total"
            if in_loop:
                out = "entry"
    return out


def _decompress_sites(project: PyProject, unit: _Unit, frame) -> Iterator[tuple]:
    """(node, unsure) for every unbounded decompression of request data in one frame."""
    module, fn = frame.fn.module, frame.fn.node
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    saved = set()  # local paths an upload was written to
    for c in calls:
        if isinstance(c.func, ast.Attribute) and c.func.attr == "save" and c.args \
                and unit.request(frame, c.func.value):
            saved.add(ast.unparse(c.args[0]))

    def tainted(node) -> bool:
        return node is not None and (ast.unparse(node) in saved or unit.request(frame, node))

    archives: dict = {}  # local name -> kind, for archives built from request data
    bounded_objects: set = set()
    for n in ast.walk(fn):
        pairs: list = []
        if isinstance(n, ast.Assign):
            pairs = [(t, n.value) for t in n.targets]
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            pairs = [(n.optional_vars, n.context_expr)]
        for target, value in pairs:
            if isinstance(value, ast.Call) and _dotted(target):
                q = _lib(project, module, value.func)
                if q in _ARCHIVES:
                    source, kind = _source(project, module, value)
                    if tainted(source):
                        archives[_dotted(target)] = kind
                elif q in _DECOMPRESSORS:
                    bounded_objects.add(_dotted(target))

    def archive_of(node) -> tuple:
        """(name or "", kind) when `node` is an archive built from request data."""
        if isinstance(node, ast.Call):
            if _lib(project, module, node.func) in _ARCHIVES:
                source, kind = _source(project, module, node)
                return ("", kind) if tainted(source) else (None, "")
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("open", "extractfile"):
                name, kind = archive_of(node.func.value)
                return (name, "stream") if name is not None else (None, "")
            return None, ""
        d = _dotted(node)
        return (d, archives[d]) if d in archives else (None, "")

    for call in calls:
        q = _lib(project, module, call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if q in _ONE_SHOT:
            if tainted(_arg(call, 0, "data")):
                yield call, False
            continue
        if q == "shutil.unpack_archive":
            if tainted(_arg(call, 0, "filename")):
                yield call, False
            continue
        if q in _WHOLE_READERS and call.args:
            name, kind = archive_of(call.args[0])
            if name is not None and kind == "stream":
                yield call, False
            continue
        if attr == "decompress":
            made = call.func.value
            is_object = _dotted(made) in bounded_objects or (
                isinstance(made, ast.Call) and _lib(project, module, made.func) in _DECOMPRESSORS)
            if is_object and tainted(_arg(call, 0, "data")):
                limit = _arg(call, 1, "max_length")
                if limit is None or (isinstance(limit, ast.Constant) and limit.value in (0, -1)):
                    yield call, False
            continue
        if attr not in ("read", "readlines", "extract", "extractall"):
            continue
        name, kind = archive_of(call.func.value)
        if name is None:
            continue
        member = kind == "zip" and attr == "read"
        if attr in ("read", "readlines") and not member and not (kind == "stream" and _unbounded_read(call)):
            continue
        check = _size_check(project, frame, call, name) if name else ""
        inner = call.func.value
        if not name and isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
            check = _size_check(project, frame, call, _dotted(inner.func.value))
        if check != "total":
            yield call, check == "entry"


def _decompression(project: PyProject, units) -> list:
    hits = _Hits(project)
    for unit in units:
        for frame in unit.frames():
            for call, unsure in _decompress_sites(project, unit, frame):
                hits.add(unit, frame.fn.module, call.lineno, "PY-RES-005", "medium",
                         "Request data is decompressed without a size limit",
                         "A small compressed upload can expand to gigabytes and exhaust memory or disk. "
                         "Read in bounded chunks (max_length, read(n)) or reject archives whose total "
                         "file_size is over a limit.", unsure)
    return hits.findings()


def decompression(project: PyProject, routes: list, framework: str) -> list:
    return _decompression(project, _units(project, routes, framework))


def lambda_decompression(project: PyProject, entry_points: list) -> list:
    return _decompression(project, _lambda_units(project, entry_points))
