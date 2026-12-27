"""Error-handling rules (spec "Errors").

  error_detail      PY-ERR-001  framework rule: exception detail sent to the client
  swallowed_errors  PY-ERR-002  code rule: a swallowed exception around a security call
  fail_open         PY-ERR-003  code rule: an auth function that allows when it fails
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from checks.py.auth import _VERIFY_LEAF, _is_strict_auth_name, is_auth_named
from checks.py.callgraph import _dotted, resolve_call
from checks.py.entry import _fastapi_entry, handler_functions
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import any_api, app_modules, py_finding
from checks.py.rules_crypto import _lib, _segments
from checks.py.rules_taint import pick_route

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_TRIES = (ast.Try,) + ((ast.TryStar,) if hasattr(ast, "TryStar") else ())
_LOOPS = (ast.For, ast.AsyncFor, ast.While)


def _last(dotted: str) -> str:
    return dotted.rpartition(".")[2]


def _walk_no_defs(nodes):
    """Every node under `nodes`, not entering nested functions or classes."""
    stack = list(nodes)
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, _FUNCS + (ast.ClassDef,)):
            stack.extend(ast.iter_child_nodes(n))


def _spine(node, known) -> list:
    """The receiver chain under `node`, innermost first, stopping at a node `known` accepts.
    Judging it in that order keeps recursion shallow on a very long method chain."""
    out: list = []
    while True:
        node = getattr(node, "func" if isinstance(node, ast.Call) else
                       "left" if isinstance(node, ast.BinOp) else "value", None)
        if not isinstance(node, ast.expr) or known(node):
            return out[::-1]
        out.append(node)


def _symbol(module: str, fn) -> Symbol:
    return Symbol(module, fn.name, "function", fn)


def _resolve_in(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[Symbol]:
    target = resolve_call(project, sym, call)
    return target if target is not None and target.kind in ("function", "method") else None


def _param_names(fn, method: bool) -> list:
    names = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    return names[1:] if method and names[:1] in (["self"], ["cls"]) else names


# -- PY-ERR-001 -----------------------------------------------------------------------------

# A mark is (certainty, traceback, is the exception object): certainty 2 confirmed, 1 REVIEW.
_CLEAN = (0, False, False)
_EXC = (2, False, True)
_TEXT = (2, False, False)
_TRACE = (2, True, False)
_REVIEW = (1, False, False)
_SAFE_ATTRS = {"code", "status_code", "status", "errno", "name", "__class__", "__name__", "retry_after"}
_NO_DETAIL = {"isinstance", "issubclass", "len", "bool", "type", "id", "hash", "int", "float", "hasattr", "callable"}
_KEEPS = {"str", "repr", "format", "ascii", "dict", "list", "tuple", "json.dumps"}
_LOG_LEAVES = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "print",
               "capture_exception", "capture_message", "print_exc"}
_RESPONSE = re.compile(r"(Response|Redirect)$|^(jsonify|make_response|render|render_template(_string)?|abort)$")
_HTTP_LIBS = ("fastapi.", "starlette.", "werkzeug.", "flask.", "django.http.")
_ABORT_LIBS = _HTTP_LIBS + ("flask_restful.", "flask_restx.", "flask_smorest.")
_HOOKS = {"before_request", "before_app_request", "before_first_request", "after_request", "after_app_request",
          "teardown_request", "teardown_app_request"}


def _join(*marks) -> tuple:
    cert = max((m[0] for m in marks), default=0)
    if not cert:
        return _CLEAN
    return (cert, any(m[1] for m in marks if m[0]), False)


class _Leaks:
    """Where exception detail leaves one function (and the project helpers it hands it to).
    `raises_only` keeps the sinks that reach the client from any depth: abort and HTTP exceptions."""

    def __init__(self, project: PyProject, raises_only: bool = False):
        self.project = project
        self.raises_only = raises_only
        self.hits: dict = {}  # (rel, line) -> [certainty, traceback, except span, routes]
        self._seen: dict = {}

    def run(self, sym: Symbol, route, seeds: dict, live: bool = False, depth: int = 0,
            quiet: bool = False) -> tuple:
        """Scan `sym` with `seeds` (name -> mark) and return the mark of what it returns.
        `quiet` leaves the returns to the caller, which reports what it does with the value."""
        key = (id(sym.node), tuple(sorted(seeds.items())), live, id(route), quiet)
        if key in self._seen:
            return self._seen[key]
        self._seen[key] = _CLEAN
        scan = _Scan(self, sym, route, depth)
        scan.quiet = quiet
        scan.env = {k: (v, 0) for k, v in seeds.items()}
        scan.block(sym.node.body, live)
        self._seen[key] = scan.returned
        return scan.returned


class _Scan:
    def __init__(self, leaks: _Leaks, sym: Symbol, route, depth: int):
        self.leaks, self.sym, self.route, self.depth = leaks, sym, route, depth
        self.project, self.module = leaks.project, sym.module
        self.env: dict = {}  # name -> (mark, id of the block that set it)
        self.returned = _CLEAN
        self.span = None
        self.live = False
        self.quiet = False
        self.memo: dict = {}
        self.local_defs = {n.name: n for n in ast.walk(sym.node) if isinstance(n, _FUNCS) and n is not sym.node}

    # -- expressions --

    def q(self, func) -> str:
        d = _dotted(func)
        return self.project.qualify(self.module, d) if d else ""

    def level(self, n) -> tuple:
        """The mark of an expression. Remembered until a name changes, so chains stay linear."""
        key = (id(n), self.live)
        got = self.memo.get(key)
        if got is None:
            for m in _spine(n, lambda x: (id(x), self.live) in self.memo):
                self.memo[(id(m), self.live)] = self.mark_of(m)
            got = self.memo[key] = self.mark_of(n)
        return got

    def mark_of(self, n) -> tuple:
        if n is None or isinstance(n, (ast.Constant, ast.Compare, ast.Lambda)):
            return _CLEAN
        if isinstance(n, ast.Name):
            return self.env.get(n.id, (_CLEAN, 0))[0]
        if isinstance(n, ast.Attribute):
            base = self.level(n.value)
            if not base[0]:
                return _CLEAN
            if n.attr == "__traceback__":
                return _TRACE
            if not base[2]:
                return base
            if n.attr in _SAFE_ATTRS:
                return _CLEAN
            return _TEXT if n.attr == "args" else _REVIEW
        if isinstance(n, ast.Subscript):
            if (isinstance(n.value, ast.Call) and self.q(n.value.func) == "sys.exc_info"
                    and isinstance(n.slice, ast.Constant) and n.slice.value in (0, 1)):
                return _CLEAN if n.slice.value == 0 else (_EXC if self.live else _CLEAN)
            return _join(self.level(n.value))
        if isinstance(n, ast.Call):
            return self.call_level(n)
        if isinstance(n, ast.UnaryOp):
            return _CLEAN
        if isinstance(n, ast.IfExp):
            return _join(self.level(n.body), self.level(n.orelse))
        if isinstance(n, (ast.Await, ast.NamedExpr, ast.Starred, ast.FormattedValue)):
            return self.level(n.value)
        return _join(*[self.level(c) for c in ast.iter_child_nodes(n) if isinstance(c, (ast.expr, ast.comprehension))])

    def call_level(self, c: ast.Call) -> tuple:
        q = self.q(c.func)
        leaf = c.func.attr if isinstance(c.func, ast.Attribute) else _last(q)
        if q in ("traceback.format_exc", "traceback.format_exception", "traceback.format_tb", "sys.exc_info"):
            return _TRACE if self.live else _CLEAN
        if q == "traceback.format_exception_only":
            return _TEXT if self.live else _CLEAN
        if q in _NO_DETAIL or leaf in _LOG_LEAVES:
            return _CLEAN
        values = list(c.args) + [k.value for k in c.keywords]
        if isinstance(c.func, ast.Name) and c.func.id in self.local_defs and self.depth < 3:
            return self.local(self.local_defs[c.func.id])
        if q == "getattr" and len(c.args) > 1 and isinstance(c.args[1], ast.Constant):
            attr = ast.Attribute(c.args[0], str(c.args[1].value), ast.Load())
            return _join(self.level(attr), *[self.level(a) for a in c.args[2:]])
        args = [self.level(a) for a in values]
        recv = self.level(c.func.value) if isinstance(c.func, ast.Attribute) else _CLEAN
        if recv[2]:
            recv = _TEXT if c.func.attr == "__str__" else self.level(c.func)  # a method of the exception
        if q in _KEEPS or (isinstance(c.func, ast.Attribute) and c.func.attr in ("format", "join")):
            return _join(recv, *args)
        if not any(m[0] for m in args) and not recv[0]:
            return _CLEAN
        target = _resolve_in(self.project, self.sym, c)
        if target is not None and self.depth < 3:
            return self.follow(target, c)
        if _RESPONSE.search(leaf) or recv[0] or any(m[0] and not m[2] for m in args):
            return _join(recv, *args)
        return _REVIEW  # an unreadable call handed the exception itself

    def local(self, fn) -> tuple:
        """What a nested def returns, read with the names of the function around it."""
        scan = _Scan(self.leaks, Symbol(self.module, fn.name, "function", fn), self.route, self.depth + 1)
        scan.env, scan.quiet, scan.span = {k: (v[0], 0) for k, v in self.env.items()}, True, self.span
        scan.block(fn.body, self.live)
        return scan.returned

    def follow(self, target: Symbol, c: ast.Call) -> tuple:
        fn = target.node
        names = _param_names(fn, target.kind == "method")
        bound = list(zip(names, c.args)) + [(k.arg, k.value) for k in c.keywords if k.arg]
        seeds = {n: m for n, v in bound for m in [self.level(v)] if m[0]}
        if not seeds:
            extra = _join(*[self.level(v) for v in list(c.args) + [k.value for k in c.keywords]])
            return _REVIEW if extra[0] else _CLEAN
        return self.leaks.run(target, self.route, seeds, self.live, self.depth + 1, quiet=True)

    # -- statements --

    def sink(self, node, mark: tuple) -> None:
        if not mark[0]:
            return
        mod = self.project.module(self.module)
        hit = self.leaks.hits.setdefault((mod.pf.rel, node.lineno), [0, False, self.span, []])
        hit[0], hit[1] = max(hit[0], mark[0]), hit[1] or mark[1]
        if self.route is not None:
            hit[3].append(self.route)

    def calls(self, node) -> None:
        """Sinks that are calls, anywhere in one expression."""
        for c in _walk_no_defs([node]):
            if not isinstance(c, ast.Call):
                continue
            q = self.q(c.func)
            leaf = c.func.attr if isinstance(c.func, ast.Attribute) else _last(q)
            values = list(c.args) + [k.value for k in c.keywords]
            named = [k.value for k in c.keywords if k.arg in ("detail", "description", "message", "response", None)]
            if leaf == "abort":
                if self.leaks.raises_only and q != "abort" and not q.startswith(_ABORT_LIBS):
                    continue  # `transaction.abort(e)` is not an HTTP response
                self.sink(c, _join(*[self.level(v) for v in named + c.args[:1] + c.args[1:2]]))
            elif leaf in ("HTTPException", "WebSocketException"):
                self.sink(c, _join(*[self.level(v) for v in named + c.args[1:2]]))
            elif leaf == "Http404" or q.startswith(("werkzeug.exceptions.", "rest_framework.exceptions.")):
                self.sink(c, _join(*[self.level(v) for v in values]))
            elif not self.leaks.raises_only and (leaf == "flash" or q.startswith("django.contrib.messages.")):
                mark = _join(*[self.level(v) for v in values])
                if mark[0]:
                    self.sink(c, (1, mark[1], False))
            elif not self.leaks.raises_only and leaf in ("write", "send", "send_json", "send_text") \
                    and isinstance(c.func, ast.Attribute) and (
                    {"response", "resp", "res", "self", "wfile", "websocket", "ws"}
                    & set(_dotted(c.func.value).lower().split("."))):
                self.sink(c, _join(*[self.level(v) for v in values]))
            elif _RESPONSE.search(leaf):
                continue
            else:
                if isinstance(c.func, ast.Attribute) and c.func.attr in (
                        "append", "extend", "add", "update", "insert", "setdefault"):
                    self.taint(c.func.value, _join(*[self.level(v) for v in values]), 0)
                elif self.depth < 3 and any(self.level(v)[0] for v in values):
                    target = _resolve_in(self.project, self.sym, c)
                    if target is not None:
                        self.follow(target, c)  # its own sinks

    def taint(self, target, mark: tuple, block: int) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.taint(t, mark, block)
            return
        direct = isinstance(target, ast.Name)
        while isinstance(target, (ast.Subscript, ast.Attribute, ast.Starred)):
            target = target.value
        if not isinstance(target, ast.Name) or (not direct and target.id in ("self", "cls", "request", "g")):
            return
        old = self.env.get(target.id)
        self.memo.clear()
        if mark[0]:
            if old is None or mark[0] >= old[0][0]:
                self.env[target.id] = (mark if direct else _join(mark), block)
        elif direct and old is not None and old[1] == block:
            del self.env[target.id]

    def block(self, stmts: list, live: bool) -> None:
        block = id(stmts)
        for st in stmts:
            self.live = live
            if isinstance(st, _FUNCS + (ast.ClassDef,)):
                continue
            for child in ast.iter_child_nodes(st):
                if isinstance(child, (ast.expr, ast.withitem)):
                    self.calls(child)
            if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and st.value is not None:
                mark = self.level(st.value)
                for t in (st.targets if isinstance(st, ast.Assign) else [st.target]):
                    if mark[0] or not isinstance(st, ast.AugAssign):
                        self.taint(t, mark, block)
            elif isinstance(st, ast.Return):
                self.give(st, st.value)
            elif isinstance(st, ast.Expr) and isinstance(st.value, (ast.Yield, ast.YieldFrom)):
                self.give(st, st.value.value)
            elif isinstance(st, _TRIES):
                self.block(st.body, live)
                for h in st.handlers:
                    outer, old = self.span, self.env.pop(h.name, None) if h.name else None
                    self.span = (h.lineno, h.end_lineno)
                    if h.name:
                        self.env[h.name] = (_EXC, block)
                    self.memo.clear()
                    self.block(h.body, True)
                    self.span = outer
                    if h.name:
                        self.env.pop(h.name, None)
                        if old is not None:
                            self.env[h.name] = old
                    self.memo.clear()
                self.block(st.orelse, live)
                self.block(st.finalbody, live)
            else:
                if isinstance(st, (ast.For, ast.AsyncFor)):
                    self.taint(st.target, _join(self.level(st.iter)), block)
                for name in ("body", "orelse"):
                    self.block(getattr(st, name, []), live)
                for case in getattr(st, "cases", []):
                    self.block(case.body, live)

    def give(self, st, value) -> None:
        mark = self.level(value)
        if mark[0]:
            self.returned = (max(mark[0], self.returned[0]), mark[1] or self.returned[1],
                             mark[2] and (not self.returned[0] or self.returned[2]))
            if not self.quiet:
                self.sink(st, mark)


def _returned_helpers(project: PyProject, sym: Symbol) -> list:
    """Project functions whose result reaches what `sym` returns, directly or through a local."""
    nodes = list(_walk_no_defs(sym.node.body))
    reach: list = [n.value for n in nodes if isinstance(n, ast.Return) and n.value is not None]
    seen: set = set()
    out: list = []
    while reach:
        for n in ast.walk(reach.pop()):
            if isinstance(n, ast.Call):
                target = _resolve_in(project, sym, n)
                if target is not None:
                    out.append(target)
            elif isinstance(n, ast.Name) and n.id not in seen:
                seen.add(n.id)
                reach += [a.value for a in nodes if isinstance(a, (ast.Assign, ast.AnnAssign)) and a.value is not None
                          and any(isinstance(x, ast.Name) and x.id == n.id
                                  for t in (a.targets if isinstance(a, ast.Assign) else [a.target])
                                  for x in ast.walk(t))]
    return out


def _client_error(project: PyProject, module: str, key) -> bool:
    """An error handler for 4xx errors, whose exception text is written for the client."""
    if isinstance(key, ast.Constant):
        return isinstance(key.value, int) and 400 <= key.value < 500
    d = _dotted(key)
    return bool(d) and _last(d) in ("HTTPException", "RequestValidationError") \
        and project.qualify(module, d).startswith(_HTTP_LIBS)


def _error_handlers(project: PyProject, framework: str) -> list:
    """(function symbol, name of its exception parameter or "") for every registered handler."""
    out: list = []

    def add(sym: Optional[Symbol], key, module: str) -> None:
        if sym is None or not isinstance(sym.node, _FUNCS):
            return
        names = _param_names(sym.node, sym.kind == "method")
        pos = 1 if framework == "fastapi" else 0
        exc = names[pos] if framework != "django" and len(names) > pos else ""
        if key is not None and _client_error(project, module, key):
            exc = ""
        out.append((sym, exc))

    def named(module: str, node) -> Optional[Symbol]:
        d = _dotted(node)
        return project.resolve(module, d) if d else None

    decorators = {"flask": ("errorhandler", "app_errorhandler"), "fastapi": ("exception_handler",)}.get(framework, ())
    registers = {"flask": ("register_error_handler", "register_app_error_handler"),
                 "fastapi": ("add_exception_handler",)}.get(framework, ())
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, _FUNCS):
                for d in n.decorator_list:
                    if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in decorators:
                        add(_symbol(mod.name, n), d.args[0] if d.args else None, mod.name)
            elif isinstance(n, ast.Call):
                leaf = _last(_dotted(n.func))
                if leaf in registers and len(n.args) > 1:
                    add(named(mod.name, n.args[1]), n.args[0], mod.name)
                elif framework == "fastapi" and leaf == "FastAPI":
                    for k in n.keywords:
                        if k.arg == "exception_handlers" and isinstance(k.value, ast.Dict):
                            for key, value in zip(k.value.keys, k.value.values):
                                add(named(mod.name, value), key, mod.name)
            elif framework == "django" and isinstance(n, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "handler500" for t in n.targets):
                if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                    where, _, name = n.value.value.rpartition(".")
                    add(project.symbols(where).get(name), None, mod.name)
                else:
                    add(named(mod.name, n.value), None, mod.name)
    return out


def _request_hooks(project: PyProject) -> list:
    """Flask functions that run around every request: what they return can reach the client."""
    out: list = []
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, _FUNCS):
                if any(_last(_dotted(d.func if isinstance(d, ast.Call) else d)) in _HOOKS for d in n.decorator_list):
                    out.append(_symbol(mod.name, n))
            elif isinstance(n, ast.Call) and _last(_dotted(n.func)) in _HOOKS and n.args:
                d = _dotted(n.args[0])
                sym = project.resolve(mod.name, d) if d else None
                if sym is not None:
                    out.append(sym)
    return out


def _raised_anywhere(project: PyProject) -> dict:
    """Client errors built from a caught exception, in any application function or module body."""
    leaks = _Leaks(project, raises_only=True)
    for mod in app_modules(project):
        units = [Symbol(mod.name, "", "module", mod.pf.tree)]
        units += [_symbol(mod.name, fn) for fn, _chain in _functions(mod.pf.tree)]
        for sym in units:
            if any(isinstance(n, ast.ExceptHandler) and n.name for n in _walk_no_defs(sym.node.body)):
                leaks.run(sym, None, {}, quiet=True)
    return leaks.hits


def error_detail(project: PyProject, routes: list, framework: str) -> list:
    leaks = _Leaks(project)
    for route in routes:
        queue = [(s, 0) for s in handler_functions(project, route)]
        if framework == "fastapi":  # Depends / Security targets answer requests too
            queue += [(f, 0) for s, _d in list(queue) for e in _fastapi_entry(project, route, s)
                      for f in e.functions]
        seen: set = set()
        while queue:
            sym, depth = queue.pop(0)
            if id(sym.node) in seen or not isinstance(sym.node, _FUNCS):
                continue
            seen.add(id(sym.node))
            leaks.run(sym, route, {})
            if depth < 3:
                queue += [(s, depth + 1) for s in _returned_helpers(project, sym)]
    for sym, exc in _error_handlers(project, framework):
        leaks.run(sym, None, {exc: _EXC} if exc else {}, live=True)
    if framework == "flask":
        for sym in _request_hooks(project):
            if isinstance(sym.node, _FUNCS):
                for target in [sym] + _returned_helpers(project, sym):
                    leaks.run(target, None, {})
    for key, hit in _raised_anywhere(project).items():
        leaks.hits.setdefault(key, hit)  # a hit already found on a route keeps its route
    out: list = []
    for (rel, line), (cert, trace, span, hit_routes) in sorted(leaks.hits.items()):
        route = pick_route(hit_routes)
        f = py_finding(
            "PY-ERR-001", "medium" if trace else "low",
            "Stack trace returned to the client" if trace else "Exception detail returned to the client",
            "Exception messages and traces reveal internals (paths, queries, library versions). Log the "
            "exception and return a fixed message.", rel, line, route=route,
            confidence=None if cert > 1 else "REVIEW",
            api_surface=route.meta.get("api_surface") if route is not None else any_api(routes))
        f._code_rule = True  # type: ignore[attr-defined]  # lets merge drop identical copies
        if span is not None:
            f._except_span = span  # type: ignore[attr-defined]  # read by the LMB-012 precedence
        out.append(f)
    return out


# -- shared scope walk ------------------------------------------------------------------------


def _functions(tree):
    """(function, enclosing functions outermost first) for every def of a module."""
    stack = [(tree, ())]
    while stack:
        node, chain = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCS):
                yield child, chain
                stack.append((child, chain + (child,)))
            else:
                stack.append((child, chain))


def _suppresses(project: PyProject, module: str, st) -> list:
    """The exception types of the `contextlib.suppress(...)` items of a with statement."""
    if not isinstance(st, (ast.With, ast.AsyncWith)):
        return []
    return [a for i in st.items if isinstance(i.context_expr, ast.Call)
            and _lib(project, module, i.context_expr.func) == "contextlib.suppress"
            for a in i.context_expr.args]


# -- PY-ERR-003 -----------------------------------------------------------------------------

_AUTH_METHODS = {"has_permission", "has_object_permission", "test_func"}
_VERIFY_SEGMENTS = {"verify", "verified", "verification", "validate", "check"}
_NOT_AUTH_LAST = {"count", "url", "name", "title", "path", "label", "id", "ids"}
_NEVER_EXEMPT = {"verify", "verified", "verification", "validate", "validates", "check", "checks",
                 "authenticate", "authorize"}  # whatever the name ends in
_PRINCIPAL = {"user", "payload", "claims", "decoded"}
_ACCESS_WORDS = {"blocked", "blocklisted", "blacklisted", "suspended", "disabled", "restricted", "forbidden"}
_DENY_LAST = {"expired", "invalid", "revoked", "banned", "locked", "denied"} | _ACCESS_WORDS  # True denies
_ALLOW_LAST = {"allowed", "enabled", "valid", "active", "permitted", "ok", "authorized"}
_AUTH_DENY_LAST = {"banned", "revoked", "denied"}
_AUTH_NOUNS = {"token", "jwt", "jti", "session", "user", "account", "permission", "access", "key", "cert",
               "certificate", "password", "credential", "ip", "signature"}
_NOT_FOUND = {"DoesNotExist", "ObjectDoesNotExist", "NoResultFound", "KeyError", "LookupError"}
_FALSY = {"closed", "false", "true"}  # the states a constant can be in
_DENY_NAME = re.compile(r"(?i)forbidden|unauthori[sz]ed|unauthenticated|notallowed|not_allowed|denied|no_permission"
                        r"|notfound|badrequest|anonymous|redirect_to_login")
_DENY_WORDS = re.compile(r"(?i)invalid|error|fail|denied|forbidden|unauthori|expired|missing|not ")
_STATUS_NAME = re.compile(r"(?i)^HTTP_[45]\d\d|^(UNAUTHORIZED|FORBIDDEN)$")
_LOGIN_TARGET = re.compile(r"(?i)login|signin|sign_in|denied|unauthori|forbidden|40[13]")


def _status(node) -> bool:
    if isinstance(node, ast.Constant):
        return type(node.value) is int and 400 <= node.value < 600
    d = _dotted(node)
    return bool(d and _STATUS_NAME.match(_last(d)))


def _literals(n: ast.BoolOp) -> set:
    """The True / False written as operands of `n`, through nested `and` / `or`."""
    out: set = set()
    for v in n.values:
        if isinstance(v, ast.BoolOp):
            out |= _literals(v)
        elif isinstance(v, ast.Constant) and isinstance(v.value, bool):
            out.add(v.value)
    return out


class _Paths:
    """Walk what runs after an exception is caught. A value is "open" (truthy constant or the
    user), "closed" (falsy or a denial) or "review" (unreadable). In a deny-meaning function
    (`is_token_expired`) the booleans are kept apart as "true" (refuses) and "false" (allows), and
    "mixed" is an expression or helper that can be either."""

    def __init__(self, project: PyProject, module: str, wrapped: set, depth: int = 0, deny: bool = False):
        self.project, self.module, self.wrapped, self.depth = project, module, wrapped, depth
        self.deny = deny
        self.returns: list = []  # (return node, value, names assigned after the catch)
        self.set_after: set = set()

    def value(self, n, env: dict) -> str:
        if n is None:
            return "closed"
        if isinstance(n, ast.Constant):
            if self.deny and isinstance(n.value, bool):
                return "true" if n.value else "false"
            if not n.value:
                return "closed"
            return "review" if isinstance(n.value, str) and _DENY_WORDS.search(n.value) else "open"
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = _dotted(n)
            if d and _status(n):
                return "closed"
            leaf = _last(d)
            segs = _segments(leaf)
            known = env.get(d)
            if segs[-1:] == ["user"] and "anonymous" not in segs and known != "false":
                return "closed" if known == "closed" else "open"
            return known or "review"
        if isinstance(n, ast.Await):
            return self.value(n.value, env)
        if isinstance(n, ast.Tuple):
            if not n.elts or any(_status(e) for e in n.elts[1:]):
                return "closed"
            return self.value(n.elts[0], env)
        if isinstance(n, (ast.Dict, ast.List, ast.Set)):
            return "review" if ast.iter_child_nodes(n) and (getattr(n, "keys", None) or getattr(n, "elts", None)) \
                else "closed"
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            t = self.truth(n.operand, env)
            return "review" if t is None else ("closed" if t else "open")
        if isinstance(n, ast.IfExp):
            both = {self.value(n.body, env), self.value(n.orelse, env)}
            if "mixed" in both or {"true", "false"} <= both:
                return "mixed"
            return next((v for v in ("open", "false", "review") if v in both), "closed")
        if isinstance(n, ast.BoolOp):
            got = {self.value(v, env) for v in n.values}
            if self.deny and {True, False} <= _literals(n):
                return "mixed"
            if not got <= _FALSY or (not self.deny and got != {"closed"}):
                return "review"
            return "false" if "false" in got else "closed"
        if isinstance(n, ast.Call):
            return self.call(n)
        return "review"

    def call(self, c: ast.Call) -> str:
        d = _dotted(c.func)
        leaf = c.func.attr if isinstance(c.func, ast.Attribute) else _last(d)
        if d in self.wrapped:
            return "open"  # the protected function itself runs
        if not c.args and not c.keywords and d in ("set", "dict", "list", "tuple", "frozenset", "str"):
            return "closed"
        if leaf in ("abort", "exit") or _DENY_NAME.search(leaf):
            return "closed"
        if any(k.arg in ("status", "status_code") and _status(k.value) for k in c.keywords) \
                or (_RESPONSE.search(leaf) and any(_status(a) for a in c.args)):
            return "closed"
        if leaf in ("redirect", "HttpResponseRedirect"):
            text = [x.value for x in ast.walk(c) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
            return "closed" if any(_LOGIN_TARGET.search(t) for t in text) else "review"
        if self.depth < 2 and d:
            target = self.project.resolve(self.module, d)
            if target is not None and target.kind == "function":
                sub = _Paths(self.project, target.module, set(), self.depth + 1, self.deny)
                sub.run(target.node.body, {})
                got = {v for _n, v, _s in sub.returns}
                if got <= _FALSY | {"mixed"} and ("mixed" in got or {"true", "false"} <= got):
                    return "mixed"
                if got <= _FALSY:
                    return "false" if "false" in got else "closed"
        return "review"

    def truth(self, n, env: dict) -> Optional[bool]:
        if isinstance(n, ast.Constant):
            return bool(n.value)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            t = self.truth(n.operand, env)
            return None if t is None else not t
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.comparators[0], ast.Constant) \
                and n.comparators[0].value is None and isinstance(n.ops[0], (ast.Is, ast.IsNot)):
            t = self.truth(n.left, env)
            return None if t is None else (t if isinstance(n.ops[0], ast.IsNot) else not t)
        return {"open": True, "true": True, "closed": False, "false": False}.get(env.get(_dotted(n)))

    def assign(self, st, env: dict, record: bool = True) -> None:
        if not isinstance(st, (ast.Assign, ast.AnnAssign)) or st.value is None:
            return
        for t in (st.targets if isinstance(st, ast.Assign) else [st.target]):
            for x in ([t] if _dotted(t) else ast.walk(t)):
                d = _dotted(x)
                if d:
                    env[d] = self.value(st.value, env) if x is t else "review"
                    if record:
                        self.set_after.add(d)

    @staticmethod
    def merge(envs: list) -> Optional[dict]:
        envs = [e for e in envs if e is not None]
        if not envs:
            return None
        out: dict = {}
        for name in {k for e in envs for k in e}:
            got = {e.get(name, "review") for e in envs}
            out[name] = got.pop() if len(got) == 1 else next((v for v in ("open", "false") if v in got), "review")
        return out

    def run(self, stmts: list, env: Optional[dict]) -> tuple:
        """(env when the block completes, else None; True when a break or continue left it)."""
        jumped = False
        for st in stmts:
            if env is None:
                break
            if isinstance(st, ast.Return):
                self.returns.append((st, self.value(st.value, env), set(self.set_after)))
                env = None
            elif isinstance(st, ast.Raise) or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Call)
                                               and _last(_dotted(st.value.func)) in ("abort", "exit")):
                env = None
            elif isinstance(st, (ast.Break, ast.Continue)):
                jumped, env = True, None
            elif isinstance(st, (ast.Assign, ast.AnnAssign)):
                self.assign(st, env)
            elif isinstance(st, ast.If):
                t = self.truth(st.test, env)
                sides = [st.body] if t is True else [st.orelse] if t is False else [st.body, st.orelse]
                ran = [self.run(s, dict(env)) for s in sides]
                jumped = jumped or any(j for _e, j in ran)
                env = self.merge([e for e, _j in ran])
            elif isinstance(st, _TRIES):
                ran = [self.run(st.body + st.orelse, dict(env))] + [self.run(h.body, dict(env)) for h in st.handlers]
                jumped = jumped or any(j for _e, j in ran)
                env = self.merge([e for e, _j in ran])
                env = self.run(st.finalbody, env)[0] if env is not None else None
            elif isinstance(st, _LOOPS):
                e, _j = self.run(st.body, dict(env))
                env = self.merge([env, e])
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                env, j = self.run(st.body, env)
                jumped = jumped or j
            elif hasattr(ast, "Match") and isinstance(st, ast.Match):
                env = self.merge([env] + [self.run(c.body, dict(env))[0] for c in st.cases])
        return env, jumped


def _continuation(fn, node) -> list:
    """[(statements that run after `node` at one level, that level is a loop body)], inner first."""
    def find(stmts: list, owner) -> Optional[list]:
        for i, st in enumerate(stmts):
            here = (stmts[i + 1:], isinstance(owner, _LOOPS))
            if st is node:
                return [here]
            blocks = [getattr(st, n, None) for n in ("body", "orelse", "finalbody")]
            blocks += [h.body for h in getattr(st, "handlers", [])] + [c.body for c in getattr(st, "cases", [])]
            for block in blocks:
                if not block:
                    continue
                got = find(block, st)
                if got is None:
                    continue
                if isinstance(st, _TRIES) and block is not st.finalbody:
                    got.append(((st.orelse if block is st.body else []) + st.finalbody, False))
                return got + [here]
        return None

    return find(fn.body, fn) or []


def _before(paths: _Paths, fn, node) -> dict:
    """Names as they stand when the exception can first be raised."""
    env: dict = {}
    early = sorted((n for n in _walk_no_defs(fn.body) if isinstance(n, (ast.Assign, ast.AnnAssign))
                    and n.lineno < node.lineno), key=lambda n: n.lineno)
    for st in early:
        paths.assign(st, env, record=False)
    for st in node.body:
        if any(isinstance(x, ast.Call) for x in ast.walk(st)):
            break
        paths.assign(st, env, record=False)
    return env


def _auth_function(name: str) -> bool:
    """A permission method, or a name with an auth or verification segment (`get_author` has none).
    A name that ends in what it returns (`get_token_count`, `get_admin_url`) is not auth, unless it says
    it verifies (`verify_signed_url`)."""
    if name in _AUTH_METHODS:
        return True
    segs = _segments(name)
    if segs[-1:] and segs[-1] in _NOT_AUTH_LAST and not _NEVER_EXEMPT & set(segs):
        return False
    return _is_strict_auth_name(name) or bool(_VERIFY_LEAF.match(name)) or bool(_VERIFY_SEGMENTS & set(segs))


def _lets_in(ret: ast.Return, value: str) -> bool:
    """A literal True, the user, or a decoded credential: enough to report a name that only
    looks like auth inside a longer word (`isauthenticated`)."""
    v = ret.value
    if isinstance(v, ast.Tuple) and v.elts:
        v = v.elts[0]
    if isinstance(v, ast.Await):
        v = v.value
    if isinstance(v, ast.Constant):
        return v.value is True
    if isinstance(v, ast.Call):
        return bool({"decode", "decoded"} & set(_segments(_last(_dotted(v.func)))))
    return value == "open" or bool(_PRINCIPAL & set(_segments(_last(_dotted(v)))[-1:]))


def _deny_meaning(name: str) -> bool:
    """True from such a function refuses (`is_banned`, `is_blocked_host`); `verify_token_not_expired`
    and `is_disabled_user_allowed` are the opposite."""
    segs = _segments(name)
    if not segs or "not" in segs:
        return False
    return segs[-1] in _DENY_LAST or (
        segs[0] == "is" and segs[-1] not in _ALLOW_LAST and bool(_ACCESS_WORDS & set(segs)))


def _deny_tier(name: str, auth_named: bool) -> Optional[str]:
    """How much a deny-meaning name that allows on failure says: "high" with an auth meaning, "low"
    with only an access-control word, None for a plain resource state (`is_file_locked`)."""
    if not _deny_meaning(name):
        return None
    segs = _segments(name)
    if auth_named or segs[-1] in _AUTH_DENY_LAST or _AUTH_NOUNS & set(segs):
        return "high"
    return "low" if _ACCESS_WORDS & set(segs) else None


def _not_found(node, handler) -> bool:
    """A lookup that answers True when the row is there and only catches "it is not there"."""
    if not isinstance(handler, ast.ExceptHandler) or handler.type is None:
        return False
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    if not types or not all(_last(_dotted(t)) in _NOT_FOUND for t in types):
        return False
    returns = [n.value for n in _walk_no_defs(node.body + node.orelse) if isinstance(n, ast.Return)]
    return bool(returns) and all(isinstance(v, ast.Constant) and v.value is True for v in returns)


def _open_paths(project: PyProject) -> dict:
    """(rel, line of the except) -> "high", "review" or "low" for every auth function that allows."""
    hit = project.__dict__.get("_fail_open")
    if hit is not None:
        return hit
    hit = {}
    for mod in app_modules(project):
        for fn, chain in _functions(mod.pf.tree):
            strict = any(_auth_function(f.name) for f in chain + (fn,))
            weak = any(is_auth_named(f.name) for f in chain + (fn,))  # only inside a longer word
            deny = _deny_tier(fn.name, strict or weak)
            if not (strict or weak or deny):
                continue
            wrapped = {a.arg for f in chain for a in f.args.posonlyargs + f.args.args} - {"self", "cls", "request"}
            for node in _walk_no_defs(fn.body):
                if isinstance(node, _TRIES):
                    handlers = [(h, h.body) for h in node.handlers]
                elif _suppresses(project, mod.name, node):
                    handlers = [(node, [])]
                else:
                    continue
                for h, body in handlers:
                    _judge(project, mod, fn, node, h, body, wrapped, hit, strict, weak, deny)
    project.__dict__["_fail_open"] = hit
    return hit


_KINDS = {"low": 1, "review": 2, "high": 3}


def _judge(project, mod, fn, node, handler, body, wrapped, hit: dict, strict: bool, weak: bool,
           deny: Optional[str]) -> None:
    paths = _Paths(project, mod.name, wrapped, deny=deny is not None)
    env, jumped = paths.run(body, _before(paths, fn, node))
    inside = len(paths.returns)
    if env is not None or jumped:
        env = env if env is not None else _before(paths, fn, node)
        skipping = jumped
        for stmts, loop in _continuation(fn, node):
            if skipping:
                skipping = not loop
                continue
            env = paths.run(stmts, env)[0]
            if env is None:
                break
    for i, (ret, value, set_after) in enumerate(paths.returns):
        allows = value == "false"  # `is_token_expired` answering False lets the token in
        if allows and _not_found(node, handler):
            continue
        mixed = value == "mixed"
        value = {"false": "open", "true": "closed", "mixed": "review"}.get(value, value)
        # after the except, only what is certainly allowed, or what the except itself set, counts
        if value == "closed" or (value == "review" and i >= inside and not (
                {_dotted(x) for x in ast.walk(ret) if isinstance(x, ast.Name)} & set_after)):
            continue
        if not strict and not allows and not mixed and not (weak and _lets_in(ret, value)):
            continue
        line = handler.lineno
        for t in _walk_no_defs([handler]):
            if isinstance(t, ast.ExceptHandler) and t.lineno <= ret.lineno <= t.end_lineno:
                line = max(line, t.lineno)
        key = (mod.pf.rel, line)
        if allows:
            kind = deny
        elif mixed:
            kind = "review" if deny == "high" else "low"
        else:
            kind = "low" if not strict else "high" if value == "open" else "review"
        if _KINDS[kind] > _KINDS.get(hit.get(key), 0):
            hit[key] = kind


def fail_open(project: PyProject) -> list:
    return [py_finding("PY-ERR-003", {"review": "medium"}.get(kind, kind),
                       "Authentication or permission check allows the request when it fails",
                       "An exception in this check leads to an allowed result. Return a denial (or let the "
                       "exception propagate) on every failure path.", rel, line,
                       confidence=None if kind == "high" else "REVIEW")
            for (rel, line), kind in sorted(_open_paths(project).items())]


# -- PY-ERR-002 -----------------------------------------------------------------------------

_SECURITY_SEG = re.compile(
    r"^(auth|authn|authz|authenticate[ds]?|authentication|authori[sz]e[ds]?|authori[sz]ation|permissions?|perms?"
    r"|tokens?|signatures?|verify|verified|verifies|verification|validate[ds]?|validation|validator|decode[ds]?"
    r"|payments?|charge[ds]?|csrf|login)$")


def _security_call(c: ast.Call) -> bool:
    d = _dotted(c.func) or (c.func.attr if isinstance(c.func, ast.Attribute) else "")
    segs = [s for part in d.split(".") for s in _segments(part)]
    matched = [s for s in segs if _SECURITY_SEG.match(s)]
    if matched == ["decode"] and segs[-1] == "decode" and "jwt" not in segs and (
            not c.args or (isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str))):
        return False  # bytes to text
    return bool(matched)


def _broad(project: PyProject, module: str, types: list) -> bool:
    for t in types:
        for e in (t.elts if isinstance(t, ast.Tuple) else [t]):
            d = _dotted(e)
            if not d:
                continue
            q = project.qualify(module, d)
            if _last(d) in ("Exception", "BaseException") or is_auth_named(_last(d)) \
                    or q.split(".")[0] in ("jwt", "jose"):
                return True
    return False


def _empty(body: list) -> bool:
    return all(isinstance(s, (ast.Pass, ast.Continue))
               or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in body)


def swallowed_errors(project: PyProject) -> list:
    # a REVIEW low guess about a name does not replace the certain report here
    taken = {key for key, kind in _open_paths(project).items() if kind != "low"}
    out: list = []
    for mod in app_modules(project):
        for node in ast.walk(mod.pf.tree):
            lines: list = []
            if isinstance(node, _TRIES):
                lines = [h.lineno for h in node.handlers
                         if _empty(h.body) and (h.type is None or _broad(project, mod.name, [h.type]))]
            elif isinstance(node, (ast.With, ast.AsyncWith)) \
                    and _broad(project, mod.name, _suppresses(project, mod.name, node)):
                lines = [node.lineno]
            if not lines or not any(isinstance(c, ast.Call) and _security_call(c)
                                    for c in _walk_no_defs(node.body)):
                continue
            out += [py_finding("PY-ERR-002", "medium", "Exception from a security check is silently discarded",
                               "A failed verification, permission or payment step goes unnoticed and execution "
                               "carries on. Handle the failure and log it.", mod.pf.rel, line)
                    for line in lines if (mod.pf.rel, line) not in taken]
    return out
