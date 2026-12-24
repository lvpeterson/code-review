"""Logging rules (spec "Logging").

  sensitive_logging     PY-LOG-002  code rule: secrets or a whole request written to logs
  auth_failure_logging  PY-LOG-003  framework rule: a login or token failure nobody logs
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from checks.py import env as _env
from checks.py.callgraph import _dotted, resolve_call
from checks.py.entry import _members, handler_functions
from checks.py.lambda_util import is_handler
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import app_modules, call_sites, py_finding
from checks.py.rules_crypto import _segments, _tree
from checks.py.rules_errors import _functions, _spine, _walk_no_defs

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "trace", "success"}
_LOGGER_NAMES = {"logger", "log", "_logger", "_log", "logging"}
_FACTORIES = {"getLogger", "get_logger"}


# -- recognising a logging call ---------------------------------------------------------------


def _root_call(expr) -> list:
    """The calls of a receiver chain: `logger.bind(a=1).opt()` -> [opt(), bind()]."""
    out: list = []
    while isinstance(expr, (ast.Call, ast.Attribute)):
        if isinstance(expr, ast.Call):
            out.append(expr)
            expr = expr.func
        else:
            expr = expr.value
    return out


def _is_logger(project: PyProject, module: str, expr, at, depth: int = 0) -> bool:
    """True when `expr` is a logger object."""
    if depth > 3:
        return False
    for c in _root_call(expr):
        if _dotted(c.func).rpartition(".")[2] in _FACTORIES:
            return True
    while isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
        expr = expr.func.value  # .bind() / .opt()
    d = _dotted(expr)
    if not d:
        return False
    q = project.qualify(module, d)
    if q == "logging" or q.startswith("loguru.logger") or d.rpartition(".")[2].lower() in _LOGGER_NAMES:
        return True
    if isinstance(expr, ast.Name):
        values = [v for v in _tree(project, module).bindings(expr) if v is not None] if at else []
        if any(_is_logger(project, module, v, at, depth + 1) for v in values if isinstance(v, ast.Call)):
            return True
        sym = project.resolve(module, d)
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        return isinstance(value, ast.Call) and _is_logger(project, sym.module, value, False, depth + 1)
    if isinstance(expr, ast.Attribute) and _dotted(expr.value) in ("self", "cls"):
        return any(isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                   and any(isinstance(t, ast.Attribute) and t.attr == expr.attr
                           or isinstance(t, ast.Name) and t.id == expr.attr for t in n.targets)
                   and any(_dotted(c.func).rpartition(".")[2] in _FACTORIES for c in _root_call(n.value))
                   for n in _tree(project, module).nodes)
    return False


def _log_call(project: PyProject, module: str, call: ast.Call) -> bool:
    return (isinstance(call.func, ast.Attribute) and call.func.attr in _LEVELS
            and _is_logger(project, module, call.func.value, True))


# -- sensitive values -------------------------------------------------------------------------

_SINGLE = {"password", "passwords", "passwd", "pwd", "secret", "secrets", "token", "tokens", "apikey", "apikeys",
           "authorization", "cvv", "ssn"}
_PAIRS = {("api", "key"), ("api", "keys"), ("card", "number"), ("private", "key")}
_AFTER_SAFE = {"count", "id", "type", "expiry", "ttl", "name"}
_COUNTED = {"max", "num", "total", "prompt", "completion", "input", "output", "n"}
_CLEANERS = re.compile(r"^(mask(ed|ing|s)?|redact(ed|ion|s)?|hash(ed|ing)?|scrub(bed|s)?)$")
_REQUEST_ATTRS = {"headers", "data", "json", "form", "POST", "body", "cookies", "COOKIES", "META", "values"}
_REQUEST_NAMES = {"request", "req", "self.request", "flask.request"}
_SAFE_CALLS = {"len", "bool", "type", "isinstance", "id", "hasattr", "callable"}
_DUMPS = {"dict", "model_dump", "json", "model_dump_json", "copy", "model_copy", "__str__", "__repr__"}
_MODEL_BASES = ("pydantic.", "pydantic_settings.", "sqlmodel.")


def sensitive_name(name: str) -> bool:
    """True when `name` holds a secret by its whole segments (`token_count` does not)."""
    segs = [s for part in re.split(r"[^A-Za-z0-9]+", name) for s in _segments(part)]
    for i, s in enumerate(segs):
        if s in _SINGLE:
            end = i
        elif i + 1 < len(segs) and (s, segs[i + 1]) in _PAIRS:
            end = i + 1
        else:
            continue
        if s == "tokens" and set(segs[:i]) & _COUNTED:
            continue
        if not _AFTER_SAFE & set(segs[end + 1:]):
            return True
    return False


def _is_request(project: PyProject, module: str, node) -> bool:
    d = _dotted(node)
    return bool(d) and (d in _REQUEST_NAMES or project.qualify(module, d) == "flask.request")


def _secret_fields(project: PyProject, module: str, node: ast.ClassDef, seen: set) -> tuple:
    """(is a Pydantic model or dataclass, its fields with a sensitive name) for a project class."""
    if id(node) in seen:
        return False, set()
    seen.add(id(node))
    model = any(project.qualify(module, _dotted(d.func if isinstance(d, ast.Call) else d)).rpartition(".")[2]
                == "dataclass" for d in node.decorator_list)
    fields: set = set()
    for base in node.bases:
        d = _dotted(base)
        sym = project.resolve(module, d) if d else None
        if sym is not None and sym.kind == "class":
            inherited, names = _secret_fields(project, sym.module, sym.node, seen)
            model, fields = model or inherited, fields | names
        elif d and project.qualify(module, d).startswith(_MODEL_BASES):
            model = True
    for st in node.body:
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and sensitive_name(st.target.id):
            types = {_dotted(x).rpartition(".")[2] for x in ast.walk(st.annotation)}
            if not types & {"SecretStr", "SecretBytes", "ClassVar"}:  # pydantic masks the first two
                fields.add(st.target.id)
    return model, fields


class _Args:
    """Whether one logged expression carries a secret or a whole request."""

    def __init__(self, project: PyProject, module: str):
        self.project, self.module = project, module
        self.seen: set = set()
        self.memo: dict = {}

    def key(self, node) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, str) and sensitive_name(node.value)

    def model(self, n, seen: Optional[set] = None) -> set:
        """The sensitive fields of the model `n` holds: a parameter annotated with a project model."""
        seen = seen if seen is not None else set()
        if not isinstance(n, ast.Name) or id(n) in seen:
            return set()
        seen.add(id(n))
        tree = _tree(self.project, self.module)
        out: set = set()
        for value in tree.bindings(n):
            if value is not None:
                out |= self.model(value, seen)
        for scope in tree.up(n):
            if not isinstance(scope, _FUNCS):
                continue
            a = scope.args
            arg = next((p for p in a.posonlyargs + a.args + a.kwonlyargs if p.arg == n.id), None)
            if arg is None:
                continue
            for member in _members(arg.annotation):
                d = _dotted(member)
                sym = self.project.resolve(self.module, d) if d else None
                if sym is not None and sym.kind == "class":
                    is_model, fields = _secret_fields(self.project, sym.module, sym.node, set())
                    if is_model:
                        out |= fields
            break
        return out

    def dumped(self, c: ast.Call, fields: set) -> bool:
        """A dump of a model still holds a secret after its `include=` / `exclude=`."""
        for k in c.keywords:
            if k.arg in ("include", "exclude"):
                items = k.value.keys if isinstance(k.value, ast.Dict) else getattr(k.value, "elts", None)
                if items is None:
                    continue
                names = {x.value for x in items if isinstance(x, ast.Constant)}
                fields = fields & names if k.arg == "include" else fields - names
        return bool(fields)

    def bad(self, n) -> bool:
        if id(n) not in self.memo:
            for m in _spine(n, lambda x: id(x) in self.memo):
                self.memo[id(m)] = self.judge(m)
            self.memo[id(n)] = self.judge(n)
        return self.memo[id(n)]

    def judge(self, n) -> bool:
        if n is None or isinstance(n, (ast.Constant, ast.Compare, ast.Lambda)):
            return False
        if isinstance(n, ast.UnaryOp):
            return False
        if isinstance(n, ast.Name):
            if sensitive_name(n.id) or self.model(n):
                return True
            if n.id in self.seen:
                return False
            self.seen.add(n.id)  # recursion guard only: the same name may be logged again
            found = any(v is not None and self.bad(v) for v in _tree(self.project, self.module).bindings(n))
            self.seen.discard(n.id)
            return found
        if isinstance(n, ast.Attribute):
            if n.attr in _REQUEST_ATTRS | {"__dict__"} and _is_request(self.project, self.module, n.value):
                return True
            if n.attr == "__dict__" and self.model(n.value):
                return True
            d = _dotted(n)
            if d:
                return sensitive_name(d)
            return sensitive_name(n.attr)
        if isinstance(n, ast.Subscript):
            if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                return self.key(n.slice)
            if isinstance(n.slice, ast.Slice) or isinstance(n.slice, ast.Constant):
                return self.bad(n.value)
            return self.bad(n.value) and not self._request_part(n.value)
        if isinstance(n, ast.Dict):
            return any(self.key(k) for k in n.keys if k is not None) or any(self.bad(v) for v in n.values)
        if isinstance(n, ast.IfExp):
            return self.bad(n.body) or self.bad(n.orelse)
        if isinstance(n, ast.Call):
            return self.call(n)
        return any(self.bad(c) for c in ast.iter_child_nodes(n) if isinstance(c, (ast.expr, ast.comprehension)))

    def _request_part(self, node) -> bool:
        return isinstance(node, ast.Attribute) and node.attr in _REQUEST_ATTRS \
            and _is_request(self.project, self.module, node.value)

    def call(self, c: ast.Call) -> bool:
        d = _dotted(c.func)
        leaf = c.func.attr if isinstance(c.func, ast.Attribute) else d
        segs = _segments(leaf)
        q = self.project.qualify(self.module, d) if d else ""
        if d == "vars" and c.args and _is_request(self.project, self.module, c.args[0]):
            return True
        if d in _SAFE_CALLS or any(_CLEANERS.match(s) for s in segs) or q.startswith(("hashlib.", "hmac.")):
            return False
        recv = c.func.value if isinstance(c.func, ast.Attribute) else None
        if recv is not None and any(q_.func.attr == "hexdigest" for q_ in [c] if isinstance(q_.func, ast.Attribute)) \
                and any(_dotted(x.func).startswith("hashlib.") for x in _root_call(recv)):
            return False
        fields = self.model(recv) if recv is not None else set()
        if fields:
            if leaf in _DUMPS:
                return self.dumped(c, fields)
            if not sensitive_name(leaf):  # another method of the model, not the whole of it
                return any(self.bad(a) for a in list(c.args) + [k.value for k in c.keywords])
        if leaf in ("get_json", "json", "body", "form", "get_data") and recv is not None \
                and _is_request(self.project, self.module, recv):
            return True
        if recv is not None and leaf in ("get", "pop", "getlist", "get_list") and c.args:
            if isinstance(c.args[0], ast.Constant):
                return self.key(c.args[0]) or any(self.bad(a) for a in c.args[1:])
            if self._request_part(recv):
                return False
        if leaf == "keys":
            return False
        if sensitive_name(leaf) and not set(segs) & {"is", "has", "check", "validate", "verify", "count"}:
            return True
        if recv is not None and self.bad(recv):
            return True
        return any(self.bad(a) for a in list(c.args) + [k.value for k in c.keywords])


def _handler_bodies(tree) -> set:
    """ids of the calls made inside something that serves a request."""
    out: set = set()
    routed = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket", "api_view", "action",
              "errorhandler", "exception_handler"}
    for fn, _chain in _functions(tree):
        names = [a.arg for a in fn.args.posonlyargs + fn.args.args if a.arg not in ("self", "cls")]
        decorated = any(isinstance(d, ast.Call) and _dotted(d.func).rpartition(".")[2] in routed
                        for d in fn.decorator_list)
        if decorated or names[:1] in (["request"], ["req"]) or is_handler(fn):
            out |= {id(n) for n in ast.walk(fn) if isinstance(n, ast.Call)}
    return out


def sensitive_logging(project: PyProject) -> list:
    handlers: dict = {}
    out: dict = {}
    for site in call_sites(project):
        c, module = site.call, site.module
        mod = project.module(module)
        if isinstance(c.func, ast.Name) and c.func.id == "print":
            if module not in handlers:
                handlers[module] = _handler_bodies(mod.pf.tree)
            if id(c) not in handlers[module]:
                continue
            exprs, keywords = list(c.args), []
        elif _log_call(project, module, c):
            exprs, keywords = list(c.args), list(c.keywords)
            for bound in _root_call(c.func.value):  # structlog / loguru bound context
                if isinstance(bound.func, ast.Attribute) and bound.func.attr == "bind":
                    keywords += bound.keywords
        else:
            continue
        args = _Args(project, module)
        named = any(k.arg and k.arg not in ("exc_info", "extra", "stack_info", "stacklevel")
                    and sensitive_name(k.arg) and not isinstance(k.value, ast.Constant) for k in keywords)
        if named or any(args.bad(e) for e in exprs + [k.value for k in keywords]):
            out[(mod.pf.rel, c.lineno)] = py_finding(
                "PY-LOG-002", "medium", "Sensitive data written to logs",
                "Passwords, tokens, card data and whole requests (headers, cookies, bodies) stay readable to "
                "anyone with log access. Log selected fields, or mask them.", mod.pf.rel, c.lineno)
    return [out[k] for k in sorted(out)]


# -- PY-LOG-003 -------------------------------------------------------------------------------

_AUTH_WORDS = {"login", "signin", "token", "tokens", "auth", "authenticate", "authentication", "authorize",
               "reset", "forgot", "otp", "2fa", "mfa"}
_FAIL_CODES = {400, 401, 403}
_FAIL_NAME = re.compile(r"^HTTP_40[013]|^(BAD_REQUEST|UNAUTHORIZED|FORBIDDEN)$")
_FAIL_TYPES = re.compile(r"(Unauthori[sz]ed|Forbidden|BadRequest|PermissionDenied|AuthenticationFailed"
                         r"|NotAuthenticated)$")


def _auth_route(route) -> bool:
    words: list = []
    for text in (route.path or "", route.handler_name or ""):
        text = re.sub(r"(?i)sign[-_]in", "signin", re.sub(r"(?i)log[-_]in", "login", text))
        for part in re.split(r"[^A-Za-z0-9]+", text):
            words.append(part.lower())
            words += [s.lower() for s in _env._SEGMENT.findall(part)]
    return bool(_AUTH_WORDS & set(words))


class _Failures:
    """Whether a statement of one handler returns or raises a 400, 401 or 403. Names are followed to
    their bindings; `sites` collects the assignments that supplied the failing status."""

    def __init__(self, project: PyProject, sym: Symbol):
        self.project, self.module, self.fn = project, sym.module, sym.node
        self.tree = _tree(project, sym.module)
        a = sym.node.args
        self.params = {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs}
        self.status_sets: dict = {}  # name -> [`name.status_code = <failure>`]
        for n in _walk_no_defs(sym.node.body):
            if isinstance(n, ast.Assign) and self.code(n.value, set()):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "status_code" and isinstance(t.value, ast.Name):
                        self.status_sets.setdefault(t.value.id, []).append(n)

    def bound(self, node) -> list:
        """(value, its assignment inside this module or None) for a name or imported name."""
        if isinstance(node, ast.Name):
            got = [(v, self.tree.parents.get(id(v))) for v in self.tree.bindings(node) if v is not None]
            if got:
                return got
        d = _dotted(node)
        sym = self.project.resolve(self.module, d) if d else None
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        return [(value, None)] if value is not None else []

    def code(self, node, sites: set) -> bool:
        if isinstance(node, ast.Constant):
            return type(node.value) is int and node.value in _FAIL_CODES
        d = _dotted(node)
        if not d:
            return False
        if _FAIL_NAME.match(d.rpartition(".")[2]):
            return True
        hit = False
        for value, site in self.bound(node):
            last = _dotted(value).rpartition(".")[2]
            if isinstance(value, ast.Constant) and type(value.value) is int and value.value in _FAIL_CODES \
                    or last and _FAIL_NAME.match(last):
                hit = True
                sites.add(site)
        return hit

    def value(self, value, sites: set) -> bool:
        """`value`, returned or raised, is a failure."""
        if isinstance(value, ast.Tuple):
            codes = [self.code(e, sites) for e in value.elts[1:]]
            return any(codes) or bool(value.elts) and self.named(value.elts[0], sites)
        return self.named(value, sites) or self.built(value, sites)

    def named(self, node, sites: set) -> bool:
        """A name or attribute that holds a failing response or exception."""
        if not _dotted(node):
            return False
        hit = False
        for value, site in self.bound(node):
            if self.built(value, sites):
                hit = True
                sites.add(site)
        if isinstance(node, ast.Name):
            for st in self.status_sets.get(node.id, []):
                if st.lineno <= node.lineno:
                    hit = True
                    sites.add(st)
        return hit

    def built(self, value, sites: set) -> bool:
        for c in ast.walk(value):
            if not isinstance(c, ast.Call):
                continue
            leaf = _dotted(c.func).rpartition(".")[2]
            if leaf == "abort" or _FAIL_TYPES.search(leaf) or re.search(r"Response(Forbidden|BadRequest)$", leaf):
                return True
            if any([self.code(k.value, sites) for k in c.keywords if k.arg in ("status", "status_code", "code")]):
                return True
            if (leaf.endswith(("Response", "Exception")) or leaf in ("jsonify", "render", "make_response")) \
                    and any([self.code(a, sites) for a in c.args]):
                return True
        return False

    def statement(self, st) -> Optional[set]:
        """None when `st` is not a failure, else the assignments that made it one."""
        sites: set = set()
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            return sites if _dotted(st.value.func).rpartition(".")[2] == "abort" else None
        if isinstance(st, ast.Assign):  # the response parameter a framework handed in
            given = any(st in found for name, found in self.status_sets.items() if name in self.params)
            return sites if given else None
        value = st.value if isinstance(st, ast.Return) else st.exc if isinstance(st, ast.Raise) else None
        if value is None:
            return None
        if self.value(value, sites):
            return sites
        if isinstance(st, ast.Raise) and _FAIL_TYPES.search(_dotted(value).rpartition(".")[2]):
            return sites
        return None

    def block_of(self, st) -> Optional[list]:
        """The nested block of this handler that holds `st`; None at the top level or elsewhere."""
        parent = self.tree.parents.get(id(st))
        if parent is None or parent is self.fn or self.fn not in self.tree.up(st):
            return None
        for name in ("body", "orelse", "finalbody"):
            block = getattr(parent, name, None)
            if isinstance(block, list) and st in block:
                return block
        return None


def _logs(project: PyProject, sym: Symbol, stmts: list, depth: int = 0) -> bool:
    """A logging call that runs whenever `stmts` run, here or in a project function they call."""
    for st in stmts:
        if isinstance(st, (ast.With, ast.AsyncWith)):
            if _logs(project, sym, st.body, depth):
                return True
            continue
        if isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.ClassDef) + _FUNCS):
            continue  # conditional: it may not run on the failing path
        for c in _walk_no_defs([st]):
            if not isinstance(c, ast.Call):
                continue
            if _log_call(project, sym.module, c):
                return True
            target = resolve_call(project, sym, c) if depth < 3 else None
            if target is not None and isinstance(target.node, _FUNCS) \
                    and any(_log_call(project, target.module, x) for x in _walk_no_defs(target.node.body)
                            if isinstance(x, ast.Call)):
                return True
            if target is not None and isinstance(target.node, _FUNCS) \
                    and _logs(project, target, target.node.body, depth + 1):
                return True
    return False


def _unlogged(project: PyProject, sym: Symbol, failures: _Failures, stmts: list) -> Optional[int]:
    """The line of the first failure that no log call covers: none in its own block, nor in every
    branch that set its status."""
    for i, st in enumerate(stmts):
        if isinstance(st, _FUNCS + (ast.ClassDef,)):
            continue
        sites = failures.statement(st)
        if sites is not None:
            block = stmts if isinstance(st, ast.Assign) else stmts[:i + 1]
            branches = [failures.block_of(s) if s is not None else None for s in sites]
            if not _logs(project, sym, block) \
                    and not (branches and all(b is not None and _logs(project, sym, b) for b in branches)):
                return st.lineno
        blocks = [getattr(st, n, []) for n in ("body", "orelse", "finalbody")]
        blocks += [h.body for h in getattr(st, "handlers", [])] + [c.body for c in getattr(st, "cases", [])]
        for block in blocks:
            line = _unlogged(project, sym, failures, block) if block else None
            if line is not None:
                return line
    return None


def auth_failure_logging(project: PyProject, routes: list, framework: str) -> list:
    out: dict = {}
    for route in routes:
        if not _auth_route(route):
            continue
        for sym in handler_functions(project, route):
            line = _unlogged(project, sym, _Failures(project, sym), sym.node.body)
            if line is None:
                continue
            rel = project.module(sym.module).pf.rel
            f = out[(rel, sym.node.lineno)] = py_finding(
                "PY-LOG-003", "low", "Authentication failure is not logged",
                "A failed login or token check returns without a log record, so password guessing and token "
                "abuse go unseen. Log each failure (without the credential).", rel, line, route=route,
                confidence="REVIEW", api_surface=route.meta.get("api_surface"))
            f._code_rule = True  # type: ignore[attr-defined]  # lets merge drop identical copies
    return [out[k] for k in sorted(out)]
