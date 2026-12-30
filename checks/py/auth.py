"""Three-state auth model for the Python engine: protected / unprotected / unknown.

Guards are classified by reading their definitions: a guard "protects" only when
its body (or a callee, a few levels down) visibly denies the request. A guard that
is auth-named but never denies is "never" (PY-AUTHZ-004). An unresolvable
auth-named mechanism is "unknown", which surfaces as AUTH-001 at REVIEW -- never
as protected. When unsure, prefer unknown.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Optional

from checks.py import callargs, env
from checks.py.callgraph import (call_name, callees, enclosing_class, find_method, linearise, resolve_call,
                                 unread_before)
from checks.py.project import PyProject, Symbol
from core.rulescan import mask_comments
from core.models import Finding, Route

PROTECTED = "protected"
UNPROTECTED = "unprotected"
UNKNOWN = "unknown"

PUBLIC_MARKERS = frozenset({
    "public", "public_route", "public_endpoint", "allow_anonymous", "no_auth",
    "skip_auth", "login_not_required", "AllowAny",
})

NON_AUTH_DECORATORS = frozenset({
    "wraps", "cached", "cache_page", "memoize", "limit", "exempt", "cross_origin",
    "staticmethod", "classmethod", "property", "csrf_exempt", "require_http_methods",
    "require_GET", "require_POST", "require_safe", "api_view", "action",
    "swagger_auto_schema", "extend_schema", "doc", "response", "marshal_with",
    "use_kwargs", "expose", "retry", "timeit", "transaction", "atomic", "never_cache",
    "vary_on_headers", "gzip_page",
})

_AUTH_NAME = re.compile(
    r"(?i)auth|login|permission|perm_|role|admin|token|jwt|require|protect|secure|staff"
    r"|superuser|signed_in|logged_in|(?:^|_)user$|current_user|principal|identity"
)
_NAME_SEGMENT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_STRICT_SEGMENTS = frozenset({
    "auth", "authn", "authz", "authenticate", "authenticated", "authorize", "authorized",
    "authorization", "login", "logged", "signin", "signed", "permission", "permissions",
    "perm", "perms", "role", "roles", "admin", "staff", "superuser", "jwt", "principal",
    "identity", "token",
})
_AUTH_EXC = re.compile(
    r"^(PermissionDenied|NotAuthenticated|AuthenticationFailed|Unauthori[sz]ed|Forbidden"
    r"|AccessDenied|InvalidToken|ExpiredSignature|LoginRequired|AuthError|AuthenticationError"
    r"|Http401|Http403|HttpResponseForbidden|HttpResponseUnauthorized|HTTPForbidden"
    r"|HTTPUnauthorized)(Error|Exception)?$"
)
_VERIFY_LEAF = re.compile(
    r"(?i)^(verify_(token|jwt|password|signature|session|auth|user|credentials|id_token)"
    r"|verify_id_token|authenticate|check_password|check_auth|validate_token|decode_token"
    r"|verify_jwt_in_request)$"
)
_VERIFY_QUALIFIED = frozenset({
    "jwt.decode", "jose.jwt.decode", "jose.jws.verify", "authlib.jose.jwt.decode",
    "firebase_admin.auth.verify_id_token", "django.contrib.auth.authenticate",
    "django.contrib.auth.hashers.check_password",
    "itsdangerous.URLSafeTimedSerializer.loads",
})
_LOGIN_PATH = re.compile(r"(^|/)(accounts/)?(login|signin|sign_in)/?(\?|$)")
_LOGIN_ENDPOINT = re.compile(r"(^|[._:])(login|signin|sign_in)$")
_URL_BUILDERS = frozenset({"url_for", "reverse", "reverse_lazy"})
_CODE_NAME = re.compile(
    r"(?i)^(HTTP_)?(401|403)(_\w+)?$|^(HTTP_)?(401_)?UNAUTHORI[SZ]ED$|^(HTTP_)?(403_)?FORBIDDEN$"
)
_UNVERIFIED_KW = frozenset({"verify", "verify_signature"})
_REDIRECTS = frozenset({"redirect", "HttpResponseRedirect"})
_PERMISSION_METHODS = frozenset({"has_permission", "has_object_permission"})
_CLASS_ENTRY_METHODS = _PERMISSION_METHODS | frozenset({
    "dispatch", "__call__", "test_func", "process_request", "process_view", "authenticate",
})
_DENY_CODES = (401, 403)
# flask_jwt_extended: `optional` is the first parameter of both.
_OPTIONAL_FIRST = frozenset({"jwt_required", "verify_jwt_in_request"})
_RANK = {None: 0, "weak": 1, "strong": 2}
# `try: from flask_restx import Resource / except ImportError: ...`: every branch is the library's.
_LIBRARY_RESOURCES = ("flask_restx.", "flask_restplus.", "flask_restful.")


def is_auth_named(name: str) -> bool:
    return bool(_AUTH_NAME.search(name))


def _is_strict_auth_name(name: str) -> bool:
    """Segment-based: split on `_` and CamelCase so `validate_author` is not auth-shaped."""
    segs = [x.lower() for x in _NAME_SEGMENT.findall(name)]
    if not segs:
        return False
    if any(x in _STRICT_SEGMENTS for x in segs) or segs[-1] == "user":
        return True
    return any(a == "current" and b == "user" for a, b in zip(segs, segs[1:]))


def _leaf(name: str) -> str:
    return name.rpartition(".")[2]


def _is_deny_code(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        return expr.value in _DENY_CODES and not isinstance(expr.value, bool)
    if isinstance(expr, ast.Attribute):
        return bool(_CODE_NAME.match(expr.attr))
    if isinstance(expr, ast.Name):
        return bool(_CODE_NAME.match(expr.id))
    return False


def _has_login_string(call: ast.Call) -> bool:
    """A login redirect: a path string like /login or accounts/login/, or an
    endpoint name passed to url_for/reverse that ends in login/signin."""
    for arg in list(call.args) + [k.value for k in call.keywords]:
        for n in ast.walk(arg):
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                if _LOGIN_PATH.search(n.value):
                    return True
            elif isinstance(n, ast.Call) and _leaf(_exc_name(n)) in _URL_BUILDERS and n.args:
                a0 = n.args[0]
                if (isinstance(a0, ast.Constant) and isinstance(a0.value, str)
                        and _LOGIN_ENDPOINT.search(a0.value)):
                    return True
    return False


def _max(a: Optional[str], b: Optional[str]) -> Optional[str]:
    return a if _RANK[a] >= _RANK[b] else b


def _exc_name(expr: ast.AST) -> str:
    target = expr.func if isinstance(expr, ast.Call) else expr
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Name):
        return target.id
    return ""


def _first_arg_deny_code(call: ast.Call) -> bool:
    return bool(call.args) and _is_deny_code(call.args[0])


def _is_unverified(call: ast.Call) -> bool:
    """A verifier call that explicitly turns signature checking off proves nothing."""
    for kw in call.keywords:
        v = kw.value
        if kw.arg in _UNVERIFIED_KW and isinstance(v, ast.Constant) and v.value is False:
            return True
        if kw.arg == "options" and isinstance(v, ast.Dict):
            for k, val in zip(v.keys, v.values):
                if (isinstance(k, ast.Constant) and k.value == "verify_signature"
                        and isinstance(val, ast.Constant) and val.value is False):
                    return True
    return False


def optional_login(project: PyProject, module: str, call: ast.Call, guard: bool = False) -> str:
    """Whether the guard `call` stands for may let an anonymous request pass: "no", "yes" (written as
    optional) or "maybe" (not readable). Only a literal False, or no `optional` at all, is "no".
    `guard`: the call is written as a guard, so any `**kwargs` may carry `optional`."""
    def state(value: ast.AST) -> str:
        if not isinstance(value, ast.Constant):
            return "maybe"
        return "no" if value.value is False else "yes" if value.value else "maybe"

    for kw in call.keywords:
        if kw.arg == "optional" and state(kw.value) != "no":
            return state(kw.value)
    written = _dotted_name(call.func)
    if not written:
        return "no"
    qualified = project.qualify(module, written)
    leaf = _leaf(qualified)
    library = project.resolve(module, written, True) is None
    position = None
    if library and leaf in _OPTIONAL_FIRST and not qualified.startswith("flask_jwt."):
        position = 0  # old Flask-JWT takes a realm here
    elif library and leaf == "login_required":
        position = 2  # flask_httpauth: (f, role, optional)
    if position is not None and len(call.args) > position and state(call.args[position]) != "no":
        return state(call.args[position])
    if (guard or position == 0) and any(kw.arg is None for kw in call.keywords):
        return "maybe"
    return "no"


def at_call(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[Symbol]:
    """The callee of `call`, written in `sym`, read with the arguments the call gives it."""
    target = resolve_call(project, sym, call)
    if target is None or target.kind not in ("function", "method"):
        return target
    return callargs.specialise(project, target, callargs.bind(project, sym, sym.module, call, target))


def called(project: PyProject, sym: Symbol) -> list:
    """The project callees of `sym`, each as its calls run it."""
    cache = project.__dict__.setdefault("_called_cache", {})
    hit = cache.get(sym)
    if hit is None:
        nodes = sorted((n for n in ast.walk(sym.node) if isinstance(n, ast.Call)),
                       key=lambda n: (n.lineno, n.col_offset))
        hit = []
        seen: set = set()
        for call in nodes:
            target = at_call(project, sym, call)
            # A class takes its `optional` where this cannot follow it.
            if target is not None and target.kind == "class" and optional_login(project, sym.module, call) != "no":
                continue
            if target is not None and target not in seen:
                seen.add(target)
                hit.append(target)
        cache[sym] = hit
    return hit


def optional_unread(project: PyProject, sym: Symbol, depth: int = 3, _seen: Optional[set] = None,
                    loose: bool = False) -> bool:
    """`sym` calls a verifier, or a project check that denies, with an `optional` that cannot be read: it
    may deny, so it is for review rather than a guard that never does. `loose`: callees read whatever the call
    gives them."""
    seen = _seen if _seen is not None else set()
    if depth <= 0 or sym in seen or sym.kind == "assign":
        return False
    seen.add(sym)
    for n in ast.walk(sym.node):
        if isinstance(n, ast.Call) and optional_login(project, sym.module, n) == "maybe":
            target = resolve_call(project, sym, n) if loose else at_call(project, sym, n)
            if target is None:
                if _VERIFY_LEAF.match(_leaf(call_name(project, sym, n))):
                    return True
            elif target.kind != "assign" and deny_strength(project, target, depth - 1) == "strong":
                return True
    return any(optional_unread(project, c, depth - 1, seen, loose)
               for c in (callees if loose else called)(project, sym))


def _call_strength(project: PyProject, sym: Symbol, call: ast.Call, blind: bool = False) -> Optional[str]:
    if resolve_call(project, sym, call) is not None:
        return None  # project code is judged by its body (callee recursion), never by name
    written = _dotted_name(call.func)
    if written and project.unparsed_origin(sym.module, written):
        return None  # it may deny nothing: the file that says so did not parse
    name = call_name(project, sym, call)
    leaf = _leaf(name)
    if not leaf:
        return None
    if _AUTH_EXC.match(leaf) or leaf == "redirect_to_login":
        return "strong"
    if leaf in _REDIRECTS and _has_login_string(call):
        return "strong"
    for kw in call.keywords:
        if kw.arg in ("status", "status_code") and _is_deny_code(kw.value):
            return "strong"
    if leaf in ("abort", "HTTPException"):
        return "strong" if _first_arg_deny_code(call) else "weak"
    if name in _VERIFY_QUALIFIED or _VERIFY_LEAF.match(leaf):
        if _is_unverified(call) or not blind and optional_login(project, sym.module, call) != "no":
            return None
        return "strong"
    if leaf == "HttpResponseNotAllowed":
        return "weak"
    return None


def _node_strength(project: PyProject, sym: Symbol, node: ast.AST,
                   in_handler: bool = False, blind: bool = False) -> Optional[str]:
    if isinstance(node, ast.Raise):
        if node.exc is not None and _AUTH_EXC.match(_exc_name(node.exc)):
            return "strong"
        # A bare raise or any raise inside an except handler is error propagation,
        # not a decision to deny the request.
        return None if node.exc is None or in_handler else "weak"
    if isinstance(node, ast.Return):
        v = node.value
        if isinstance(v, ast.Tuple) and v.elts and _is_deny_code(v.elts[-1]):
            return "strong"
        return None
    if isinstance(node, ast.Call):
        return _call_strength(project, sym, node, blind)
    return None


_ANSWER_CALLS = frozenset({"redirect_to_login", "jsonify", "render"}) | _REDIRECTS


def _is_answer(node: ast.AST) -> bool:
    """A denial that is only a value (an error response, a redirect, an exception that is made): it denies
    nothing until it is returned or raised."""
    if isinstance(node, ast.Return):
        return True
    if not isinstance(node, ast.Call):
        return False
    leaf = _leaf(_exc_name(node))
    return leaf != "abort" and not _VERIFY_LEAF.match(leaf) \
        and (leaf[:1].isupper() or leaf in _ANSWER_CALLS or leaf.lower().endswith("response"))


def _delivered(node: ast.AST, returns: bool) -> set:
    """The ids of the nodes of a function whose value leaves it for the client: what is raised, what is called
    as an ASGI response, and, where `returns`, what is returned; with whatever is assigned to a name in those."""
    values: dict = {}
    todo: list = []
    for n in ast.walk(node):
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
                        values.setdefault(x.id, []).append(n.value)
        elif isinstance(n, ast.Raise) and n.exc is not None:
            todo.append(n.exc)
        elif isinstance(n, ast.Return) and returns:
            todo.append(n)
        elif isinstance(n, ast.Call) and len(n.args) == 3 and isinstance(n.func, (ast.Name, ast.Call)):
            todo.append(n.func)
        elif isinstance(n, ast.Call) and _leaf(_exc_name(n)) == "abort":
            todo += n.args
    out: set = set()
    read: set = set()
    while todo:
        for x in ast.walk(todo.pop()):
            out.add(id(x))
            if isinstance(x, ast.Name) and x.id not in read:
                read.add(x.id)
                todo += values.get(x.id, [])
    return out


def redefined_call(project: PyProject, sym: Symbol, call: ast.Call) -> bool:
    """The callee of `call`, written in `sym`, may be more than one function."""
    name = _dotted_name(call.func)
    if not name:
        return False
    head, _, rest = name.partition(".")
    if sym.kind == "method" and head in ("self", "cls") and rest and "." not in rest:
        name = f"{sym.qualname.rpartition('.')[0]}.{rest}"
    here = project.at(sym.module, call, name)
    if project.redefined(here, name):
        return True
    # A verifier trusted by its bare name although a project file matches its import: which one runs is not proven.
    return bool(_VERIFY_LEAF.match(_leaf(name))) and project.resolve(here, name) is None \
        and project.resolve(here, name, True) is not None


def _deciders(node: ast.AST) -> list:
    """The expressions that decide whether `node` denies: tests, what a permission method returns, what runs in
    a `try` that has a handler, and whatever is assigned to a name one of these reads."""
    if isinstance(node, ast.Lambda):
        return [node.body]
    nodes = list(ast.walk(node))
    out = [n.test for n in nodes if isinstance(n, (ast.If, ast.While, ast.IfExp, ast.Assert))]
    out += [c for n in nodes if isinstance(n, ast.comprehension) for c in n.ifs]
    out += [st for n in nodes if isinstance(n, ast.Try) and n.handlers for st in n.body]
    if getattr(node, "name", "") in _PERMISSION_METHODS | {"test_func"}:
        out += [n.value for n in nodes if isinstance(n, ast.Return) and n.value is not None]
    values: dict = {}
    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
                        values.setdefault(x.id, []).append(n.value)
    read: set = set()
    todo = list(out)
    while todo:
        for x in ast.walk(todo.pop()):
            if isinstance(x, ast.Name) and x.id not in read:
                read.add(x.id)
                got = values.get(x.id, [])
                out += got
                todo += got
    return out


def _redefined_dependency(project: PyProject, sym: Symbol, deciders: list) -> bool:
    """A parameter that decides is filled by a FastAPI dependency (or its alias) with more than one meaning."""
    args = getattr(sym.node, "args", None)
    if args is None:
        return False
    read = {n.id for e in deciders for n in ast.walk(e) if isinstance(n, ast.Name)}
    positional = args.posonlyargs + args.args
    defaults = dict(zip((a.arg for a in reversed(positional)), reversed(args.defaults)))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    for a in [*positional, *args.kwonlyargs]:
        if a.arg not in read:
            continue
        exprs = [x for x in (a.annotation, defaults.get(a.arg)) if x is not None]
        alias = _dotted_name(a.annotation) if a.annotation is not None else None
        if alias:
            if project.redefined(sym.module, alias) or project.ambiguous(sym.module, alias) and any(
                    getattr(o, "kind", "") == "assign" for o in project.lookup(sym.module, alias)[2]):
                return True
            got = project.resolve(sym.module, alias)
            if got is not None and got.kind == "assign":
                exprs.append(got.node)
        for e in exprs:
            for c in ast.walk(e):
                if isinstance(c, ast.Call) and _leaf(_exc_name(c)) in ("Depends", "Security") and c.args:
                    name = _dotted_name(c.args[0])
                    if name and project.redefined(sym.module, name):
                        return True
    return False


def shaky(project: PyProject, sym: Symbol, depth: int = 3, _seen: Optional[set] = None) -> bool:
    """What `sym` decides on comes from a function, class or dependency that has more than one definition."""
    cache = project.__dict__.setdefault("_shaky_cache", {})
    key = (sym.module, id(sym.node), depth)
    if key in cache:
        return cache[key]
    seen = _seen if _seen is not None else set()
    if depth <= 0 or sym.kind == "assign" or sym in seen:
        return False
    seen.add(sym)
    if sym.kind == "class":
        methods = [find_method(project, sym, n) for n in sorted(_CLASS_ENTRY_METHODS | {"__init__", "test_func"})]
        got = any(m is not None and shaky(project, m, depth, seen) for m in methods)
    else:
        deciders = _deciders(sym.node)
        calls = [n for e in deciders for n in ast.walk(e) if isinstance(n, ast.Call)]
        got = any(redefined_call(project, sym, c) for c in calls) or _redefined_dependency(project, sym, deciders)
        if not got:
            for c in calls:
                target = resolve_call(project, sym, c)
                if target is not None and target.kind != "assign" and shaky(project, target, depth - 1, seen):
                    got = True
                    break
    cache[key] = got
    return got


def doubtful_bases(project: PyProject, cls: Symbol, _seen: Optional[set] = None) -> bool:
    """A base class of `cls`, at any distance, may be more than one class."""
    seen = _seen if _seen is not None else set()
    if cls in seen:
        return False
    seen.add(cls)
    for base in getattr(cls.node, "bases", []):
        name = _dotted_name(base)
        if not name:
            continue
        if project.ambiguous(cls.module, name) and not all(
                isinstance(o, str) and o.startswith(_LIBRARY_RESOURCES)
                for o in project.lookup(cls.module, name)[2]):
            return True
        parent = project.resolve(cls.module, name)
        if parent is not None and parent.kind == "class" and doubtful_bases(project, parent, seen):
            return True
    return False


def _own_strength(project: PyProject, sym: Symbol, sure: bool = False, mode: str = "",
                  sent: Optional[set] = None) -> Optional[str]:
    """`sent`: the nodes that reach the client (`_delivered`); an answer elsewhere denies nothing."""
    best: Optional[str] = None
    node = sym.node
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in _PERMISSION_METHODS:
        for r in ast.walk(node):
            if isinstance(r, ast.Return):
                v = r.value
                if not (isinstance(v, ast.Constant) and v.value is True):
                    return "strong"
    stack: list[tuple[ast.AST, bool]] = [(node, False)]
    while stack and best != "strong":
        n, in_handler = stack.pop()
        if not (sure and isinstance(n, ast.Call) and redefined_call(project, sym, n)
                or sent is not None and id(n) not in sent and _is_answer(n)):
            best = _max(best, _node_strength(project, sym, n, in_handler, mode == "blind"))
        child_in = in_handler or isinstance(n, ast.ExceptHandler)
        stack.extend((c, child_in) for c in ast.iter_child_nodes(n))
    return best


def deny_strength(project: PyProject, sym: Symbol, depth: int = 3,
                  _seen: Optional[set] = None, sure: bool = False, mode: str = "",
                  sent: Optional[bool] = None) -> Optional[str]:
    """Strongest deny evidence in `sym` or its resolved callees: "strong" (401/403,
    auth-shaped exception, login redirect, credential verifier), "weak" (any other
    raise or abort), or None. Cycle-safe and depth-limited. For classes only the
    request-entry methods (has_permission, dispatch, ...) are examined.
    `sure`: only what does not rest on a function or class with more than one definition.
    `mode` says what would be denied without a rule: "loose" reads callees whatever the call gives them,
    "blind" also reads an optional login as a login.
    `sent`: None counts every denial as written. True (a hook or middleware) and False (a FastAPI dependency,
    whose return value goes to the route) count an answer only where it reaches the client: raised, or, for
    True, returned by `sym`; a callee's returned answer only where the call of it is."""
    if depth <= 0:
        return None
    if _seen is None:  # asked again and again about the same helpers, so found once
        done = project.__dict__.setdefault("_deny_strength", {})
        key = (sym, id(sym.node), depth, sure, mode, sent)  # `sym` kept in the key, so its node's id stays its own
        if key not in done:
            done[key] = deny_strength(project, sym, depth, set(), sure, mode, sent)
        return done[key]
    seen = _seen
    mark = sym if sent is None else (sym, sent)
    if sym in seen or mark in seen:
        return None
    seen.add(mark)
    if sym.kind == "class":
        best: Optional[str] = None
        doubtful = sure and doubtful_bases(project, sym)
        for name in sorted(_CLASS_ENTRY_METHODS):
            m = find_method(project, sym, name)
            if m is not None and sure:
                own = f"{sym.qualname}.{name}"
                if doubtful and (m.module, m.qualname) != (sym.module, own) or project.redefined(sym.module, own):
                    continue
            if m is not None:
                best = _max(best, deny_strength(project, m, depth, seen, sure, mode, sent))
                if best == "strong":
                    break
        return best
    # Where the decision itself rests on a redefined callee, only an unconditional strict callee is sure.
    leaving = None if sent is None else _delivered(sym.node, sent)
    best = None if sure and shaky(project, sym) else _own_strength(project, sym, sure, mode, leaving)
    if best == "strong":
        return best
    if mode:
        targets = callees(project, sym)
    else:
        targets = called(project, sym)
    if sure:
        kept = {at_call(project, sym, n) for n in ast.walk(sym.node)
                if isinstance(n, ast.Call) and not redefined_call(project, sym, n)}
        targets = [c for c in targets if c in kept]
    handed: set = set()  # the callees whose answer this symbol passes on
    if sent is not None:
        handed = {at_call(project, sym, n) for n in ast.walk(sym.node) if isinstance(n, ast.Call) and id(n) in leaving}
    for callee in targets:
        # Only strong evidence propagates up from callees; a callee's bare raise/abort
        # says nothing about this symbol being a guard.
        passed = None if sent is None else callee in handed
        if callee.kind != "assign" \
                and deny_strength(project, callee, depth - 1, seen, sure, mode, passed) == "strong":
            return "strong"
    return best


def body_denies(project: PyProject, sym: Symbol, depth: int = 3, sure: bool = False, mode: str = "",
                skip: frozenset = frozenset(), sent: Optional[bool] = None) -> bool:
    """True when `sym` visibly denies requests: strong evidence (here or in a callee),
    or weak evidence (a bare raise/abort) in the symbol's own body when its name is
    strictly auth-shaped. Validators and 404 helpers that only raise are not guards."""
    s = deny_strength(project, sym, depth, set(skip), sure=sure, mode=mode, sent=sent)
    return s == "strong" or (s == "weak" and bool(_is_strict_auth_name(_leaf(sym.qualname))))


def reached(project: PyProject, sym: Symbol, depth: int = 3) -> list:
    """`sym` and the project callees within reach of it, each as its calls run it."""
    out = edge = [sym]
    for _ in range(depth):
        edge = [c for s in edge for c in called(project, s) if c.kind != "assign" and c not in out]
        out = out + list(dict.fromkeys(edge))
    return out


def switched(project: PyProject, sym: Symbol) -> bool:
    """A test that decides whether `sym` denies reads a setting the scan could not read."""
    return sym.kind != "assign" and any(getattr(s.node, "_unread", False) for s in reached(project, sym))


def gapped(project: PyProject, sym: Symbol) -> bool:
    """`sym` is read differently by the rules on arguments and optional logins than without them."""
    return sym.kind != "assign" and any(
        s.spec or any(isinstance(n, ast.Call) and optional_login(project, s.module, n) != "no"
                      for n in ast.walk(s.node))
        for s in reached(project, sym))


def unproven_order(project: PyProject, sym: Symbol) -> bool:
    """Every method the denial of the class `sym` rests on stands behind a base that was not read, which may
    define it first."""
    if sym.kind != "class":
        return False
    found = [find_method(project, sym, n) for n in sorted(_CLASS_ENTRY_METHODS)]
    denying = [m for m in found if m is not None and body_denies(project, m)]
    if not denying:
        return False
    order = linearise(project, sym)
    if order is None:
        return True

    def behind(m: Symbol) -> bool:
        owner = enclosing_class(project, m)
        return owner is None or owner != sym and unread_before(project, sym, owner)

    return all(map(behind, denying))


def leans(project: PyProject, sym: Symbol) -> bool:
    """Whether `sym` denies is not proven: its denial rests on a function, class or method with more than one
    definition."""
    if sym.kind == "assign":
        return False
    if sym.kind == "method" and project.redefined(sym.module, sym.qualname):
        return True
    if sym.kind == "class" and not body_denies(project, sym):
        init = find_method(project, sym, "__init__")
        if init is not None and body_denies(project, init):
            return doubtful_bases(project, sym) and init.qualname != f"{sym.qualname}.__init__" \
                or leans(project, init)
    if body_denies(project, sym, sure=True):
        return False
    return body_denies(project, sym) or shaky(project, sym)


def may_deny(project: PyProject, sym: Symbol, known: frozenset = frozenset(), depth: int = 3) -> bool:
    """`sym` denies under one of the meanings its callees and bases may have."""
    if sym.kind == "assign" or depth <= 0:
        return False
    if body_denies(project, sym):
        return True
    if sym.kind == "class":
        return any(name and project.ambiguous(sym.module, name)
                   and any_denies(project, sym.module, name, known, depth - 1)
                   for name in map(_dotted_name, getattr(sym.node, "bases", [])))
    for n in ast.walk(sym.node):
        if isinstance(n, ast.Call) and redefined_call(project, sym, n):
            name = _dotted_name(n.func)
            if any_denies(project, sym.module, name, known, depth - 1):
                return True
    return False


def any_denies(project: PyProject, module: str, dotted: str, known: frozenset = frozenset(),
               depth: int = 3) -> bool:
    """One of the things `dotted` may stand for denies."""
    for got in project.lookup(module, dotted)[2]:
        if isinstance(got, str):
            if got in known or _leaf(got) in known:
                return True
        elif got.kind != "assign":
            if may_deny(project, got, known, depth):
                return True
        elif _leaf(dotted) in known:
            return True
    return False


def doubted(guards: list) -> list:
    """The guards of a view whose name may stand for more than one view: none of them is proven to run."""
    return [Guard(g.name, "unknown", g.symbol, twice=True, lowered=True) if g.verdict == "protects" else g
            for g in guards]


def settle(project: PyProject, module: str, dotted: str, g: "Guard",
           known: frozenset = frozenset()) -> "Guard":
    """`g`, the verdict on the code that was read for `dotted`, checked against the other things it may be: a
    guard protects only when it is proven which code it is and that this code denies."""
    sym = g.symbol
    if g.verdict == "never" and project.by_ending(module, dotted):
        # a bare module name matched by the ending of a path alone: never a certain result
        return Guard(g.name, "unknown", sym, twice=True, was_never=True, lowered=g.lowered)
    if g.verdict == "protects":
        if project.ambiguous(module, dotted) or sym is not None and leans(project, sym):
            return Guard(g.name, "unknown", sym, twice=True, lowered=True)
        if sym is not None and unproven_order(project, sym):
            return Guard(g.name, "unknown", sym, lowered=True)
    elif g.verdict in ("never", "not_guard"):
        other = project.ambiguous(module, dotted) and any_denies(project, module, dotted, known)
        if other or sym is not None and sym.kind != "assign" and not body_denies(project, sym) \
                and may_deny(project, sym, known):
            return Guard(g.name, "unknown", sym, twice=True, was_never=g.verdict == "never", lowered=g.lowered)
    elif project.ambiguous(module, dotted):
        g.twice = True
    return g


@dataclass
class Guard:
    name: str
    verdict: str  # "protects" | "never" | "unknown" | "not_guard"
    symbol: Optional[Symbol] = None
    unread: bool = False  # unknown because part of it is in a project file that could not be parsed
    twice: bool = False  # unknown because it has more than one definition or file
    was_never: bool = False  # the definition that was read never denies, another one does
    # It would have been read as protecting, and a rule says that is not proven: rules that report on a
    # protected route still do, for review.
    lowered: bool = False
    switched: bool = False  # unknown because it depends on a setting the scan could not read


def unread_guard(name: str, symbol: Optional[Symbol] = None) -> Guard:
    return Guard(name, "unknown", symbol, True)


def _dotted_name(node: ast.AST) -> Optional[str]:
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join(reversed(names + [node.id]))


def rests_on_unparsed(project: PyProject, sym: Symbol, depth: int = 3, _seen: Optional[set] = None) -> bool:
    """`sym` may deny in a file that could not be parsed: a base class of it is there, or it (or a project
    callee) calls something there and one of the two is named like auth."""
    seen = _seen if _seen is not None else set()
    if not project.unparsed or depth <= 0 or sym in seen or sym.kind == "assign":
        return False
    seen.add(sym)
    for base in getattr(sym.node, "bases", []):
        d = _dotted_name(base)
        if not d:
            continue
        if project.unparsed_origin(sym.module, d):
            return True
        parent = project.resolve(sym.module, d)
        if parent is not None and parent.kind == "class" and rests_on_unparsed(project, parent, depth, seen):
            return True
    named = _is_strict_auth_name(_leaf(sym.qualname))
    for n in ast.walk(sym.node):
        d = _dotted_name(n.func) if isinstance(n, ast.Call) else None
        if d and project.unparsed_origin(sym.module, d) and (named or is_auth_named(project.qualify(sym.module, d))):
            return True
    return any(rests_on_unparsed(project, c, depth - 1, seen) for c in callees(project, sym))


# -- wiring that a file which did not parse may hold ------------------------------------------

UNREAD_SOURCE = " could not be parsed and may add a guard"
TWICE_SOURCE = " (it has more than one definition or file)"
SWITCH_SOURCE = " (it depends on a setting the scan could not read)"

_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*)((?:\w[\w.]*)?)[ \t]+import[ \t]+(\([^()]{0,4000}\)|[^\n#()]+)", re.MULTILINE)
_IMPORT = re.compile(r"^[ \t]*import[ \t]+(\w[\w., \t]*)", re.MULTILINE)


def _text_imports(project: PyProject, pf) -> set:
    """Parsed project modules the text of an unparsed file imports, read line by line."""
    here = pf.rel.replace("\\", "/").split("/")[:-1]
    found: set = set()

    def add(level: int, dotted: str) -> None:
        if level:
            parts = here[:len(here) - level + 1] + (dotted.split(".") if dotted else [])
            path = "/".join(parts)
            mod = project.module_for_rel(path + ".py") or project.module_for_rel(
                (path + "/" if path else "") + "__init__.py")
        else:
            mod = project.module(dotted)
        if mod is not None:
            found.add(mod.name)

    for m in _FROM.finditer(pf.text):
        level, base = len(m.group(1)), m.group(2)
        add(level, base)
        for item in m.group(3).strip("()").split(","):
            words = item.split()
            if words and words[0].isidentifier():
                add(level, f"{base}.{words[0]}" if base else words[0])
    for m in _IMPORT.finditer(pf.text):
        for item in m.group(1).split(","):
            words = item.split()
            if words:
                add(0, words[0])
    return found


def unread_wiring(project: PyProject, marker: re.Pattern) -> list:
    """(unparsed file, modules it imports, modules that import it) for each non-test file that did not parse
    and mentions `marker`."""
    cache = project.__dict__.setdefault("_unread_wiring", {})
    hit = cache.get(marker.pattern)
    if hit is None:
        files = [pf for pf in project.unparsed
                 if not env.is_test_file(pf.rel.replace("\\", "/")) and marker.search(mask_comments(pf.text, "hash"))]
        importers: dict = {id(pf): set() for pf in files}
        for mod in project.iter_modules() if files else ():
            targets = list(project._bindings.get(mod.name, {}).values()) + list(project._stars.get(mod.name, []))
            for target in targets:
                parts = target.split(".")
                for i in range(len(parts), 0, -1):
                    pf = project.unparsed_import(mod, ".".join(parts[:i]))
                    if pf is not None and id(pf) in importers:
                        importers[id(pf)].add(mod.name)
        hit = cache[marker.pattern] = [(pf, _text_imports(project, pf), importers[id(pf)]) for pf in files]
    return hit


def classify_guard(project: PyProject, module: str, dotted: str, known: set[str],
                   call: Optional[ast.Call]) -> Guard:
    """`call`: the guard is written as a call (a factory), whose arguments may switch its login off; None only
    for a bare name."""
    if _leaf(dotted) in PUBLIC_MARKERS:
        return Guard(dotted, "not_guard")
    return settle(project, module, dotted, _read_guard(project, module, dotted, known, call), frozenset(known))


def _read_guard(project: PyProject, module: str, dotted: str, known: set[str],
                call: Optional[ast.Call] = None) -> Guard:
    leaf = _leaf(dotted)
    sym = project.resolve(module, dotted, True)
    if sym is not None and sym.kind != "assign":
        run = sym
        if call is not None and sym.kind in ("function", "method"):
            run = callargs.specialise(project, sym, callargs.bind(project, None, module, call, sym))
        if body_denies(project, run):
            return Guard(dotted, "protects", run)
        if rests_on_unparsed(project, sym):
            return unread_guard(dotted, sym)
        lowered = body_denies(project, sym, mode="blind")
        # Denies only if a parameter is what the call does not give it: unknown, never "never denies".
        if optional_unread(project, run) or optional_unread(project, sym, loose=True) \
                or body_denies(project, sym, mode="loose"):
            return Guard(dotted, "unknown", run, lowered=lowered, switched=switched(project, run))
        return Guard(dotted, "never" if _is_strict_auth_name(_leaf(sym.qualname)) else "not_guard", run,
                     lowered=lowered)
    if project.unparsed_origin(module, dotted):
        return unread_guard(dotted, sym)
    if sym is not None:
        # Rebound in the project (e.g. `x = factory()`): its behaviour is not visible,
        # so a known library name must not be trusted here.
        if leaf in NON_AUTH_DECORATORS:
            return Guard(dotted, "not_guard", sym)
        return Guard(dotted, "unknown" if is_auth_named(leaf) else "not_guard", sym)
    if project.local_unresolved(module, dotted):
        # Imported from a local module the engine could not analyze (Python 2, newer
        # syntax, skipped directory): a known library name must not be trusted.
        if leaf in NON_AUTH_DECORATORS:
            return Guard(dotted, "not_guard")
        return Guard(dotted, "unknown" if (is_auth_named(leaf) or leaf in known or dotted in known) else "not_guard",
                     lowered=leaf in known or dotted in known)
    if leaf in known or dotted in known:
        return Guard(dotted, "protects")
    if leaf in NON_AUTH_DECORATORS:
        return Guard(dotted, "not_guard")
    if is_auth_named(leaf):
        return Guard(dotted, "unknown")
    return Guard(dotted, "not_guard")


@dataclass
class AuthResult:
    state: str
    source: str = ""
    unresolved: str = ""
    guards: list[Guard] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # names that are unknown because a file did not parse
    twice: list[str] = field(default_factory=list)  # names with more than one definition or file
    lowered: bool = False  # not protected only because a guard is not proven (`Guard.lowered`)
    switched: list[str] = field(default_factory=list)  # names that depend on a setting that was not read


def _join(names: list[str]) -> str:
    return ", ".join(dict.fromkeys(n for n in names if n))


def decide(route_guards: list[Guard], globals_: list[tuple[str, str]], lowered: bool = False) -> AuthResult:
    for g in route_guards:
        if g.verdict == "protects":
            return AuthResult(PROTECTED, source=f"@{g.name}", guards=list(route_guards))
    for verdict, source in globals_:
        if verdict == "protects":
            return AuthResult(PROTECTED, source=source, guards=list(route_guards))
    lowered = lowered or any(g.lowered or g.twice for g in route_guards) or any(TWICE_SOURCE in s for _v, s in globals_)
    unresolved = [g.name for g in route_guards if g.verdict == "unknown"]
    unresolved += [src for v, src in globals_ if v == "unknown"]
    if unresolved:
        unread = [g.name for g in route_guards if g.unread]
        unread += [src for _v, src in globals_ if src.endswith(UNREAD_SOURCE)]
        twice = [g.name for g in route_guards if g.twice]
        twice += [src.partition(TWICE_SOURCE)[0] for _v, src in globals_ if TWICE_SOURCE in src]
        switches = [g.name for g in route_guards if g.switched]
        switches += [src.partition(SWITCH_SOURCE)[0] for _v, src in globals_ if SWITCH_SOURCE in src]
        return AuthResult(UNKNOWN, unresolved=_join(unresolved), guards=list(route_guards), unread=unread,
                          twice=twice, lowered=lowered, switched=switches)
    return AuthResult(UNPROTECTED, guards=list(route_guards), lowered=lowered)


def apply(route: Route, result: AuthResult) -> None:
    route.meta["auth_state"] = result.state
    route.meta["auth_source"] = result.source
    if result.unresolved:
        route.meta["auth_unresolved"] = result.unresolved
    if result.unread:
        route.meta["auth_unread"] = result.unread
    if result.twice:
        route.meta["auth_twice"] = result.twice
    if result.lowered:
        route.meta["auth_lowered"] = True
    if result.switched:
        route.meta["auth_switch"] = result.switched
    route.auth_decorators = [g.name for g in result.guards if g.verdict == "protects"]


_SENSITIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def missing_auth_findings(routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    for route in routes:
        if route.explicit_access:
            continue
        state = route.meta.get("auth_state")
        if state not in (UNPROTECTED, UNKNOWN):
            continue
        severity = "medium" if route.meta.get("methods_unknown") \
            or _SENSITIVE_METHODS & {m.upper() for m in route.methods} else "low"
        if state == UNKNOWN:
            unresolved = route.meta.get("auth_unresolved", "")
            text = ("This route uses an auth-looking mechanism whose definition could not be "
                    f"read ({unresolved}), so whether it enforces authentication is unknown. "
                    "Confirm it actually denies unauthenticated requests.")
            if route.meta.get("via_wrapper"):
                seen = ", ".join(route.meta.get("auth_seen") or ())
                text = ("This route is registered through a project helper, so its login check could not be "
                        "confirmed" + (f" (seen: {seen})" if seen else "") + ". Confirm it actually denies "
                        "unauthenticated requests.")
            elif route.meta.get("auth_switch"):
                text = (f"A login check on this route ({_join(route.meta['auth_switch'])}) depends on a setting "
                        "the scan could not read, so whether it enforces authentication is unknown. Confirm that "
                        "it denies unauthenticated requests with the setting as deployed.")
            elif route.meta.get("auth_twice"):
                text = (f"A login check on this route ({_join(route.meta['auth_twice'])}) has more than one "
                        "definition or file that it may come from, so which code runs, and whether it denies, "
                        "is not proven. Confirm that the one that runs denies unauthenticated requests.")
            out.append(Finding(
                check_id="AUTH-001",
                severity=severity,
                title="Auth mechanism on route could not be resolved",
                description=text,
                file=route.file,
                line=route.line,
                route=route,
                confidence="REVIEW",
            ))
        else:
            out.append(Finding(
                check_id="AUTH-001",
                severity=severity,
                title="No recognized auth control detected on route",
                description=(
                    "No known auth decorator/middleware/dependency was found on this "
                    "route. Confirm whether it's intentionally public; if not, check "
                    "for auth enforced elsewhere (global middleware, gateway, base class)."
                ),
                file=route.file,
                line=route.line,
                route=route,
            ))
    return out


def never_denies_findings(guards: list[Guard], project: PyProject) -> list[Finding]:
    out: list[Finding] = []
    seen: set[Symbol] = set()
    for g in guards:
        sym = g.symbol
        if not (g.verdict == "never" or g.was_never) or sym is None or sym in seen:
            continue
        seen.add(sym)
        mod = project.module(sym.module)
        file = mod.pf.rel.replace("\\", "/") if mod else sym.module
        out.append(Finding(
            check_id="PY-AUTHZ-004",
            severity="high",
            title=f"Auth-named guard `{sym.qualname}` never denies a request",
            description=(
                f"`{sym.qualname}` is used as an access guard and its name suggests it "
                "enforces authentication or authorization, but its body (and the helpers it "
                "calls) never raises, aborts, redirects to login, or returns a 401/403. "
                "Routes relying on it are not actually protected."
            ),
            file=file,
            line=getattr(sym.node, "lineno", 1),
        ))
        if g.was_never:  # reported before, and still: but another definition of it does deny
            out[-1].confidence = "REVIEW"
            out[-1].description += " It has more than one definition or file, and another one does deny."
    return out
