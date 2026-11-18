"""Framework-neutral soundness analysis for global request guards (Flask
`before_request` hooks, FastAPI/Starlette middleware).

A global guard "protects" a route only when ALL of these hold; anything else makes
its effect on the route "unknown" (REVIEW), never "protected":

- every early exit that lets the request continue sits under a recognized literal
  exemption, or under a purely positive, server-side auth-state test;
- every deny is unconditional or conditioned on auth state, and is not inside a
  `try` whose broad handler swallows it or a `contextlib.suppress` block;
- the guard's module is reachable from the app it is registered on, and it is
  registered unconditionally at module top level.

The framework-specific leaves (what counts as "the request path", "server-side auth
state", "let the request continue") come in through a `Profile`.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Callable, Iterable, Optional

from checks.py import auth as pyauth
from checks.py.callgraph import callees, resolve_call
from checks.py.project import Symbol


def dotted_name(node: ast.AST) -> Optional[str]:
    # Local copy: importing languages.python from checks.py would be circular.
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None

_MUTATORS = frozenset({
    "add", "update", "append", "extend", "insert", "remove", "discard", "pop", "clear",
    "setdefault", "difference_update", "intersection_update", "symmetric_difference_update",
})
_NEG_ATTRS = frozenset({"is_anonymous", "anonymous", "is_guest", "guest", "is_public"})
BROAD_EXC = frozenset({"Exception", "BaseException", "HTTPException", "Unauthorized", "Forbidden"})
_KIND_FIELD = {"endpoint": "endpoints", "endpoint_prefix": "endpoint_prefixes",
               "path": "paths", "path_prefix": "path_prefixes"}


@dataclass(frozen=True)
class Profile:
    """Framework leaves for the soundness analysis."""
    scope_attr: Callable            # node -> canonical scope attribute name ("path", ...) or None
    scope_nodes: Callable           # root -> nodes that read route-dependent request data
    auth_leaf: Callable             # (project, module, node) -> node reads request auth state
    server_leaf: Callable           # (project, module, node, svars) -> server-side positive state
    proceed: Callable               # stmt -> a Return that lets the request continue
    verifier_prefixes: tuple = ()   # qualified-name prefixes of auth helpers
    broad_exc: frozenset = BROAD_EXC


@dataclass
class Exempt:
    endpoints: set = field(default_factory=set)
    endpoint_prefixes: set = field(default_factory=set)
    paths: set = field(default_factory=set)
    path_prefixes: set = field(default_factory=set)
    unresolved: bool = False


# -- literal resolution -----------------------------------------------------

def _mutated(project, module: str, name: str, defining: ast.AST) -> bool:
    mod = project.module(module)
    if mod is None:
        return True
    for n in ast.walk(mod.pf.tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUTATORS
                and dotted_name(n.func.value) == name):
            return True
        if isinstance(n, ast.AugAssign) and dotted_name(n.target) == name:
            return True
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n is not defining:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name) and x.id == name:
                        return True
    return False


def _resolve_literal(project, module: str, node: ast.AST):
    """(module, value node) for a name bound once to a module-level literal."""
    d = dotted_name(node)
    sym = project.resolve(module, d) if d else None
    if sym is None or sym.kind != "assign" or "." in sym.qualname:
        return None
    value = getattr(sym.node, "value", None)
    if value is None or _mutated(project, sym.module, sym.qualname, sym.node):
        return None
    return sym.module, value


def _str_set(project, module: str, node: ast.AST, depth: int = 0) -> Optional[list]:
    """A literal list/tuple/set of strings (directly, via set()/frozenset(), or a name)."""
    if depth > 4:
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return vals if len(vals) == len(node.elts) else None
    if (isinstance(node, ast.Call) and dotted_name(node.func) in ("set", "frozenset", "tuple", "list")
            and not node.keywords):
        if not node.args:
            return []
        return _str_set(project, module, node.args[0], depth + 1) if len(node.args) == 1 else None
    if isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_literal(project, module, node)
        return _str_set(project, hit[0], hit[1], depth + 1) if hit else None
    return None


def _str_scalar(project, module: str, node: ast.AST, depth: int = 0) -> Optional[list]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if depth < 3 and isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_literal(project, module, node)
        return _str_scalar(project, hit[0], hit[1], depth + 1) if hit else None
    return None


# -- exemption recognition --------------------------------------------------

def _term(project, module: str, t: ast.AST, prof: Profile):
    """One endpoint/path comparison -> (kind, negative, values, attr node) or None."""
    neg = False
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
        neg, t = True, t.operand
    if isinstance(t, ast.Compare) and len(t.ops) == 1:
        attr = prof.scope_attr(t.left)
        op, right = t.ops[0], t.comparators[0]
        if attr not in ("endpoint", "path"):
            return None
        if isinstance(op, (ast.In, ast.NotIn)):
            vals, op_neg = _str_set(project, module, right), isinstance(op, ast.NotIn)
        elif isinstance(op, (ast.Eq, ast.NotEq)):
            vals, op_neg = _str_scalar(project, module, right), isinstance(op, ast.NotEq)
        else:
            return None
        return None if vals is None else (attr, op_neg != neg, vals, t.left)
    if (isinstance(t, ast.Call) and isinstance(t.func, ast.Attribute) and t.func.attr == "startswith"
            and prof.scope_attr(t.func.value) in ("endpoint", "path") and len(t.args) == 1 and not t.keywords):
        vals = _str_scalar(project, module, t.args[0])
        if vals is None and isinstance(t.args[0], ast.Tuple):
            vals = _str_set(project, module, t.args[0])
        return None if vals is None else (prof.scope_attr(t.func.value) + "_prefix", neg, vals, t.func.value)
    return None


def _exit_only(body: list, prof: Profile) -> bool:
    ok = all(isinstance(s, (ast.Pass, ast.Assign)) or prof.proceed(s) for s in body)
    return ok and bool(body) and prof.proceed(body[-1])


def _recognize_if(project, module: str, node: ast.If, prof: Profile) -> Optional[list]:
    """The exemption terms an `if` expresses, or None when it is not a clean exemption.
    Positive: `if <endpoint/path match>: <proceed>`. Negative: the guarded branch only runs
    for endpoints/paths outside the literal set."""
    if node.orelse:
        return None
    t = node.test
    if isinstance(t, ast.BoolOp):
        terms = [_term(project, module, v, prof) for v in t.values]
        if isinstance(t.op, ast.Or):
            if all(x is not None and not x[1] for x in terms) and _exit_only(node.body, prof):
                return terms
            return None
        neg = [x for x in terms if x is not None and x[1]]
        return neg or None
    term = _term(project, module, t, prof)
    if term is None:
        return None
    if not term[1]:
        return [term] if _exit_only(node.body, prof) else None
    return [term]


# -- auth-state reads -------------------------------------------------------

AUTH_KEY = re.compile(r"(?i)auth|token|session|jwt|bearer|api[-_]?key|cookie")


def credential_read(node: ast.AST, is_request: Callable) -> bool:
    """request.headers[...] / .get(...) / request.cookies... with an auth-like literal key."""
    def src(n) -> bool:
        return isinstance(n, ast.Attribute) and n.attr in ("headers", "cookies") and is_request(n.value)
    key = None
    if isinstance(node, ast.Subscript) and src(node.value):
        key = node.slice
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
          and src(node.func.value) and node.args):
        key = node.args[0]
    return isinstance(key, ast.Constant) and isinstance(key.value, str) and bool(AUTH_KEY.search(key.value))

def _reads_auth(project, module: str, node: ast.AST, auth_vars: set, prof: Profile, depth: int = 2) -> bool:
    """True when `node` reads request authentication state."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in auth_vars:
            return True
        if prof.auth_leaf(project, module, n):
            return True
        if isinstance(n, ast.Call):
            d = dotted_name(n.func)
            if d:
                q = project.qualify(module, d)
                if pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]) or q in pyauth._VERIFY_QUALIFIED:
                    return True
                callee = project.resolve(module, d) if depth > 0 else None
                if callee is not None and callee.kind in ("function", "method") and any(
                        _reads_auth(project, callee.module, st, set(), prof, depth - 1)
                        for st in callee.node.body):
                    return True
    return False


def _assign_pairs(fn: ast.AST):
    for n in ast.walk(fn):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            yield (n.targets if isinstance(n, ast.Assign) else [n.target]), n.value
        elif isinstance(n, ast.NamedExpr):
            yield [n.target], n.value


def _auth_vars(project, module: str, fn: ast.AST, prof: Profile) -> set:
    names: set = set()
    for _ in range(3):
        for targets, value in _assign_pairs(fn):
            if _reads_auth(project, module, value, names, prof):
                names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _test_ok(project, module: str, test: ast.AST, auth_vars: set, prof: Profile) -> bool:
    """A condition made only of auth-state reads and recognized literal exemptions."""
    if isinstance(test, ast.BoolOp):
        return all(_test_ok(project, module, v, auth_vars, prof) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _test_ok(project, module, test.operand, auth_vars, prof)
    return _term(project, module, test, prof) is not None or _reads_auth(project, module, test, auth_vars, prof)


def verifier_call(project, module: str, call: ast.Call, prof: Profile) -> bool:
    d = dotted_name(call.func)
    if not d:
        return False
    q = project.qualify(module, d)
    return bool(pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]) or q in pyauth._VERIFY_QUALIFIED
                or q.startswith(prof.verifier_prefixes))


def _server_vars(project, module: str, fn: ast.AST, prof: Profile) -> set:
    names: set = set()
    for _ in range(3):
        for targets, value in _assign_pairs(fn):
            if prof.server_leaf(project, module, value, names) or any(
                    isinstance(c, ast.Call) and verifier_call(project, module, c, prof) for c in ast.walk(value)):
                names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def negative_attr(n: ast.AST) -> bool:
    """True when `n` mentions an anonymous/guest-style flag (never positive auth state)."""
    return any(isinstance(x, ast.Attribute) and x.attr in _NEG_ATTRS for x in ast.walk(n))


def _auth_proceed(project, module: str, test: ast.AST, svars: set, prof: Profile) -> bool:
    """A purely positive, server-side auth-state test: its true branch is the "authenticated,
    proceed" path. Negations, negative flags, client-controlled values and any non-auth
    operand disqualify it."""
    if isinstance(test, ast.BoolOp):
        return all(_auth_proceed(project, module, v, svars, prof) for v in test.values)
    if isinstance(test, ast.UnaryOp):
        return False
    if isinstance(test, ast.Compare):
        if not all(isinstance(o, (ast.IsNot, ast.NotEq)) for o in test.ops):
            return False
        if not all(isinstance(c, ast.Constant) and c.value is None for c in test.comparators):
            return False
        return prof.server_leaf(project, module, test.left, svars)
    return prof.server_leaf(project, module, test, svars)


def _suppresses(project, module: str, w: ast.AST) -> bool:
    for item in getattr(w, "items", []):
        e = item.context_expr
        if isinstance(e, ast.Call):
            d = dotted_name(e.func)
            if d and project.qualify(module, d).rpartition(".")[2] == "suppress":
                return True
    return False


def _tools(project, sym: Symbol, prof: Profile):
    """(denyish(node, in_handler), swallows(handler)) closures for the body of `sym`."""
    def call_denies(call: ast.Call) -> bool:
        if pyauth._call_strength(project, sym, call) is not None:
            return True
        callee = resolve_call(project, sym, call)
        return callee is not None and callee.kind != "assign" and pyauth.deny_strength(project, callee, 2) == "strong"

    def denyish(n: ast.AST, in_handler: bool) -> bool:
        if isinstance(n, ast.Call):
            return call_denies(n)
        if isinstance(n, (ast.Raise, ast.Return)):
            return pyauth._node_strength(project, sym, n, in_handler) is not None
        return False

    def swallows(h: ast.ExceptHandler) -> bool:
        types = h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
        broad = any(t is None or (dotted_name(t) or "").rpartition(".")[2] in prof.broad_exc for t in types)
        return broad and not any(isinstance(x, ast.Raise) or denyish(x, True) for st in h.body for x in ast.walk(st))

    return denyish, swallows


def hook_sound(project, module: str, sym: Symbol, positive_exits: set, prof: Profile) -> bool:
    """Existence of a deny is not enough: a guard protects only when every non-denying early
    exit sits under a literal exemption (or a positive server-side auth test) and every deny is
    unconditional or conditioned on auth state (never on the method, a config flag, the client
    address, ...), and is not swallowed by a broad except or `contextlib.suppress`."""
    fn = sym.node
    auth_vars = _auth_vars(project, module, fn, prof)
    svars = _server_vars(project, module, fn, prof)
    tail = fn.body[-1] if getattr(fn, "body", None) else None

    denyish, swallows = _tools(project, sym, prof)

    def visit(n: ast.AST, conds: list, bad: bool, in_handler: bool, exit_ok: bool = False) -> bool:
        if denyish(n, in_handler):
            if bad or not all(_test_ok(project, module, c.test, auth_vars, prof) for c in conds):
                return False
        elif (isinstance(n, ast.Return) and n is not tail and id(n) not in positive_exits and not exit_ok
              and not any(denyish(c, in_handler) for c in ast.walk(n))):
            return False
        if isinstance(n, ast.If):
            body_ok = exit_ok or _auth_proceed(project, module, n.test, svars, prof)
            return (visit(n.test, conds, bad, in_handler, exit_ok)
                    and all(visit(c, conds + [n], bad, in_handler, body_ok) for c in n.body)
                    and all(visit(c, conds + [n], bad, in_handler, exit_ok) for c in n.orelse))
        if isinstance(n, ast.Try):
            swallow = any(swallows(h) for h in n.handlers)
            return (all(visit(c, conds, bad or swallow, in_handler, exit_ok) for c in n.body)
                    and all(visit(c, conds, bad, in_handler, exit_ok)
                            for c in [*n.handlers, *n.orelse, *n.finalbody]))
        if isinstance(n, (ast.With, ast.AsyncWith)) and _suppresses(project, module, n):
            return (all(visit(i, conds, bad, in_handler, exit_ok) for i in n.items)
                    and all(visit(c, conds, True, in_handler, exit_ok) for c in n.body))
        if isinstance(n, ast.BoolOp):
            return all(visit(v, conds + [SimpleNamespace(test=w) for w in n.values[:i]], bad, in_handler, exit_ok)
                       for i, v in enumerate(n.values))
        nb = bad or isinstance(n, (ast.While, ast.For, ast.AsyncFor, ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.Lambda, ast.IfExp))
        nh = in_handler or isinstance(n, ast.ExceptHandler)
        return all(visit(c, conds, nb, nh, exit_ok) for c in ast.iter_child_nodes(n))

    return all(visit(st, [], False, False) for st in fn.body)


def scan_exempt(project, module: str, sym: Symbol, prof: Profile) -> Exempt:
    """Literal exemptions of a guard, with `unresolved` set whenever it is not provably sound
    or branches on the route in a way that is not readable."""
    ex = Exempt()
    consumed: set = set()
    positive_exits: set = set()
    for node in ast.walk(sym.node):
        if isinstance(node, ast.If):
            terms = _recognize_if(project, module, node, prof) or []
            for kind, _neg, vals, attr in terms:
                getattr(ex, _KIND_FIELD[kind]).update(vals)
                consumed.add(id(attr))
            if terms and not terms[0][1]:
                positive_exits.update(id(r) for st in node.body for r in ast.walk(st) if isinstance(r, ast.Return))
    if not hook_sound(project, module, sym, positive_exits, prof) or not real_auth(project, module, sym, prof):
        ex.unresolved = True
    if any(id(n) not in consumed for n in prof.scope_nodes(sym.node)):
        ex.unresolved = True
    # Helpers the guard calls may branch on the route in ways that are not readable.
    stack, seen = [(sym, 3)], {sym}
    while stack and not ex.unresolved:
        cur, depth = stack.pop()
        for callee in (callees(project, cur) if depth > 0 else []):
            if callee in seen or callee.kind == "assign":
                continue
            seen.add(callee)
            if any(True for _ in prof.scope_nodes(callee.node)):
                ex.unresolved = True
                break
            stack.append((callee, depth - 1))
    return ex


# -- reachability -----------------------------------------------------------

def module_imports(project, name: str) -> set:
    """Project modules `name` imports (each import also loads its parent packages)."""
    mod = project.module(name)
    if mod is None:
        return set()
    targets = list(project._bindings.get(mod.name, {}).values()) + list(project._stars.get(mod.name, []))
    for n in ast.walk(mod.pf.tree):
        if isinstance(n, ast.Import):
            targets += [a.name for a in n.names]
    out: set = set()
    for t in targets:
        parts = t.split(".")
        for i in range(len(parts), 0, -1):
            m = project.module(".".join(parts[:i]))
            if m is not None:
                out.add(m.name)
    return out


def reachable(project, roots: Iterable) -> set:
    seen: set = set()
    stack = [r for r in roots if r]
    while stack:
        m = stack.pop()
        if m in seen:
            continue
        seen.add(m)
        stack.extend(module_imports(project, m) - seen)
    return seen


def top_level_ids(tree: ast.AST) -> tuple[set, set]:
    """(ids of module-body statements, ids of module-body expression-statement calls)."""
    body = tree.body
    return ({id(st) for st in body},
            {id(st.value) for st in body if isinstance(st, ast.Expr)})


# -- route/path matching ----------------------------------------------------

_PARAM = re.compile(r"<([^>]*)>|\{([^}]*)\}")
_PARAM_START = re.compile(r"[<{]")


def _route_regex(path: str):
    out, i = [], 0
    for m in _PARAM.finditer(path):
        out.append(re.escape(path[i:m.start()]))
        g = m.group(1) if m.group(1) is not None else m.group(2)
        out.append(r".+" if g.startswith("path:") or g.endswith(":path") else r"[^/]+")
        i = m.end()
    out.append(re.escape(path[i:]))
    return re.compile("".join(out))


def _norm_path(p: str) -> str:
    return p.rstrip("/") or "/"


def path_match(route_path: str, lit: str) -> str:
    if route_path == "?":
        return "maybe"
    if _norm_path(route_path) == _norm_path(lit):
        return "yes"
    if _PARAM.search(route_path):
        rx = _route_regex(_norm_path(route_path))
        if rx.fullmatch(_norm_path(lit)) or rx.fullmatch(lit):
            return "yes"
    return "no"


def prefix_match(route_path: str, prefix: str) -> str:
    if route_path == "?":
        return "maybe"
    m = _PARAM_START.search(route_path)
    static = route_path[:m.start()] if m else route_path
    if not _PARAM_START.search(route_path[:len(prefix)]) and route_path.startswith(prefix):
        return "yes"
    if m and prefix.startswith(static):
        return "maybe"
    return "no"


# -- soundness of resolved guards (route decorators, FastAPI dependencies) -----

_NONAUTH_PREFIXES = ("os.environ", "os.getenv", "app.config", "current_app.config", "app.debug",
                     "request.method", "request.url.path", "request.path", "settings", "config")
_NONAUTH_NAMES = frozenset({"settings", "config", "DEBUG", "environ", "getenv"})


def _reads_nonauth(project, module: str, expr: ast.AST) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and n.id in _NONAUTH_NAMES:
            return True
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = dotted_name(n)
            if d and any(d == p or d.startswith(p + ".") for p in _NONAUTH_PREFIXES):
                return True
            if d and project.qualify(module, d).startswith(("os.environ", "os.getenv", "django.conf.settings")):
                return True
    return False


def _nonauth_test(project, module: str, test: ast.AST, prof: Profile) -> bool:
    """True when a deny condition depends on non-auth state (env, config, method, path)."""
    if isinstance(test, ast.BoolOp):
        return any(_nonauth_test(project, module, v, prof) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _nonauth_test(project, module, test.operand, prof)
    if _term(project, module, test, prof) is not None:
        return False
    return _reads_nonauth(project, module, test)


_ENTRY = pyauth._CLASS_ENTRY_METHODS | frozenset({"__init__"})


def guard_sound(project, sym: Symbol, prof: Profile, depth: int = 2, _seen: Optional[set] = None) -> bool:
    """A resolved guard that visibly denies is only trusted when no deny can be swallowed
    (broad except that neither re-raises nor denies, `contextlib.suppress`) and no deny sits
    under a condition on non-auth state (env, config, request method/path). Conditions on the
    guard's own parameters and locals derived from them are fine."""
    seen = _seen if _seen is not None else set()
    if sym in seen or sym.kind == "assign":
        return True
    seen.add(sym)
    if sym.kind == "class":
        from checks.py.callgraph import find_method
        return all(guard_sound(project, m, prof, depth, seen)
                   for m in (find_method(project, sym, n) for n in sorted(_ENTRY)) if m is not None)
    fn = sym.node
    denyish, swallows = _tools(project, sym, prof)
    module = sym.module

    def visit(n: ast.AST, conds: list, bad: bool, in_handler: bool) -> bool:
        if denyish(n, in_handler):
            if bad or any(_nonauth_test(project, module, c.test, prof) for c in conds):
                return False
        if isinstance(n, ast.If):
            return (visit(n.test, conds, bad, in_handler)
                    and all(visit(c, conds + [n], bad, in_handler) for c in n.body)
                    and all(visit(c, conds + [n], bad, in_handler) for c in n.orelse))
        if isinstance(n, ast.Try):
            swallow = any(swallows(h) for h in n.handlers)
            return (all(visit(c, conds, bad or swallow, in_handler) for c in n.body)
                    and all(visit(c, conds, bad, in_handler) for c in [*n.handlers, *n.orelse, *n.finalbody]))
        if isinstance(n, (ast.With, ast.AsyncWith)) and _suppresses(project, module, n):
            return (all(visit(i, conds, bad, in_handler) for i in n.items)
                    and all(visit(c, conds, True, in_handler) for c in n.body))
        if isinstance(n, ast.BoolOp):
            return all(visit(v, conds + [SimpleNamespace(test=w) for w in n.values[:i]], bad, in_handler)
                       for i, v in enumerate(n.values))
        if isinstance(n, ast.IfExp):
            return (visit(n.test, conds, bad, in_handler)
                    and visit(n.body, conds + [SimpleNamespace(test=n.test)], bad, in_handler)
                    and visit(n.orelse, conds + [SimpleNamespace(test=n.test)], bad, in_handler))
        nh = in_handler or isinstance(n, ast.ExceptHandler)
        return all(visit(c, conds, bad, nh) for c in ast.iter_child_nodes(n))

    if not all(visit(st, [], False, False) for st in getattr(fn, "body", [])):
        return False
    if depth > 0:
        for callee in callees(project, sym):
            if (callee.kind in ("function", "method") and pyauth.deny_strength(project, callee, 2) == "strong"
                    and not guard_sound(project, callee, prof, depth - 1, seen)):
                return False
    return True


def gate(project, guard, prof: Profile):
    """Downgrade a resolved "protects" guard to "unknown" unless its body is sound."""
    sym = guard.symbol
    if guard.verdict == "protects" and sym is not None and not guard_sound(project, sym, prof):
        return pyauth.Guard(guard.name, "unknown", sym)
    return guard


def real_auth(project, module: str, sym: Symbol, prof: Profile, depth: int = 2, _seen: Optional[set] = None) -> bool:
    """A hook/middleware must verify something: a verifier call (`verify_token`, `jwt.decode`,
    ...) or a read of server-side auth state, here or in a resolved callee. Header/cookie
    presence alone is not authentication."""
    seen = _seen if _seen is not None else set()
    if sym in seen:
        return False
    seen.add(sym)
    fn = sym.node
    svars = _server_vars(project, module, fn, prof)
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and verifier_call(project, module, n, prof):
            return True
        if prof.server_leaf(project, module, n, svars):
            return True
    if depth > 0:
        for callee in callees(project, sym):
            if (callee.kind in ("function", "method")
                    and real_auth(project, callee.module, callee, prof, depth - 1, seen)):
                return True
    return False
