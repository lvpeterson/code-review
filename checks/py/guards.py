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
from checks.py import callargs
from checks.py.callgraph import call_name, callees, find_method, resolve_call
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
    plain_params: bool = False      # plain (non Depends) parameters are bound from the request
    alias_leaf: Optional[Callable] = None  # value -> names bound to it alias the request's user object
    broad_exc: frozenset = BROAD_EXC


@dataclass
class Exempt:
    endpoints: set = field(default_factory=set)
    endpoint_prefixes: set = field(default_factory=set)
    paths: set = field(default_factory=set)
    path_prefixes: set = field(default_factory=set)
    unresolved: bool = False
    twice: bool = False  # unresolved because part of it has more than one definition or file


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
    """Locals that read auth state; like `_server_vars`, only when every binding of the name does."""
    grouped: dict = {}
    for name, value in _bindings(fn):
        grouped.setdefault(name, []).append(value)
    names: set = set()
    for _ in range(4):
        new = {n for n, vals in grouped.items()
               if all(v is not None and _reads_auth(project, module, v, names, prof) for v in vals)}
        if new == names:
            break
        names = new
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
    if not d or project.redefined(module, d):
        return False
    q = project.qualify(module, d)
    return bool(pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]) or q in pyauth._VERIFY_QUALIFIED
                or q.startswith(prof.verifier_prefixes))


def _gates_caller(project, module: str, call: ast.Call, prof: Profile) -> bool:
    """A verifier call that, written as a statement, stops an anonymous caller. flask_jwt_extended's
    getters give None after an optional check, so only its verifiers count."""
    if not verifier_call(project, module, call, prof) or pyauth._is_unverified(call):
        return False
    q = project.qualify(module, dotted_name(call.func) or "")
    return not q.startswith("flask_jwt_extended.") or bool(pyauth._VERIFY_LEAF.match(q.rpartition(".")[2]))


def _bindings(fn: ast.AST, nodes: Optional[list] = None, stored_only: bool = False):
    """(name, value or None) for every binding of a local name in `fn` (or in `nodes`): assignments (value given only
    for a plain `name = value`), augmented/walrus/annotated assignments, tuple unpacking, for/with/
    except targets and comprehension targets (no value: never evidence). `stored_only`: `x.a = 1` and `x[0] = 1`
    change an object, not what `x` holds, and are left out."""
    def names(t):
        return [x.id for x in ast.walk(t) if isinstance(x, ast.Name)
                and (not stored_only or isinstance(x.ctx, ast.Store))]

    for n in ast.walk(fn) if nodes is None else nodes:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    yield t.id, n.value
                else:
                    for nm in names(t):
                        yield nm, None
        elif isinstance(n, ast.AnnAssign):
            for nm in names(n.target):
                yield nm, n.value if isinstance(n.target, ast.Name) else None
        elif isinstance(n, ast.AugAssign):
            for nm in names(n.target):
                yield nm, None
        elif isinstance(n, ast.NamedExpr):
            yield n.target.id, n.value
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            for nm in names(n.target):
                yield nm, None
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None:
                    for nm in names(item.optional_vars):
                        yield nm, None
        elif isinstance(n, ast.ExceptHandler) and n.name:
            yield n.name, None


def _const_bypass(v: ast.AST) -> bool:
    """`x or True`, `a if arg else True`: a constant branch/operand makes the value non-evidence."""
    for n in ast.walk(v):
        if isinstance(n, ast.BoolOp) and any(isinstance(x, ast.Constant) for x in n.values):
            return True
        if isinstance(n, ast.IfExp) and (isinstance(n.body, ast.Constant) or isinstance(n.orelse, ast.Constant)):
            return True
    return False


def _server_vars(project, module: str, fn: ast.AST, prof: Profile) -> set:
    """Locals that hold server-side auth state. A name qualifies only when EVERY binding of it in the
    function is itself server evidence (`ok = request.user.is_authenticated; ok = True` does not)."""
    grouped: dict = {}
    for name, value in _bindings(fn):
        grouped.setdefault(name, []).append(value)
    names: set = set()
    for _ in range(4):
        new: set = set()
        for name, values in grouped.items():
            if all(v is not None and not _const_bypass(v) and (prof.server_leaf(project, module, v, names) or any(
                    isinstance(c, ast.Call) and verifier_call(project, module, c, prof) for c in ast.walk(v)))
                   for v in values):
                new.add(name)
            elif (prof.alias_leaf is not None
                  and all(v is not None and prof.alias_leaf(v) for v in values)):
                # `user = request.user`: attribute reads on `user` are auth state, `user` alone is not.
                new.add("." + name)
        if new == names:
            break
        names = new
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


def _library(project, module: str, e: ast.expr, depth: int = 5) -> bool:
    """`e` is read from an installed library, and is not `suppress`: a name imported from one, or what such a
    name makes."""
    while isinstance(e, ast.Call) or isinstance(e, ast.Attribute) and not dotted_name(e):
        e = e.func if isinstance(e, ast.Call) else e.value
    written = dotted_name(e)
    if not written or depth <= 0:
        return False
    here = project.at(module, e, written)
    full = project.qualify(here, written).split(".")
    if full[-1] == "suppress":
        return False
    parts = written.split(".")
    for i in range(len(parts), 0, -1):
        sym = project.resolve(here, ".".join(parts[:i]))
        if sym is not None:
            value = getattr(sym.node, "value", None) if sym.kind == "assign" else None
            return value is not None and _library(project, sym.module, value, depth - 1)
    if written == "open":
        return True
    return project.binding(here, parts[0]) is not None and not project.local_unresolved(here, written) \
        and not any(project.module(".".join(full[:i])) for i in range(1, len(full)))


def _lets_through(project, module: str, e: ast.expr, depth: int = 3) -> bool:
    """The context manager `e` cannot end what is raised inside it: a library's, or a project one that is
    proven to hand the exception on."""
    written = dotted_name(e.func if isinstance(e, ast.Call) else e)
    if not written:
        return _library(project, module, e)
    here = project.at(module, e, written)
    if project.ambiguous(here, written):
        return False
    sym = project.resolve(here, written)
    if sym is None:
        return _library(project, module, e)
    if depth <= 0:
        return False
    if sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        return isinstance(value, (ast.Call, ast.Name, ast.Attribute)) \
            and _lets_through(project, sym.module, value, depth - 1)

    def returned(fn: ast.AST) -> list:
        return [n.value for n in ast.walk(fn) if isinstance(n, ast.Return)]

    if sym.kind == "class":
        exits = [m for m in (find_method(project, sym, n) for n in ("__exit__", "__aexit__")) if m is not None]
        return bool(exits) and all(v is None or isinstance(v, ast.Constant) and not v.value
                                   for m in exits for v in returned(m.node))
    fn = sym.node
    if not any((dotted_name(d) or "").rpartition(".")[2] in ("contextmanager", "asynccontextmanager")
               for d in fn.decorator_list):
        made = returned(fn)
        return bool(made) and all(isinstance(v, ast.Call) and _lets_through(project, sym.module, v, depth - 1)
                                  for v in made)

    def yields(n: ast.AST) -> bool:
        return any(isinstance(x, (ast.Yield, ast.YieldFrom)) for x in ast.walk(n))

    def handed_on(n: ast.AST) -> bool:
        if not yields(n):
            return True
        if isinstance(n, ast.Try):
            if any(yields_in(n.body) and not (isinstance(h.body[-1], ast.Raise)
                                              and not any(isinstance(x, ast.Return) for x in ast.walk(h)))
                   for h in n.handlers):
                return False
            if any(isinstance(x, (ast.Return, ast.Break, ast.Continue)) for st in n.finalbody for x in ast.walk(st)):
                return False
        if isinstance(n, (ast.With, ast.AsyncWith)) and _may_end(project, sym.module, n, depth - 1):
            return False
        return all(map(handed_on, ast.iter_child_nodes(n)))

    def yields_in(stmts: list) -> bool:
        return any(map(yields, stmts))

    return yields(fn) and all(map(handed_on, fn.body))


def _may_end(project, module: str, w: ast.AST, depth: int = 3, sym: Optional[Symbol] = None) -> bool:
    """What is raised inside the `with` statement `w` may end there."""
    if _suppresses(project, module, w):
        return True
    if all(_lets_through(project, module, i.context_expr, depth) for i in w.items):
        return False
    if sym is not None:
        _ended(project).add(sym)
    return True


def _ends(body: list, refuses) -> Optional[bool]:
    """True: every path through `body` raises or denies. False: a path leaves it without. None: it runs on."""
    for st in body:
        if isinstance(st, ast.Raise):
            return True
        if isinstance(st, ast.Return):
            return refuses(st.value)
        if isinstance(st, (ast.Continue, ast.Break)):
            return False
        if isinstance(st, ast.Expr):
            v = st.value.value if isinstance(st.value, ast.Await) else st.value
            if isinstance(v, ast.Call) and refuses(v, True):
                return True
        elif isinstance(st, ast.If):
            arms = _ends(st.body, refuses), _ends(st.orelse, refuses)
            if False in arms:
                return False
            if arms == (True, True):
                return True
        elif any(isinstance(n, (ast.Continue, ast.Break)) or isinstance(n, ast.Return) and not refuses(n.value)
                 for n in ast.walk(st)):
            return False
    return None


_ERROR_NAME = re.compile(r"^HTTP_[45]\d\d(_\w+)?$")


def _error_code(v: ast.AST) -> bool:
    if isinstance(v, ast.Constant):
        return type(v.value) is int and 400 <= v.value < 600
    return isinstance(v, ast.Attribute) and bool(_ERROR_NAME.match(v.attr))


def _tools(project, sym: Symbol, prof: Profile, sent: Optional[bool] = None):
    """(denyish(node, in_handler), swallows(handler, the body it guards), leaves(finally body), refuses(value),
    passed(call)) closures for the body of `sym`. `sent`: as in `auth.deny_strength`; an answer that is not sent
    denies nothing."""
    leaving = None if sent is None else pyauth._delivered(sym.node, sent)

    def unsent(n: ast.AST) -> bool:
        return leaving is not None and id(n) not in leaving and (isinstance(n, ast.Tuple) or pyauth._is_answer(n))

    def passed(call: ast.Call) -> Optional[bool]:
        """The `sent` a callee of `sym` is read with."""
        return None if leaving is None else id(call) in leaving

    def call_denies(call: ast.Call) -> bool:
        if pyauth._call_strength(project, sym, call) is not None and not unsent(call):
            return True
        callee = pyauth.at_call(project, sym, call)
        if pyauth.optional_login(project, sym.module, call) != "no":
            return False
        return callee is not None and callee.kind != "assign" \
            and pyauth.deny_strength(project, callee, 2, sent=passed(call)) == "strong" \
            and not _softly(project, callee, prof, passed(call))

    def denyish(n: ast.AST, in_handler: bool) -> bool:
        if isinstance(n, ast.Call):
            return call_denies(n)
        if isinstance(n, (ast.Raise, ast.Return)):
            return pyauth._node_strength(project, sym, n, in_handler) is not None and not unsent(n)
        return False

    def refuses(v: Optional[ast.AST], statement: bool = False) -> bool:
        """`v`, called on its own (`statement`) or returned, denies or answers with an error."""
        if isinstance(v, ast.Await):
            v = v.value
        if v is None:
            return False
        if isinstance(v, ast.Call):
            if denyish(v, True):
                return True
            if statement or unsent(v):
                return False
            if pyauth._leaf(dotted_name(v.func) or "") in pyauth._REDIRECTS:
                return True
            return any(map(_error_code, [*v.args, *(k.value for k in v.keywords
                                                    if k.arg in ("status", "status_code", "code"))]))
        return isinstance(v, ast.Tuple) and not unsent(v) and any(map(_error_code, v.elts))

    def may_skip(n: ast.AST) -> bool:
        """`n` may leave the body by an exception of the project's own, past a check that follows."""
        return isinstance(n, (ast.Raise, ast.Assert)) \
            or isinstance(n, ast.Call) and resolve_call(project, sym, n) is not None

    def swallows(h: ast.ExceptHandler, guarded: list) -> int:
        """A handler ends a denial unless it is proven to raise or deny on every path, whatever it catches. 0: it
        is proven. 2: what is denied in the body goes unheard. 1: a narrow handler that neither raises nor
        denies, around a body with no raise and no project call: a denial in the body is no evidence, and one that
        follows the `try` still counts (an optional login, then a real check)."""
        if _ends(h.body, refuses) is True:
            return 0
        types = h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
        broad = any(t is None or (dotted_name(t) or "").rpartition(".")[2] in prof.broad_exc for t in types)
        raises = any(isinstance(x, ast.Raise) or denyish(x, True) for st in h.body for x in ast.walk(st))
        if not (raises or broad or any(may_skip(x) for st in guarded for x in ast.walk(st))):
            return 1
        if raises or not broad:
            _ended(project).add(sym)
        return 2

    def leaves(final: list) -> bool:
        if _ends(final, refuses) is not False:
            return False
        _ended(project).add(sym)
        return True

    return denyish, swallows, leaves, refuses, passed


def hook_sound(project, module: str, sym: Symbol, positive_exits: set, prof: Profile) -> bool:
    """Existence of a deny is not enough: a guard protects only when every non-denying early
    exit sits under a literal exemption (or a positive server-side auth test) and every deny is
    unconditional or conditioned on auth state (never on the method, a config flag, the client
    address, ...), and is not swallowed by a broad except or `contextlib.suppress`."""
    fn = sym.node
    auth_vars = _auth_vars(project, module, fn, prof)
    svars = _server_vars(project, module, fn, prof)
    tail = fn.body[-1] if getattr(fn, "body", None) else None

    denyish, swallows, leaves = _tools(project, sym, prof)[:3]
    groups: list = []
    soft = 0  # inside a `try` of which a narrow handler ends a denial

    def visit(n: ast.AST, conds: list, bad: bool, in_handler: bool, exit_ok: bool = False) -> bool:
        nonlocal soft
        if denyish(n, in_handler):
            if bad or not all(_test_ok(project, module, c.test, auth_vars, prof) for c in conds):
                return False
            if not soft:
                groups.append(list(conds))
        elif (isinstance(n, ast.Return) and n is not tail and id(n) not in positive_exits and not exit_ok
              and not any(denyish(c, in_handler) for c in ast.walk(n))):
            return False
        if isinstance(n, ast.If):
            body_ok = exit_ok or _auth_proceed(project, module, n.test, svars, prof)
            return (visit(n.test, conds, bad, in_handler, exit_ok)
                    and all(visit(c, conds + [SimpleNamespace(test=n.test, neg=False)], bad, in_handler, body_ok)
                            for c in n.body)
                    and all(visit(c, conds + [SimpleNamespace(test=n.test, neg=True)], bad, in_handler, exit_ok)
                            for c in n.orelse))
        if isinstance(n, ast.Try):
            level = max([swallows(h, n.body) for h in n.handlers] + [2 * leaves(n.finalbody)])
            soft += level == 1
            ok = all(visit(c, conds, bad or level == 2, in_handler, exit_ok) for c in n.body)
            soft -= level == 1
            for h in n.handlers:  # a denial in one is no evidence where another lets the request through
                other = leaves(n.finalbody) or any(swallows(o, n.body) for o in n.handlers if o is not h)
                soft += other
                ok = ok and visit(h, conds, bad, in_handler, exit_ok)
                soft -= other
            return ok and all(visit(c, conds, bad, in_handler, exit_ok) for c in [*n.orelse, *n.finalbody])
        if isinstance(n, (ast.With, ast.AsyncWith)) and _may_end(project, module, n, sym=sym):
            return (all(visit(i, conds, bad, in_handler, exit_ok) for i in n.items)
                    and all(visit(c, conds, True, in_handler, exit_ok) for c in n.body))
        if isinstance(n, ast.BoolOp):
            neg = isinstance(n.op, ast.Or)
            return all(visit(v, conds + [SimpleNamespace(test=w, neg=neg) for w in n.values[:i]], bad, in_handler, exit_ok)
                       for i, v in enumerate(n.values))
        nb = bad or isinstance(n, (ast.While, ast.For, ast.AsyncFor, ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.Lambda, ast.IfExp))
        nh = in_handler or isinstance(n, ast.ExceptHandler)
        return all(visit(c, conds, nb, nh, exit_ok) for c in ast.iter_child_nodes(n))

    if not all(visit(st, [], False, False) for st in fn.body):
        return False
    # Compositional evidence (see `_Ev`): a deny must fire whenever the caller is anonymous (literal
    # exemptions are accounted for separately), or the hook must call a verifier that raises.
    ev = _Ev(project, sym, prof, _req_vars(fn, _request_params(fn)),
             exempt=lambda t: _term(project, module, t, prof) is not None)
    _evidence_vars(ev)
    return (any(all(ev.cond_fires(c.test, c.neg) for c in g) for g in groups)
            or _guard_gates(project, sym, prof, fn))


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
    if pyauth.leans(project, sym):
        ex.unresolved = ex.twice = True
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
            m = project.module_for_import(name, ".".join(parts[:i]))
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


def unread_sources(project, mods: set, marker) -> list:
    """Files that did not parse, mention `marker`, and are linked by imports to one of `mods`: they import
    it, or a module that reaches it imports them. A guard they register cannot be read."""
    files = pyauth.unread_wiring(project, marker)
    if not files or not mods:
        return []
    below = reachable(project, mods)
    cache = project.__dict__.setdefault("_reach", {})

    def reach(name: str) -> set:
        if name not in cache:
            cache[name] = reachable(project, [name])
        return cache[name]

    return [pf.rel + pyauth.UNREAD_SOURCE for pf, imports, importers in files
            if any(mods & reach(n) for n in imports) or any(p in below or mods & reach(p) for p in importers)]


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
                     "request.method", "request.url.path", "request.path", "request.path_info",
                     "self.request.method", "self.request.path", "settings", "config")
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


_CMP_OPS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn)
SCHEME_LEAVES = frozenset({
    "HTTPBearer", "HTTPBasic", "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie",
    "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect",
})
_BOUND_CALLS = frozenset({"Header", "Cookie", "Query", "Form", "File", "Body", "Path"})
_FRAMEWORK_TYPES = frozenset({"Request", "WebSocket", "Response", "BackgroundTasks", "SecurityScopes",
                              "HTTPConnection"})
_FRAMEWORK_NAMES = frozenset({"self", "cls", "request", "websocket", "response", "background_tasks",
                              "security_scopes"})
_REQ_SOURCES = ("request.headers", "request.cookies", "request.query_params", "request.path_params",
                "request.scope", "request.environ", "request.form", "request.json", "request.body",
                "request.values", "request.args", "request.GET", "request.POST", "request.META",
                "request.data", "request.authorization", "request.files", "request.stream",
                "request.COOKIES", "request.FILES")
_PLAIN_CALLS = frozenset({"str", "int", "bool", "len", "float", "isinstance", "lower", "upper", "strip",
                          "split", "startswith", "endswith", "encode", "decode", "replace", "removeprefix",
                          "removesuffix", "lstrip", "rstrip"})
_QUERY_ATTRS = frozenset({"get", "filter", "filter_by", "query", "find", "find_one", "first", "one",
                          "one_or_none", "exists", "execute", "fetch", "fetchone", "fetchall", "select",
                          "scalar", "scalars", "all", "lookup", "retrieve", "count", "get_or_none"})
_STORE_ROOTS = frozenset({"db", "session", "repo", "repository", "cache", "client", "redis", "conn",
                          "connection", "cursor", "store", "collection", "table", "objects"})
_LOOKUP_NAME = re.compile(
    r"(?i)^(get|find|fetch|lookup|look_up|query|retrieve|authenticate)(_|$)|^load_user(_|$)")


_CRED_SEGMENTS = frozenset({
    "token", "tokens", "header", "headers", "bearer", "cookie", "cookies", "credential", "credentials",
    "authorization", "apikey", "key", "secret", "param", "params", "body"})
_CRED_NAME_SEGMENT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def _credential_shaped(name: str) -> bool:
    """An unresolved helper named after a credential or request part (get_bearer_token,
    fetch_header, get_api_key) extracts or parses it; it is not a store lookup."""
    low = name.lower()
    if "auth_header" in low or "api_key" in low:
        return True
    return any(x.lower() in _CRED_SEGMENTS for x in _CRED_NAME_SEGMENT.findall(name))


_LOOKUP_ROOT = re.compile(
    r"(?i)^(db|session|sess|repo|repository|cache|redis|store|client|conn|cursor|collection|table|objects"
    r"|query|users?|accounts?|tokens?|api_?keys?|keys)$")
_LOOKUP_METHODS = frozenset({
    "get", "filter", "filter_by", "query", "find", "find_one", "first", "one", "one_or_none", "scalar",
    "scalars", "exists", "fetch", "fetchone", "fetchrow", "execute", "get_or_none", "hget", "sismember"})


def _call_root(f: ast.AST) -> str:
    """Name at the base of a call chain (`Model.objects.get` -> `Model`, `db.query(X).filter` -> `db`);
    `<Model>.objects` is reported as `objects`."""
    names = []
    while True:
        if isinstance(f, ast.Attribute):
            names.append(f.attr)
            f = f.value
        elif isinstance(f, ast.Call):
            f = f.func
        elif isinstance(f, ast.Subscript):
            f = f.value
        else:
            break
    if isinstance(f, ast.Name):
        names.append(f.id)
    names.reverse()
    if "objects" in names[:-1]:
        return "objects"
    return names[0] if names else ""


def _leaf_of(call: ast.Call) -> str:
    return (dotted_name(call.func) or "").rpartition(".")[2]


def _bound_params(project, module: str, fn: ast.AST, plain: bool = False) -> set:
    """Parameters whose value comes from the request: bound by Header/Cookie/Query/Form/File/
    Body/Path or a security scheme; with `plain`, also every parameter that is not
    Depends/Security-bound and not a framework type (FastAPI binds those from the query)."""
    args = getattr(fn, "args", None)
    if args is None:
        return set()
    positional = args.posonlyargs + args.args
    defaults = dict(zip((a.arg for a in reversed(positional)), reversed(args.defaults)))
    defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})

    def scheme_target(call: ast.Call) -> bool:
        t = call.args[0] if call.args else None
        if isinstance(t, ast.Call):
            return _leaf_of(t) in SCHEME_LEAVES
        d = dotted_name(t) if t is not None else None
        if not d:
            return False
        sym = project.resolve(module, d)
        if sym is None:
            return d.rpartition(".")[2] in SCHEME_LEAVES or "scheme" in d.lower()
        v = getattr(sym.node, "value", None) if sym.kind == "assign" else None
        return isinstance(v, ast.Call) and _leaf_of(v) in SCHEME_LEAVES

    out = set()
    for a in [*positional, *args.kwonlyargs]:
        nodes = [n for n in ([defaults.get(a.arg)] + (list(ast.walk(a.annotation)) if a.annotation else []))
                 if isinstance(n, ast.Call)]
        if defaults.get(a.arg) is not None:
            nodes = [defaults[a.arg]] + [n for n in nodes if n is not defaults[a.arg]]
            nodes = [n for n in nodes if isinstance(n, ast.Call)]
        bound = False
        depends = False
        for n in nodes:
            leaf = _leaf_of(n)
            if leaf in _BOUND_CALLS:
                bound = True
            elif leaf in ("Depends", "Security"):
                if scheme_target(n):
                    bound = True
                else:
                    depends = True
        if bound:
            out.add(a.arg)
            continue
        if not plain or depends or a.arg in _FRAMEWORK_NAMES:
            continue
        ann_names = {n.id for n in ast.walk(a.annotation) if isinstance(n, ast.Name)} if a.annotation else set()
        ann_names |= {n.attr for n in ast.walk(a.annotation) if isinstance(n, ast.Attribute)} if a.annotation else set()
        if ann_names & _FRAMEWORK_TYPES:
            continue
        out.add(a.arg)
    return out


def _is_req_read(n: ast.AST) -> bool:
    d = dotted_name(n) if isinstance(n, (ast.Name, ast.Attribute)) else None
    return bool(d) and any(d == p or d.startswith(p + ".") for p in _REQ_SOURCES)


def _request_params(fn: ast.AST) -> set:
    """Parameters holding the request object itself (`request: Request`, `websocket`)."""
    args = getattr(fn, "args", None)
    if args is None:
        return set()
    out = set()
    # Nested defs count too: a decorator's inner `wrapper(request, ...)` receives the request.
    defs = [n for n in ast.walk(fn) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]
    for d in defs:
        for a in [*d.args.posonlyargs, *d.args.args, *d.args.kwonlyargs]:
            ann = {n.id for n in ast.walk(a.annotation) if isinstance(n, ast.Name)} if a.annotation else set()
            ann |= {n.attr for n in ast.walk(a.annotation) if isinstance(n, ast.Attribute)} if a.annotation else set()
            if a.arg in ("request", "websocket") or ann & {"Request", "WebSocket", "HTTPConnection"}:
                out.add(a.arg)
    return out


def _req_vars(fn: ast.AST, bound: set) -> set:
    names = set(bound)
    for _ in range(3):
        for targets, value in _assign_pairs(fn):
            if any((isinstance(n, ast.Name) and n.id in names) or _is_req_read(n) for n in ast.walk(value)):
                names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _refs_req(node: ast.AST, reqv: set) -> bool:
    return any((isinstance(n, ast.Name) and n.id in reqv) or _is_req_read(n) for n in ast.walk(node))


def _presence_const(n: ast.AST) -> bool:
    """None, '', b'', False, 0, an empty container, or a container of only such values."""
    if isinstance(n, ast.Constant):
        return n.value is None or n.value in ("", b"", False, 0)
    if isinstance(n, (ast.Tuple, ast.List, ast.Set)):
        return all(_presence_const(e) for e in n.elts)
    return False


def _queries(project, sym: Symbol, depth: int = 2, _seen: Optional[set] = None) -> bool:
    """A project helper does more than transform its argument: it queries something."""
    seen = _seen if _seen is not None else set()
    if sym in seen or sym.kind == "assign":
        return False
    seen.add(sym)
    for n in ast.walk(sym.node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            parts = (dotted_name(n.func) or "").split(".")
            if parts[0] in ("request", "websocket") or _is_req_read(n.func.value):
                continue  # reading the request is not querying a store
            if n.func.attr in _QUERY_ATTRS or any(p in _STORE_ROOTS for p in parts[:-1]):
                return True
    if depth > 0:
        for callee in pyauth.called(project, sym):
            if callee.kind in ("function", "method") and _queries(project, callee, depth - 1, seen):
                return True
    return False


def _lookup_call(project, sym: Symbol, n: ast.AST, reqv: set) -> bool:
    """A call fed with a request-derived value that plausibly looks something up."""
    if not isinstance(n, ast.Call):
        return False
    if not any(_refs_req(a, reqv) and not _has_len(a) for a in [*n.args, *(k.value for k in n.keywords)]):
        return False
    d = dotted_name(n.func) or ""
    if any(d == p or d.startswith(p + ".") for p in _REQ_SOURCES) or _leaf_of(n) in _PLAIN_CALLS:
        return False
    callee = pyauth.at_call(project, sym, n)
    if callee is not None:
        return callee.kind in ("function", "method") and _queries(project, callee)
    if isinstance(n.func, ast.Attribute):
        return n.func.attr in _LOOKUP_METHODS or bool(_LOOKUP_ROOT.match(_call_root(n.func)))
    return (isinstance(n.func, ast.Name) and bool(_LOOKUP_NAME.search(n.func.id))
            and not _credential_shaped(n.func.id))


def _lookup_vars(project, sym: Symbol, reqv: set) -> set:
    names: set = set()
    for targets, value in _assign_pairs(sym.node):
        if any(_lookup_call(project, sym, n, reqv) for n in ast.walk(value)):
            names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _compare_parts(test: ast.AST):
    """(operands) of a comparison / compare_digest call, else None."""
    if isinstance(test, ast.Compare) and all(isinstance(o, _CMP_OPS) for o in test.ops):
        return [test.left, *test.comparators]
    if isinstance(test, ast.Call) and _leaf_of(test) == "compare_digest" and len(test.args) >= 2:
        return list(test.args)
    return None


def _secret_source(project, module: str, o: ast.AST) -> bool:
    if any(isinstance(n, (ast.Name, ast.Attribute)) and (dotted_name(n) or "").startswith("request.")
           for n in ast.walk(o)):
        return False
    return _reads_nonauth(project, module, o)


def _secret_compare(project, module: str, test: ast.AST, safe: set) -> bool:
    """`param != settings.KEY`, `compare_digest(param, os.environ['KEY'])`: a settings/env
    operand compared against a guard parameter or request-derived value is a secret check."""
    parts = _compare_parts(test)
    if parts is None:
        return False
    auth_side = [o for o in parts if _refs_req(o, safe) or (isinstance(o, ast.Name) and o.id in safe)]
    others = [o for o in parts if o not in auth_side]
    return bool(auth_side) and any(_reads_nonauth(project, module, o) for o in others)


_SECRET_NAME = re.compile(r"(?i)key|secret|token|password|passwd|api_?key")


def _secret_literal(v) -> bool:
    """A str/bytes literal shaped like a secret: >= 16 chars, no whitespace, '/', ':' or '.'
    (format words, schemes, URLs, user agents and IPs are not secrets)."""
    if isinstance(v, bytes):
        try:
            v = v.decode("utf-8")
        except UnicodeDecodeError:
            return False
    return (isinstance(v, str) and len(v) >= 16
            and not any(c.isspace() or c in "/:." for c in v))


def _ip_like(o: ast.AST) -> bool:
    """request.client.host, remote_addr, X-Forwarded-For, IP literals: an IP allowlist is not auth."""
    for n in ast.walk(o):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if re.fullmatch(r"[0-9a-fA-F:.]*[.:][0-9a-fA-F:./]*", n.value) and any(c.isdigit() for c in n.value):
                return True
            if re.search(r"(?i)forwarded-for|x-real-ip|remote[-_]addr", n.value):
                return True
        if isinstance(n, (ast.Name, ast.Attribute)):
            d = (dotted_name(n) or "").lower()
            if "remote_addr" in d or ".client" in d or d.startswith("client.") or d.endswith("client_host"):
                return True
    return False


def _has_len(o: ast.AST) -> bool:
    return any(isinstance(n, ast.Call) and _leaf_of(n) == "len" for n in ast.walk(o))


def _nonpresence_value(project, module: str, o: ast.AST, lookups: set) -> bool:
    """The OTHER side of a comparison is something a credential can be checked against."""
    if isinstance(o, ast.Constant):
        return _secret_literal(o.value)
    if isinstance(o, (ast.Tuple, ast.List, ast.Set)):
        return any(_nonpresence_value(project, module, e, lookups) for e in o.elts)
    if _secret_source(project, module, o):
        return True
    if any(isinstance(n, ast.Name) and n.id in lookups for n in ast.walk(o)):
        return True
    d = dotted_name(o) if isinstance(o, (ast.Name, ast.Attribute)) else None
    sym = project.resolve(module, d) if d else None
    if sym is not None and sym.kind == "assign":
        v = getattr(sym.node, "value", None)
        if v is None:
            return False
        if _SECRET_NAME.search(d.rpartition(".")[2]):
            return not _presence_const(v)
        if isinstance(v, ast.Constant):
            return _secret_literal(v.value)
        if isinstance(v, (ast.Tuple, ast.List, ast.Set)):
            return _nonpresence_value(project, sym.module, v, lookups)
        return _reads_nonauth(project, sym.module, v)
    return False


def _nonauth_test(project, module: str, test: ast.AST, prof: Profile, safe: frozenset = frozenset()) -> bool:
    """True when a deny condition depends on non-auth state (env, config, method, path)."""
    if isinstance(test, ast.BoolOp):
        return any(_nonauth_test(project, module, v, prof, safe) for v in test.values)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _nonauth_test(project, module, test.operand, prof, safe)
    if _term(project, module, test, prof) is not None:
        return False
    if _secret_compare(project, module, test, set(safe)):
        return False
    return _reads_nonauth(project, module, test)


def _test_evidence(project, module: str, sym: Symbol, test: ast.AST, reqv: set, lookups: set) -> bool:
    """Positive evidence in a deny condition: a request-derived value compared (==, !=, in,
    not in, compare_digest) against a non-presence value, or the result of a lookup call
    fed with a request-derived value. Presence checks never count."""
    for n in ast.walk(test):
        parts = _compare_parts(n)
        if parts is not None:
            if (isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.In, ast.NotIn))
                    and _refs_req(n.comparators[0], reqv)):
                continue  # membership on the request container itself: presence
            if any(_has_len(o) or _ip_like(o) for o in parts):
                continue
            req = [o for o in parts if _refs_req(o, reqv)]
            other = [o for o in parts if o not in req]
            if req and any(_nonpresence_value(project, module, o, lookups) for o in other):
                return True
        if isinstance(n, ast.Name) and n.id in lookups:
            return True
        if _lookup_call(project, sym, n, reqv):
            return True
    return False


_ENTRY = pyauth._CLASS_ENTRY_METHODS | frozenset({"__init__"})


_POS, _NEG = "pos", "neg"
_WRAPPERS = frozenset({"bool"})


def _flip(p: Optional[str]) -> Optional[str]:
    return {_POS: _NEG, _NEG: _POS}.get(p)


class _Ev:
    """Compositional evidence model for resolved guards.

    `pol(e)`: a PURE evidence expression has a polarity -- "pos" (truthy only for an authenticated
    caller) or "neg" (truthy for an anonymous one); None when any part is a constant, a request value
    without comparison evidence, a config/env read or a non-evidence call.
    `fires(t)`: the test `t` is true whenever the caller is unauthenticated (a deny under it is sound).
    `positive(t)`: `t` is false whenever the caller is unauthenticated (truthy implies authenticated)."""

    def __init__(self, project, sym: Symbol, prof: Profile, reqv: set, names: Optional[dict] = None,
                 exempt=None, depth: int = 2):
        self.project, self.sym, self.prof, self.reqv = project, sym, prof, reqv
        self.module = sym.module
        self.names = names if names is not None else {}
        self.exempt = exempt  # hooks: a recognized literal exemption term counts as firing
        self.depth = depth

    # -- atoms --

    def _cmp(self, c: ast.Compare) -> Optional[str]:
        project, module, prof = self.project, self.module, self.prof
        if len(c.ops) == 1 and prof.server_leaf(project, module, c, set(self.names)):
            return _POS if isinstance(c.ops[0], ast.In) else _NEG if isinstance(c.ops[0], ast.NotIn) else None
        if len(c.ops) != 1:
            return None
        op, left, right = c.ops[0], c.left, c.comparators[0]
        for e, other in ((left, right), (right, left)):
            p = self.pol(e)
            if p is not None and _presence_const(other):
                if isinstance(op, (ast.Is, ast.Eq)):
                    return _flip(p)
                if isinstance(op, (ast.IsNot, ast.NotEq)):
                    return p
                return None
        if _test_evidence(project, module, self.sym, c, self.reqv, self.names):
            if isinstance(op, (ast.Eq, ast.Is, ast.In)):
                return _POS
            if isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn)):
                return _NEG
        return None

    def atom(self, n: ast.AST) -> Optional[str]:
        project, module, prof = self.project, self.module, self.prof
        if isinstance(n, ast.Await):
            return self.pol(n.value)
        if isinstance(n, ast.Compare):
            return self._cmp(n)
        if isinstance(n, ast.Name):
            return self.names.get(n.id)
        if isinstance(n, ast.Attribute) and n.attr in _NEG_ATTRS and prof.auth_leaf(project, module, n.value):
            return _NEG
        if prof.server_leaf(project, module, n, set(self.names)) and not isinstance(n, ast.Name):
            return _POS
        if isinstance(n, (ast.Attribute, ast.Subscript)):
            base = n.value
            if self.pol(base) == _POS:
                return _POS  # an element of verified/evidence data
            return None
        if isinstance(n, ast.Call):
            if verifier_call(project, module, n, prof):
                return None if pyauth._is_unverified(n) else _POS
            if _leaf_of(n) in _WRAPPERS and n.args:
                return self.pol(n.args[0])
            if isinstance(n.func, ast.Attribute) and self.pol(n.func.value) == _POS:
                return _POS
            callee = pyauth.at_call(project, self.sym, n)
            if callee is not None:
                if callee.kind in ("function", "method") and self.depth > 0 and _returns_evidence(
                        project, callee, prof, self.depth - 1):
                    return _POS
                return None
            if _lookup_call(project, self.sym, n, self.reqv):
                return _POS
            if _leaf_of(n) == "compare_digest" and _test_evidence(project, module, self.sym, n, self.reqv, self.names):
                return _POS
        return None

    def pol(self, e: ast.AST) -> Optional[str]:
        if isinstance(e, ast.BoolOp):
            ps = {self.pol(v) for v in e.values}
            return ps.pop() if len(ps) == 1 and None not in ps else None
        if isinstance(e, ast.IfExp):
            a, b = self.pol(e.body), self.pol(e.orelse)
            return a if a is not None and a == b else None
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            return _flip(self.pol(e.operand))
        if isinstance(e, ast.Constant):
            return None
        return self.atom(e)

    # -- conditions --

    def fires(self, t: Optional[ast.AST]) -> bool:
        if t is None:
            return False
        if self.exempt is not None and self.exempt(t):
            return True
        if isinstance(t, ast.BoolOp):
            return (any(self.fires(v) for v in t.values) if isinstance(t.op, ast.Or)
                    else all(self.fires(v) for v in t.values))
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return self.positive(t.operand)
        if isinstance(t, ast.Constant):
            return bool(t.value)
        if isinstance(t, ast.IfExp):
            return self.fires(t.body) and self.fires(t.orelse)
        return self.atom(t) == _NEG

    def positive(self, t: Optional[ast.AST]) -> bool:
        if t is None:
            return False
        if isinstance(t, ast.BoolOp):
            return (any(self.positive(v) for v in t.values) if isinstance(t.op, ast.And)
                    else all(self.positive(v) for v in t.values))
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return self.fires(t.operand)
        if isinstance(t, ast.Constant):
            return not t.value
        if isinstance(t, ast.IfExp):
            return self.positive(t.body) and self.positive(t.orelse)
        return self.atom(t) == _POS

    def cond_fires(self, test: Optional[ast.AST], neg: bool) -> bool:
        """The branch guarded by (`test`, negated?) is entered whenever the caller is anonymous."""
        return self.positive(test) if neg else self.fires(test)

    def cond_implies_auth(self, test: ast.AST, neg: bool) -> bool:
        """Entering the branch proves the caller is authenticated."""
        return self.fires(test) if neg else self.positive(test)


def _returns_evidence(project, callee: Symbol, prof: Profile, depth: int = 2) -> bool:
    """A helper whose RETURN values are all pure positive evidence (or falsy: None/False/bare) and
    at least one of them is. A returned truthy constant, a request value, or a conditional bypass
    (`if arg: return True`) disqualifies it; a bare read of auth state that is not returned does too."""
    if callee.kind not in ("function", "method") or depth < 0:
        return False
    fn = callee.node
    params = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
              if a.arg not in ("self", "cls")}
    reqv = _req_vars(fn, params | _request_params(fn))
    ev = _Ev(project, callee, prof, reqv, depth=depth)
    ev.names = _evidence_vars(ev)
    good = False
    for r in ast.walk(fn):
        if not isinstance(r, ast.Return):
            continue
        v = r.value
        if v is None or (isinstance(v, ast.Constant) and not v.value):
            continue
        if ev.pol(v) != _POS:
            return False
        good = True
    return good


def _evidence_vars(ev: "_Ev") -> dict:
    """name -> polarity for locals whose EVERY binding is pure evidence of that same polarity;
    `.alias` markers (`user = request.user`) map to "alias"."""
    prof = ev.prof
    grouped: dict = {}
    for name, value in _bindings(ev.sym.node):
        grouped.setdefault(name, []).append(value)
    names: dict = {}
    for _ in range(4):
        ev.names = names
        new: dict = {}
        for name, values in grouped.items():
            if any(v is None for v in values):
                continue
            pols = {ev.pol(v) for v in values}
            if len(pols) == 1 and None not in pols:
                new[name] = pols.pop()
            elif prof.alias_leaf is not None and all(prof.alias_leaf(v) for v in values):
                new["." + name] = "alias"
        if new == names:
            break
        names = new
    ev.names = names
    return names


def _core_fn(fn: ast.AST) -> ast.AST:
    """The function holding the guard's decision: for a decorator, the returned inner wrapper."""
    defs = {st.name: st for st in getattr(fn, "body", []) if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))}
    for st in getattr(fn, "body", []):
        if isinstance(st, ast.Return) and isinstance(st.value, ast.Name) and st.value.id in defs:
            return _core_fn(defs[st.value.id])
    return fn


def _guard_flow_ok(project, sym: Symbol, prof: Profile, ev: "_Ev", denyish, swallows, core: ast.AST,
                   passed=lambda _call: None) -> bool:
    """No path reaches the protected code (a non-denying `return`) before a sound deny / verifier
    gate unless an enclosing condition itself proves authentication."""
    module = sym.module

    def gate_call(v: ast.AST) -> bool:
        for n in ast.walk(v):
            if isinstance(n, ast.Call) and pyauth.optional_login(project, module, n) == "no":
                if _gates_caller(project, module, n, prof):
                    return True
                callee = pyauth.at_call(project, sym, n)
                if (callee is not None and callee.kind in ("function", "method")
                        and pyauth.deny_strength(project, callee, 2) == "strong"
                        and guard_sound(project, callee, prof, 1, sent=passed(n))):
                    return True
        return False

    def deny_stmt(st: ast.AST) -> bool:
        if isinstance(st, ast.Return) and isinstance(st.value, (ast.Call, ast.Await)):
            v = st.value.value if isinstance(st.value, ast.Await) else st.value
            if isinstance(v, ast.Call) and denyish(v, False):
                return True
        if isinstance(st, (ast.Raise, ast.Return)):
            return denyish(st, False)
        return isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and denyish(st.value, False)

    def ends_in_deny(body: list) -> bool:
        return bool(body) and deny_stmt(body[-1])

    def gates(stmts: list) -> bool:
        return any(isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign)) and getattr(st, "value", None) is not None
                   and gate_call(st.value) for st in stmts)

    def walk(stmts: list, gated: bool) -> bool:
        for st in stmts:
            if isinstance(st, (ast.Raise, ast.Expr)) and deny_stmt(st):
                gated = True  # an unconditional deny: whatever follows is unreachable
            if isinstance(st, ast.Return):
                if st.value is not None and gate_call(st.value):
                    gated = True
                if not deny_stmt(st) and not gated:
                    return False
            elif isinstance(st, ast.If):
                if not (walk(st.body, gated or ev.cond_implies_auth(st.test, False))
                        and walk(st.orelse, gated or ev.cond_implies_auth(st.test, True))):
                    return False
                if ends_in_deny(st.body) and ev.fires(st.test):
                    gated = True
                if st.orelse and ends_in_deny(st.orelse) and ev.positive(st.test):
                    gated = True
            elif isinstance(st, ast.Try):
                parts = [st.body, st.orelse, st.finalbody, *[h.body for h in st.handlers]]
                if not all(walk(b, gated) for b in parts):
                    return False
                if gates(st.body) and not any(swallows(h, st.body) for h in st.handlers) \
                        and all(ends_in_deny(h.body) or any(isinstance(x, ast.Raise) for x in h.body)
                                for h in st.handlers):
                    gated = True
            elif isinstance(st, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                if not (walk(st.body, gated) and walk(getattr(st, "orelse", []), gated)):
                    return False
            elif isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign)):
                if getattr(st, "value", None) is not None and gate_call(st.value):
                    gated = True
        return True

    return walk(list(getattr(core, "body", [])), False)


def _guard_gates(project, sym: Symbol, prof: Profile, core: ast.AST, sent: Optional[bool] = None) -> bool:
    """A top-level statement of the guard's core body verifies the caller (a verifier call, or a
    callee with its own sound deny): it raises on failure, so presence checks around it are fine."""
    module = sym.module
    tools = _tools(project, sym, prof, sent)
    swallows, passed = tools[1], tools[4]

    def heard(n: ast.AST):
        """`n` and what it holds, less the denials that a `try`, at any depth, may end."""
        yield n
        lost: list = []
        if isinstance(n, ast.Try):
            ends = [h for h in n.handlers if swallows(h, n.body)]
            if ends:
                lost = [*n.body, *(h for h in n.handlers if ends != [h])]  # another handler lets through
        for child in ast.iter_child_nodes(n):
            if child not in lost:
                yield from heard(child)

    for st in getattr(core, "body", []):
        if not isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return, ast.Try)):
            continue
        for n in heard(st):
            if isinstance(n, ast.Call) and pyauth.optional_login(project, module, n) == "no":
                if _gates_caller(project, module, n, prof):
                    return True
                callee = pyauth.at_call(project, sym, n)
                if (callee is not None and callee.kind in ("function", "method")
                        and pyauth.deny_strength(project, callee, 2) == "strong"
                        and guard_sound(project, callee, prof, 1, sent=passed(n))):
                    return True
    return False


def _handed(fn: ast.AST) -> tuple:
    """(the functions `fn` defines, every expression it may return), its own statements only."""
    defs: dict = {}
    out: list = []
    todo = list(getattr(fn, "body", []))
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[n.name] = n
            continue
        if isinstance(n, (ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, ast.Return) and n.value is not None:
            values = [n.value]
            while values:
                v = values.pop()
                if isinstance(v, ast.IfExp):
                    values += [v.body, v.orelse]
                elif isinstance(v, ast.BoolOp):
                    values += v.values
                else:
                    out.append(v)
        todo.extend(ast.iter_child_nodes(n))
    return defs, out


def _hands_back_checks(project, sym: Symbol, prof: Profile, depth: int) -> bool:
    """A decorator read with a switch: where it can hand back more than one thing, every one of them is a
    function of its own that runs the check."""
    own = sym.qualname.rpartition(".")[2]
    strict = pyauth._is_strict_auth_name(own)

    def made_from(v: ast.expr, seen: dict) -> list:
        """The local functions the value `v` is made from."""
        parts = [v] if isinstance(v, ast.Name) else [v.func, *v.args] if isinstance(v, ast.Call) else []
        return [seen[p.id] for p in parts if isinstance(p, ast.Name) and p.id in seen]

    def again(v: ast.expr) -> bool:  # `partial(need, ...)`: the same decorator once more
        return isinstance(v, ast.Call) and any(isinstance(a, ast.Name) and a.id == own for a in v.args)

    def decorates(defs: dict, seen: dict, values: list) -> bool:
        return any(isinstance(v, ast.Name) and v.id in seen or made_from(v, defs) for v in values)

    def every(fn: ast.AST, seen: dict, trail: tuple) -> bool:
        defs, values = _handed(fn)
        seen = {**seen, **defs}
        if not decorates(defs, seen, values):
            return True  # it hands back no function of its own: not a decorator
        if len({ast.dump(v) for v in values}) == 1 and made_from(values[0], seen):
            return all(every(d, seen, trail + (d,)) for d in made_from(values[0], seen) if d not in trail)
        return all(again(v) or bool(made_from(v, seen)) and all(
            runs(d, seen, trail + (d,)) for d in made_from(v, seen)) for v in values)

    known: dict = {}  # id of a function -> `runs`, False while it is being judged (functions may call each other)

    def runs(fn: ast.AST, seen: dict, trail: tuple) -> bool:
        if id(fn) not in known:
            known[id(fn)] = False
            known[id(fn)] = judge(fn, seen, trail)
        return known[id(fn)]

    def judge(fn: ast.AST, seen: dict, trail: tuple) -> bool:
        defs, values = _handed(fn)
        if decorates(defs, {**seen, **defs}, values):
            return every(fn, seen, trail)
        inner = Symbol(sym.module, f"{sym.qualname}.{fn.name}@{fn.lineno}", "function", fn, sym.spec)
        if not guard_sound(project, inner, prof, depth):
            return False
        strength = pyauth.deny_strength(project, inner)
        if strength == "strong" or strength == "weak" and strict:
            return True
        return any(runs(seen[n.func.id], seen, trail + (seen[n.func.id],)) for n in ast.walk(fn)
                   if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in seen)

    return every(sym.node, {}, (sym.node,))


_MAX_JUDGED = 400  # helpers judged for one guard


def guard_sound(project, sym: Symbol, prof: Profile, depth: int = 2, _seen: Optional[set] = None,
                sent: Optional[bool] = None) -> bool:
    """`_judged`, once for each symbol in a chain of calls: helpers may call each other. Too deep to judge, or too
    many ways through such helpers, is not sound."""
    judging = project.__dict__.setdefault("_judging", set())
    count = project.__dict__.setdefault("_judged_count", {"calls": 0, "loops": 0})
    if (sym, sent) in judging:
        count["loops"] += 1
        return True
    done, key = project.__dict__.setdefault("_judged_once", {}), (sym, id(prof), depth, sent)
    if _seen is None and key in done:
        return done[key]
    if not judging:
        count["calls"] = 0
    count["calls"] += 1
    if count["calls"] > _MAX_JUDGED:
        return False
    loops = count["loops"]
    judging.add((sym, sent))
    try:
        got = _judged(project, sym, prof, depth, _seen, sent)
        # A yes that rests on a helper still being judged holds for this chain of calls only.
        if _seen is None and (not got or count["loops"] == loops or len(judging) == 1):
            done[key] = got
        return got
    except RecursionError:
        return False
    finally:
        judging.discard((sym, sent))


def _judged(project, sym: Symbol, prof: Profile, depth: int, _seen: Optional[set], sent: Optional[bool]) -> bool:
    """A resolved guard that visibly denies is only trusted when no deny can be swallowed
    (broad except that neither re-raises nor denies, `contextlib.suppress`) and no deny sits
    under a condition on non-auth state (env, config, request method/path). Conditions on the
    guard's own parameters and locals derived from them are fine."""
    seen = _seen if _seen is not None else set()
    if sym in seen or sym.kind == "assign":
        return True
    seen.add(sym)
    if sym.kind == "class":
        return all(guard_sound(project, m, prof, depth, seen, sent)
                   for m in (find_method(project, sym, n) for n in sorted(_ENTRY)) if m is not None)
    fn = sym.node
    written = getattr(fn, "_written", None)
    if written is not None:  # the same for every call, so judged once
        cache = project.__dict__.setdefault("_written_sound", {})
        key = (id(written), id(prof), depth, sent)
        if key not in cache:
            cache[key] = guard_sound(project, Symbol(sym.module, sym.qualname, sym.kind, written), prof, depth,
                                     sent=sent)
        if not cache[key]:
            return False
    if sym.spec and not _hands_back_checks(project, sym, prof, depth):
        return False
    denyish, swallows, leaves, _refuses, passed = _tools(project, sym, prof, sent)
    module = sym.module
    bound = _bound_params(project, module, fn, prof.plain_params)
    fargs = getattr(fn, "args", None)
    bound = bound | _request_params(fn)
    reqv = _req_vars(fn, bound)
    params = {a.arg for a in [*fargs.posonlyargs, *fargs.args, *fargs.kwonlyargs]} if fargs else set()
    safe = frozenset(params | reqv)
    deny_nodes: list = []
    groups: list = []  # the condition tests guarding each deny
    envs = [getattr(fn, "_env", {})]  # the switches, as the function being visited sees them
    unrun = 0  # inside a loop that is not proven to run
    looped = False  # a deny stands there
    soft = 0  # inside a `try` of which a narrow handler ends a denial
    softened = False  # a deny stands there

    def runs(loop: ast.AST) -> bool:
        """The body of `loop` is reached and none of it is skipped."""
        if any(isinstance(x, (ast.Break, ast.Continue)) for st in loop.body for x in ast.walk(st)):
            return False
        if isinstance(loop, ast.While):
            return isinstance(loop.test, ast.Constant) and bool(loop.test.value)
        if isinstance(loop, ast.AsyncFor):
            return False
        held = envs[-1].get(loop.iter.id) if isinstance(loop.iter, ast.Name) else callargs._literal(loop.iter)
        if isinstance(held, tuple):
            return bool(held)
        return bool(_str_set(project, module, loop.iter))

    def visit(n: ast.AST, conds: list, bad: bool, in_handler: bool) -> bool:
        nonlocal unrun, looped, soft, softened
        if denyish(n, in_handler):
            if bad or any(_nonauth_test(project, module, c.test, prof, safe) for c in conds):
                return False
            if unrun:
                looped = True  # it is no evidence
            elif soft:
                softened = True  # nor is this
            else:
                deny_nodes.extend(c.test for c in conds)
                if in_handler and not conds:
                    groups.append([SimpleNamespace(test=None, neg=False)])  # runs only when something raised
                else:
                    groups.append(list(conds))
                if isinstance(n, ast.Call):
                    deny_nodes.extend([*n.args, *(k.value for k in n.keywords)])
        if isinstance(n, (ast.For, ast.AsyncFor, ast.While)):
            once = runs(n)
            head = [n.test] if isinstance(n, ast.While) else [n.target, n.iter]
            if not all(visit(c, conds, bad, in_handler) for c in head):
                return False
            for body, sure in ((n.body, once), (n.orelse, not any(
                    isinstance(x, ast.Break) for st in n.body for x in ast.walk(st)))):
                unrun += not sure
                ok = all(visit(c, conds, bad, in_handler) for c in body)
                unrun -= not sure
                if not ok:
                    return False
            return True
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            envs.append(getattr(n, "_env", envs[-1]))
            ok = all(visit(c, conds, bad, in_handler) for c in ast.iter_child_nodes(n))
            envs.pop()
            return ok
        if isinstance(n, ast.If):
            body_c = conds + [SimpleNamespace(test=n.test, neg=False)]
            else_c = conds + [SimpleNamespace(test=n.test, neg=True)]
            return (visit(n.test, conds, bad, in_handler)
                    and all(visit(c, body_c, bad, in_handler) for c in n.body)
                    and all(visit(c, else_c, bad, in_handler) for c in n.orelse))
        if isinstance(n, ast.Try):
            level = max([swallows(h, n.body) for h in n.handlers] + [2 * leaves(n.finalbody)])
            soft += level == 1
            ok = all(visit(c, conds, bad or level == 2, in_handler) for c in n.body)
            soft -= level == 1
            return ok and all(visit(c, conds, bad, in_handler) for c in [*n.handlers, *n.orelse, *n.finalbody])
        if isinstance(n, (ast.With, ast.AsyncWith)) and _may_end(project, module, n, sym=sym):
            return (all(visit(i, conds, bad, in_handler) for i in n.items)
                    and all(visit(c, conds, True, in_handler) for c in n.body))
        if isinstance(n, ast.BoolOp):
            # `a and deny()` runs the right side when a is truthy; `a or deny()` when it is falsy.
            neg = isinstance(n.op, ast.Or)
            return all(visit(v, conds + [SimpleNamespace(test=w, neg=neg) for w in n.values[:i]], bad, in_handler)
                       for i, v in enumerate(n.values))
        if isinstance(n, ast.IfExp):
            return (visit(n.test, conds, bad, in_handler)
                    and visit(n.body, conds + [SimpleNamespace(test=n.test, neg=False)], bad, in_handler)
                    and visit(n.orelse, conds + [SimpleNamespace(test=n.test, neg=True)], bad, in_handler))
        nh = in_handler or isinstance(n, ast.ExceptHandler)
        return all(visit(c, conds, bad, nh) for c in ast.iter_child_nodes(n))

    if not all(visit(st, [], False, False) for st in getattr(fn, "body", [])):
        return False
    # A deny that tests a local which is also set to a constant (`ok = g.user; ok = True`) is flow
    # dependent and not provably an auth decision.
    const_bound = {nm for nm, v in _bindings(fn) if isinstance(v, ast.Constant)}
    if const_bound and any(isinstance(n, ast.Name) and n.id in const_bound
                           for t in deny_nodes for n in ast.walk(t)):
        return False
    # Compositional evidence (see `_Ev`): at least one deny must fire whenever the caller is anonymous
    # (every condition on its path is forced true by missing auth; presence of a request value,
    # `auth and <arg>` and `X or True`-style conditions are not), or the guard must call a verifier
    # that raises on failure; and no path may reach the protected code before that deny/gate unless
    # an enclosing condition itself proves authentication.
    if groups:
        ev = _Ev(project, sym, prof, reqv)
        _evidence_vars(ev)
        core = _core_fn(fn)
        flow_ok = _guard_flow_ok(project, sym, prof, ev, denyish, swallows, core, passed)
        if not flow_ok:
            return False
        sound_group = any(all(ev.cond_fires(c.test, c.neg) for c in g) for g in groups)
        if not sound_group and not _guard_gates(project, sym, prof, core, sent):
            return False
    elif (looped or softened) and not _guard_gates(project, sym, prof, _core_fn(fn), sent):
        _ended(project).add(sym)
        if not looped:
            _soft(project).add((sym, sent))
        return False  # the only deny may never run, or may go unheard
    handed = None if sent is None else _handed_on(project, sym, sent)
    for callee in pyauth.called(project, sym):
        given = None if handed is None else handed.get(callee, sent)
        if callee.kind in ("function", "method") and pyauth.deny_strength(project, callee, 2) == "strong":
            if depth < 0 and callee not in seen:
                return False  # too deep to judge is not proven
            if depth >= 0 and not guard_sound(project, callee, prof, depth - 1, seen, given):
                if (callee, given) not in _soft(project):
                    return False
                if not groups:  # no check of its own stands beside the one that goes unheard
                    _soft(project).add((sym, sent))
                    return False
    return True


def _soft(project) -> set:
    """The functions that deny only where a narrow handler ends it: no proof on their own, and nothing against a
    real check beside a call of them."""
    return project.__dict__.setdefault("_soft_denials", set())


def _softly(project, sym: Symbol, prof: Profile, sent: Optional[bool] = None) -> bool:
    return not guard_sound(project, sym, prof, sent=sent) and (sym, sent) in _soft(project)


def _may_swallow(project, sym: Symbol, prof: Profile) -> bool:
    """A `try` or `with` of `sym` may end a denial: one raised or called in its body."""
    denyish, swallows, leaves = _tools(project, sym, prof)[:3]

    def may_deny(x: ast.AST) -> bool:
        return isinstance(x, (ast.Raise, ast.Assert)) or denyish(x, True) \
            or isinstance(x, ast.Call) and resolve_call(project, sym, x) is not None

    def may_end(n: ast.AST) -> bool:
        if isinstance(n, ast.Try):
            return any(swallows(h, n.body) for h in n.handlers) or leaves(n.finalbody)
        return isinstance(n, (ast.With, ast.AsyncWith)) and _may_end(project, sym.module, n, sym=sym)

    return any(may_end(n) and any(may_deny(x) for st in n.body for x in ast.walk(st)) for n in ast.walk(sym.node))


_SURE, _EXEMPT = "sure", "exempt"  # a way through a helper: the caller is proven, or the request needs no login
_MAX_WAYS = 64
_REQUEST_DATA = frozenset({"headers", "args", "cookies", "form", "values", "query_params", "GET", "POST", "META"})


def _options_test(test: ast.AST, op: type) -> bool:
    """`request.method == "OPTIONS"` (`op` Eq) or `!=` (`op` NotEq)."""
    return (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], op)
            and isinstance(test.left, ast.Attribute) and test.left.attr == "method"
            and (dotted_name(test.left.value) or "").endswith(("request", "req"))
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "OPTIONS")


def _checked_exits(project, sym: Symbol, prof: Profile, sent: Optional[bool] = None) -> tuple:
    """(every way `sym` can finish without denying has run its check, every such way proves the caller).

    Only the exits are judged: a denial too many never lets anyone in. A way out is good when it is under a
    literal exemption or a positive server-side login test, has passed a check that stops an anonymous caller,
    or has come to every place where `sym` decides to deny, one of which at least proves something. `sent`: as in
    `auth.deny_strength`; a way out that returns an answer which is not sent is a way out like any other."""
    if sym.kind not in ("function", "method") or not isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return True, False
    cache = project.__dict__.setdefault("_checked_exits", {})
    key = (sym, id(sym.node), id(prof), sent)
    if key not in cache:
        cache[key] = (True, False)  # helpers may call each other
        core = _core_fn(sym.node)  # a factory: what it hands back is what a call of its answer runs
        run = sym if core is sym.node else Symbol(sym.module, f"{sym.qualname}.{core.name}", "function", core)
        cache[key] = _walk_exits(project, run, prof, sent)
    return cache[key]


def _walk_exits(project, sym: Symbol, prof: Profile, sent: Optional[bool]) -> tuple:
    fn, module = sym.node, sym.module
    tools = _tools(project, sym, prof, sent)
    denyish, passed = tools[0], tools[4]
    args = fn.args
    params = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs] if a.arg not in ("self", "cls")}
    ev = _Ev(project, sym, prof, _req_vars(fn, params | _request_params(fn)))
    _evidence_vars(ev)
    svars = _server_vars(project, module, fn, prof)
    bound: dict = {}
    for name, value in _bindings(fn):
        bound.setdefault(name, []).append(value)

    def callee_of(call: ast.Call) -> Optional[Symbol]:
        got = pyauth.at_call(project, sym, call)
        return got if got is not None and got.kind in ("function", "method") else None

    def proves(call: ast.Call) -> bool:
        """The call returns only for a caller who is proven."""
        if pyauth.optional_login(project, module, call) != "no":
            return False
        if _gates_caller(project, module, call, prof):
            return True
        got = callee_of(call)
        return got is not None and denyish(call, False) \
            and _checked_exits(project, got, prof, passed(call)) == (True, True)

    def refusal(call: ast.Call) -> bool:
        """The call is a denial and nothing else (`abort(401)`), not a check that may pass."""
        if verifier_call(project, module, call, prof):
            return False
        got = callee_of(call)
        if got is None:
            return denyish(call, False)
        returns, falls = _exits(got.node.body, lambda _test: None)
        return not falls and not returns and denyish(call, False)

    def unwrapped(e: Optional[ast.AST]) -> Optional[ast.AST]:
        return e.value if isinstance(e, ast.Await) else e

    def refuses(st: ast.AST) -> bool:
        if isinstance(st, (ast.Raise, ast.Return)):
            if pyauth._node_strength(project, sym, st) == "strong" and denyish(st, False):
                return True
            return any(isinstance(x, ast.Call) and refusal(x) for x in ast.walk(st))
        if isinstance(st, ast.Expr):
            v = unwrapped(st.value)
            return isinstance(v, ast.Call) and refusal(v)
        if isinstance(st, (ast.With, ast.AsyncWith, ast.Try)):
            return any(map(refuses, st.body))
        return False

    def checks(e: ast.AST) -> list:
        return [x for x in ast.walk(e) if isinstance(x, ast.Call) and denyish(x, False) and not refusal(x)]

    def always(e: ast.AST):
        """The calls of `e` that run whenever it does; what may be skipped counts only when it is a denial."""
        todo = [e]
        while todo:
            e = todo.pop()
            if isinstance(e, ast.Lambda):
                continue
            if isinstance(e, ast.Call):
                yield e
            if isinstance(e, ast.BoolOp):
                todo.append(e.values[0])
                todo += [v for v in e.values[1:] if isinstance(v, ast.Call) and refusal(v)]
            elif isinstance(e, ast.IfExp):
                todo.append(e.test)
                todo += [v for v in (e.body, e.orelse) if isinstance(v, ast.Call) and refusal(v)]
            else:
                todo += ast.iter_child_nodes(e)

    def atom(t: ast.AST) -> bool:
        """`t` being true proves the caller."""
        if prof.server_leaf(project, module, t, svars):
            return True
        if isinstance(t, ast.Name):
            values = bound.get(t.id, [])
            return bool(values) and all(isinstance(unwrapped(v), ast.Call) and atom(unwrapped(v)) for v in values)
        if isinstance(t, ast.Call):
            if any(isinstance(x, ast.Attribute) and x.attr in _REQUEST_DATA for x in ast.walk(t.func)):
                return False
            return ev.atom(t) == _POS
        return False

    def authed(t: ast.AST, neg: bool) -> bool:
        """This arm of `t` is reached only by a proven caller."""
        if isinstance(t, (ast.Await, ast.NamedExpr)):
            return authed(t.value, neg)
        if isinstance(t, ast.BoolOp):
            pick = all if isinstance(t.op, ast.Or) != neg else any
            return pick(authed(v, neg) for v in t.values)
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return authed(t.operand, not neg)
        if isinstance(t, ast.Compare) and len(t.ops) == 1:
            op, right = t.ops[0], t.comparators[0]
            if _presence_const(right):
                return isinstance(op, (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)) \
                    and authed(t.left, neg != isinstance(op, (ast.Is, ast.Eq)))
            if prof.server_leaf(project, module, t, svars):
                return not neg and isinstance(op, ast.In) or neg and isinstance(op, ast.NotIn)
            return isinstance(op, ast.NotEq if neg else ast.Eq) and _secret_compare(project, module, t, set())
        if neg:
            return isinstance(t, ast.Attribute) and t.attr in _NEG_ATTRS and prof.auth_leaf(project, module, t.value)
        return atom(t)

    def exempt(t: ast.AST, neg: bool) -> bool:
        """This arm of `t` is reached only by a request that needs no login."""
        if neg:
            return _options_test(t, ast.NotEq)
        if isinstance(t, ast.BoolOp):
            if isinstance(t.op, ast.Or):
                return all(exempt(v, False) or authed(v, False) for v in t.values)
            return any(exempt(v, False) for v in t.values)
        term = _term(project, module, t, prof)
        return term is not None and not term[1] or _options_test(t, ast.Eq)

    def stops(t: ast.AST) -> bool:
        """A conjunct of a denial's test that does not let an anonymous caller round it."""
        term = _term(project, module, t, prof)
        return ev.fires(t) or bool(checks(t)) or term is not None and term[1] or _options_test(t, ast.NotEq)

    def site_of(st: ast.AST) -> bool:
        if isinstance(st, ast.If):
            return any(map(refuses, st.body)) or any(map(refuses, st.orelse)) or bool(checks(st.test))
        if isinstance(st, ast.Try):
            return any(refuses(s) for h in st.handlers for s in h.body)
        if isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return)):
            return bool(checks(st))
        return False

    def falsy_const(v: ast.AST) -> bool:
        return isinstance(v, ast.Constant) and not v.value

    # `user = lookup(uid) if uid else None`: nothing for a caller without `uid`, so the name is evidence where
    # `uid` or the lookup is.
    proving = _Ev(project, sym, prof, ev.reqv, dict(ev.names))

    def held(v: ast.AST) -> Optional[str]:
        if isinstance(v, ast.IfExp) and falsy_const(v.orelse):
            return _POS if _POS in (proving.pol(v.test), proving.pol(v.body)) else None
        return proving.pol(v)

    for name, values in bound.items():
        if any(isinstance(v, ast.IfExp) for v in values) and None not in values \
                and {held(v) for v in values} == {_POS}:
            proving.names[name] = _POS

    # What a helper is given, apart from the request itself: a test of it may be a test of the caller.
    given = params - _request_params(fn)

    def about_caller(n: ast.AST) -> bool:
        """`n` reads the caller: auth state, an argument or local that holds it, or a helper that looks."""
        if isinstance(n, ast.Name):
            return n.id in given
        if isinstance(n, ast.Call):
            got = callee_of(n)
            if got is not None and any(prof.auth_leaf(project, got.module, x) for x in ast.walk(got.node)):
                return True
        return prof.auth_leaf(project, module, n)

    for _ in range(3):  # `uid = session.get(..)`, then `user = load(uid)`
        given |= {name for name, values in bound.items()
                  if any(v is not None and any(map(about_caller, ast.walk(v))) for v in values)}

    def proof_of(st: ast.AST) -> bool:
        """A place that decides on something about the caller, not only on what the request or a setting holds."""
        return not isinstance(st, ast.If) or proving.fires(st.test) or proving.cond_fires(st.test, True) \
            or bool(checks(st.test)) or any(map(about_caller, ast.walk(st.test)))

    found = [n for n in _own_nodes(fn) if site_of(n)]
    sites = {id(n) for n in found}
    proof = {id(n) for n in found if proof_of(n)}
    bad, unsure = [False], [False]

    def out(ways: set) -> None:
        for w in ways:
            if w != _SURE:
                unsure[0] = True
                if w != _EXEMPT and (not sites <= w or not w & proof):
                    bad[0] = True

    def reach(ways: set, ids) -> set:
        return {w if w in (_SURE, _EXEMPT) else w | frozenset(ids) for w in ways}

    def run(e: Optional[ast.AST], ways: set, st: ast.AST) -> set:
        if e is None:
            return ways
        calls = list(always(e))
        if any(map(proves, calls)):
            return {_SURE} if ways else ways
        if any(denyish(c, False) for c in calls):
            return reach(ways, [id(st)])
        return ways

    def walk(stmts: list, ways: set) -> set:
        for st in stmts:
            if not ways:
                break
            if len(ways) > _MAX_WAYS:
                bad[0] = True
                return set()
            if isinstance(st, ast.Return):
                ways = run(st.value, ways, st)
                if not refuses(st):
                    out(ways)
                return set()
            if isinstance(st, ast.Raise):
                return set()
            if isinstance(st, ast.If):
                ways = run(st.test, ways, st)
                arms = []
                for body, neg in ((st.body, False), (st.orelse, True)):
                    other = st.orelse if not neg else st.body
                    got = ways
                    if any(map(refuses, other)):
                        conj = st.test.values if isinstance(st.test, ast.BoolOp) and isinstance(st.test.op, ast.And) \
                            else [st.test]
                        if not neg or len(conj) == 1 or all(map(stops, conj)):
                            got = reach(got, [id(st)])
                        if ev.cond_fires(st.test, not neg):
                            got = {_SURE} if got else got
                    if got - {_SURE}:
                        if authed(st.test, neg):
                            got = {_SURE}
                        elif exempt(st.test, neg):
                            got = {w if w == _SURE else _EXEMPT for w in got}
                    arms.append(walk(body, got))
                ways = arms[0] | arms[1]
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                head = st.test if isinstance(st, ast.While) else st.iter
                ways = run(head, ways, st)
                inside = reach(ways, [id(n) for n in ast.walk(st) if id(n) in sites])
                ways = walk(st.orelse, inside | walk(st.body, inside))
            elif isinstance(st, ast.Try):
                if id(st) in sites:
                    ways = reach(ways, [id(st)])
                got = walk(st.orelse, walk(st.body, ways))
                for h in st.handlers:
                    got |= walk(h.body, ways)
                ways = walk(st.finalbody, got) if st.finalbody else got
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    ways = run(item.context_expr, ways, st)
                ways = walk(st.body, ways)
            elif isinstance(st, ast.Match):
                ways = run(st.subject, ways, st)
                got = set(ways)
                for c in st.cases:
                    got |= walk(c.body, ways)
                ways = got
            elif not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if refuses(st):
                    return set()
                ways = run(st, ways, st)
        return ways

    out(walk(fn.body, {frozenset()}))
    return not bad[0], not bad[0] and not unsure[0]


def _leaves_unchecked(project, sym: Symbol, prof: Profile, sent: Optional[bool]) -> bool:
    """A callee that denies, and can also finish without having run its check."""
    return (sym.kind in ("function", "method") and pyauth.deny_strength(project, sym) == "strong"
            and not _checked_exits(project, sym, prof, sent)[0])


_MAX_FOLLOWED = 200  # calls followed from one guard


def _entries(project, sym: Symbol) -> list:
    """`sym`, and for a class its request methods."""
    if sym.kind != "class":
        return [sym]
    return [sym, *filter(None, (find_method(project, sym, n) for n in ("dispatch", "__call__")))]


def _handed_on(project, sym: Symbol, sent: bool) -> dict:
    """Each function reached from `sym` -> whether every call of it that is followed hands its answer on."""
    out: dict = {}
    todo = [(r, sent) for r in _entries(project, sym)]
    seen: set = set()
    while todo and len(seen) < _MAX_FOLLOWED:
        cur, given = todo.pop()
        if (cur, given) in seen or cur.kind == "assign":
            continue
        seen.add((cur, given))
        leaving = pyauth._delivered(cur.node, given)
        for n in ast.walk(cur.node):
            if not isinstance(n, ast.Call):
                continue
            callee = pyauth.at_call(project, cur, n)
            if callee is not None and callee.kind in ("function", "method"):
                out[callee] = out.get(callee, True) and id(n) in leaving
                todo.append((callee, id(n) in leaving))
    return out


def _drops_answer(project, sym: Symbol, sent: bool) -> bool:
    """`sym` itself makes a denying answer that does not reach the client."""
    if sym.kind not in ("function", "method"):
        return False
    leaving = pyauth._delivered(sym.node, sent)

    def denies(n: ast.AST) -> bool:
        if isinstance(n, ast.Return):
            return isinstance(n.value, ast.Tuple) and any(map(_error_code, n.value.elts))
        if not (isinstance(n, ast.Call) and pyauth.resolve_call(project, sym, n) is None):
            return False
        return pyauth._call_strength(project, sym, n) == "strong" \
            or pyauth._leaf(dotted_name(n.func) or "") in pyauth._REDIRECTS \
            or any(map(_error_code, [*n.args, *(k.value for k in n.keywords
                                               if k.arg in ("status", "status_code", "code"))]))

    return any(id(n) not in leaving and pyauth._is_answer(n) and denies(n) for n in ast.walk(sym.node))


def sends_its_denials(project, sym: Symbol, prof: Profile) -> bool:
    """For a FastAPI dependency, whose return value goes to the route. Where it, or a function it calls, returns
    or drops a denying answer, every denial has to be read without that answer: what is raised stands up, and no
    way out, that one included, comes before the check."""
    handed = _handed_on(project, sym, False)
    entries = _entries(project, sym)
    if sym.kind == "class":
        entries += filter(None, [find_method(project, sym, "__init__")])
    if not any(_drops_answer(project, s, False) for s in entries) \
            and not any(_drops_answer(project, c, given) for c, given in handed.items()):
        return True
    return all(guard_sound(project, s, prof, sent=False) and _checked_exits(project, s, prof, False)[0]
               for s in entries) \
        and all(_checked_exits(project, c, prof, given)[0] for c, given in handed.items()
                if pyauth.deny_strength(project, c, sent=given) == "strong")


def enforced(project, sym: Symbol, prof: Profile) -> bool:
    """A hook or middleware denies. A callee the arguments change, or one with a verifier, counts only when
    what it denies cannot be passed; no callee counts that can leave before its check; and an answer counts
    only where it reaches the client."""
    roots = _entries(project, sym)  # a class does not follow `self.x(...)`: its request methods do
    if any(_drops_answer(project, r, True) and not _checked_exits(project, r, prof, True)[0] for r in roots):
        return False
    handed = _handed_on(project, sym, True)
    skip = frozenset()
    for c in dict.fromkeys(c for r in roots for c in pyauth.reached(project, r)[1:]):
        given = handed.get(c, True)
        if ((getattr(c.node, "_changed", False) or _may_swallow(project, c, prof)
             or any(isinstance(n, ast.Call) and verifier_call(project, c.module, n, prof) for n in ast.walk(c.node)))
                and not guard_sound(project, c, prof, sent=given) or _softly(project, c, prof, given)
                or _leaves_unchecked(project, c, prof, given)):
            skip |= {c}
    return pyauth.body_denies(project, sym, skip=skip, sent=True)


def reading(project, sym: Symbol, prof: Profile) -> tuple:
    """(enforced, denies under some reading, lowered, switched) for a hook, middleware or dispatch: the one
    place they are all read. Lowered: without the rules on arguments and optional logins it would protect."""
    sure = enforced(project, sym, prof)
    loose = sure or pyauth.body_denies(project, sym, mode="loose")
    lowered = (not sure or pyauth.gapped(project, sym)) and pyauth.body_denies(project, sym, mode="blind")
    return sure, loose, lowered, not sure and pyauth.switched(project, sym)


# -- what a login decorator hands back ------------------------------------------

_FN = (ast.FunctionDef, ast.AsyncFunctionDef)


def _own_nodes(fn: ast.AST):
    """The nodes of `fn` itself: a def, lambda or class inside it is given, what is in it is not."""
    todo = list(fn.body) if isinstance(fn.body, list) else [fn.body]
    while todo:
        n = todo.pop()
        yield n
        if not isinstance(n, (*_FN, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))


def _exits(stmts: list, truth) -> tuple:
    """(the `return` statements that can be reached, whether the end of `stmts` can be). `truth(test)`: True or
    False where the test is known, else None."""
    out: list = []
    for st in stmts:
        if isinstance(st, ast.Return):
            return out + [st], False
        if isinstance(st, ast.Raise):
            return out, False
        if isinstance(st, ast.If):
            known = truth(st.test)
            arms = [st.body, st.orelse] if known is None else [st.body if known else st.orelse]
        elif isinstance(st, ast.Try):
            arms = [st.body + st.orelse, *(h.body for h in st.handlers)]
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            arms = [st.body]
        elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
            arms = [st.body, st.orelse, []]
        elif isinstance(st, ast.Match):
            last = st.cases[-1]
            total = isinstance(last.pattern, ast.MatchAs) and last.pattern.pattern is None and last.guard is None
            arms = [c.body for c in st.cases] + ([] if total else [[]])
        else:
            continue
        got = [_exits(a, truth) for a in arms]
        out += [r for returns, _ in got for r in returns]
        falls = any(f for _, f in got)
        if isinstance(st, ast.Try) and st.finalbody:
            returns, through = _exits(st.finalbody, truth)
            out, falls = out + returns, falls and through
        if not falls:
            return out, False
    return out, True


def user_test(project, module: str, call: Optional[ast.Call], prof: Profile):
    """Django's `user_passes_test(...)` as a guard: it protects only when the test it is given is sound."""
    arg = sym = None
    if call is not None:
        arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "test_func"), None)
    ok = False
    if isinstance(arg, ast.Lambda):
        ps = arg.args.posonlyargs + arg.args.args
        ok = bool(ps) and predicate_sound(project, module, arg, prof, None, {ps[0].arg})
    elif arg is not None:
        d = dotted_name(arg)
        sym = project.resolve(module, d) if d else None
        if sym is not None and sym.kind in ("function", "method"):
            ps = sym.node.args.posonlyargs + sym.node.args.args
            ok = bool(ps) and predicate_sound(project, sym.module, sym.node, prof, sym, {ps[0].arg})
    twice = arg is not None and (
        pyauth.shaky(project, Symbol(module, f"<lambda>@{arg.lineno}", "function", arg))
        if isinstance(arg, ast.Lambda) else
        bool(dotted_name(arg)) and project.ambiguous(module, dotted_name(arg))
        or sym is not None and sym.kind in ("function", "method") and pyauth.shaky(project, sym))
    return pyauth.Guard("user_passes_test", "protects" if ok and not twice else "unknown", twice=twice)


_MAX_STEPS = 4000  # values judged for one guard: past this it is not proven
_SELF_WRAPPERS = frozenset({"wrapt.decorator", "decorator.decorator"})
_CASTS = frozenset({"typing.cast", "typing_extensions.cast"})


def _every(results):
    """Of answers that all have to hold: False, True, or -- where all of them rest only on what is still being judged
    -- the set of those things. Such a set holds beside a proven path and is no proof by itself. None at all is True:
    nothing is handed back."""
    seen: list = []
    for r in results:
        if not r:
            return False
        seen.append(r)
    return frozenset().union(*seen) if seen and all(isinstance(r, frozenset) for r in seen) else True


def _without(got, key):
    """`got`, the answer for `key`: what rests on nothing but `key` itself has no proven path."""
    return (got - {key}) or False if isinstance(got, frozenset) else got


class _Given(ast.expr):
    """An argument that is already judged."""
    _fields = ()

    def __init__(self, proven):
        super().__init__()
        self.proven = proven


def _placed(args: list, keywords: list = ()) -> ast.Call:
    return ast.Call(ast.Name("_", ast.Load()), list(args), list(keywords))


class _HandsBack:
    """Whether a decorator hands back, on every path that returns, something proven to run a check. A value is
    proven when it is a function that runs the check, a decorator level that hands back a proven value on every
    path, or what such a level, or a library, gives for one. Project code is always read, never trusted for what it
    is called or given. `_apply` is the one place that says what calling something hands back."""

    def __init__(self, project, prof: Profile, known: set):
        self.project, self.prof, self.known = project, prof, known
        self.busy: set = set()  # (function, what it is given) being judged
        self.memo: dict = {}  # answers that rest on nothing still being judged
        self.loops = 0
        self.left = _MAX_STEPS
        self.kept: list = []  # tables whose `id` is part of a memo key

    def _once(self, key, work):
        if key in self.memo:
            return self.memo[key]
        before = self.loops
        got = work()
        if self.loops == before:
            self.memo[key] = got
        return got

    def _loop(self, key):
        self.loops += 1
        return frozenset({key})

    def _spent(self) -> bool:
        self.left -= 1
        return self.left < 0

    def runs(self, node: ast.AST, sym: Symbol) -> bool:
        """`node`, a function or lambda written in `sym`, denies before what it protects runs."""
        key = ("runs", id(node))
        if key not in self.memo:
            self.memo[key] = self._runs(node, sym)
        return self.memo[key]

    def _runs(self, node: ast.AST, sym: Symbol) -> bool:
        project, prof = self.project, self.prof
        denyish, swallows, _leaves = _tools(project, sym, prof)[:3]
        if not any(denyish(n, False) or isinstance(n, ast.Call) and _gates_caller(project, sym.module, n, prof)
                   for n in ast.walk(node)):
            return False
        if isinstance(node, ast.Lambda):
            return True
        bound = _bound_params(project, sym.module, sym.node, prof.plain_params) | _request_params(sym.node)
        ev = _Ev(project, sym, prof, _req_vars(sym.node, bound))
        _evidence_vars(ev)
        return _guard_flow_ok(project, sym, prof, ev, denyish, swallows, node)

    def _function(self, node: ast.AST, sym: Symbol, scopes: list):
        """`node` as a value: the check itself, or a level that hands back a proven one."""
        def work():
            got = self.level(node, sym, scopes, {}, {}) or self.runs(node, sym)
            return self.decorated(node, sym, scopes, got)

        outer = scopes[0] if scopes else None
        return self._once(("value", id(node), id(outer)), work)

    # -- one function body --

    def level(self, node: ast.AST, sym: Symbol, scopes: list, given: dict, switches: dict):
        """Every way out of `node` hands back something proven. `given`: the parameters that are. `switches`: the
        parameters whose value is a literal for this call."""
        outer = scopes[0] if scopes else None
        key = (id(node), tuple(sorted(given.items())), repr(sorted(switches.items(), key=lambda kv: kv[0])),
               id(outer))
        if key in self.busy:
            return self._loop(key)
        if len(self.busy) > 20 or self._spent():
            return False

        def work():
            self.busy.add(key)
            try:
                got = self._within(node, sym, scopes, given, switches,
                                   lambda v, inner: self.value(v, sym, inner, set()))
                return False if got is None else _without(_every(got), key)
            finally:
                self.busy.discard(key)

        return self._once(key, work)

    def _within(self, node: ast.AST, sym: Symbol, scopes: list, given: dict, switches: dict, then):
        """`then(value, scopes)` for every value `node` can return, or None if its end can be reached."""
        a = node.args
        params = [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if x is not None]
        # name -> (is it proven as a parameter (None: not one), the defs of that name, the values bound to it)
        names: dict = {p: (given.get(p, False), [], []) for p in params}
        own = [] if isinstance(node, ast.Lambda) else list(_own_nodes(node))
        for n in own:
            if isinstance(n, _FN):
                names.setdefault(n.name, (None, [], []))[1].append(n)
        for name, bound_to in _bindings(node, own, stored_only=True):
            names.setdefault(name, (None, [], []))[2].append(bound_to)
        for n in own:
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for alias in n.names:
                    held = names.get(alias.asname or alias.name.split(".")[0])
                    if held is not None:
                        held[2].append(None)  # an import binds it again

        env = {k: v for k, v in (scopes[0]["<env>"][0] if scopes else {}).items() if k not in names}
        # A parameter the body binds again, in any way, is not the literal it came in as.
        env.update({k: v for k, v in switches.items() if k in names and not names[k][1] and not names[k][2]
                    and not any(isinstance(n, ast.Name) and n.id == k and not isinstance(n.ctx, ast.Load)
                                for n in ast.walk(node))})
        data: set = set()
        if env and not isinstance(node, ast.Lambda):
            data = callargs._settle(node, env)
        names["<env>"] = (env, data)
        self.kept.append(names)
        inner = [names, *scopes]
        if isinstance(node, ast.Lambda):
            return (then(v, inner) for v in [node.body])
        returns, falls = _exits(node.body, lambda test: self._truth(test, inner))
        return None if falls else (then(r.value, inner) for r in returns)

    def _truth(self, test: ast.AST, scopes: list) -> Optional[bool]:
        """True or False where `test` is computed from literals, as callargs.py reads it; else None."""
        if isinstance(test, ast.Constant):
            return bool(test.value)
        env, data = scopes[0]["<env>"] if scopes else ({}, set())
        if not env:
            return None
        try:
            kind, got = callargs._Reader(env, data, False).test(test)
        except (callargs._Unread, KeyError, TypeError, ValueError):
            return None
        return bool(got) if kind == "const" else None

    # -- decorators --

    def decorated(self, node: ast.AST, sym: Symbol, scopes: list, got):
        """`got`: whether `node` as written is proven. `@d def x` is `x = d(x)`."""
        for i, dec in enumerate(reversed(getattr(node, "decorator_list", []))):
            here = self.project.at(sym.module, dec, dotted_name(dec)) if not scopes else sym.module
            d = dotted_name(dec)
            if (d and self.project.qualify(here, d) in _SELF_WRAPPERS and self.project.resolve(here, d) is None
                    and not self.project.local_unresolved(here, d)):
                got = got if i else True  # the library makes the function under it the wrapper
                continue
            at = sym if here == sym.module else Symbol(here, sym.qualname, sym.kind, sym.node)
            got = self._apply(dec, _placed([_Given(got)]), at, scopes, set())
        return got

    # -- values and calls --

    def value(self, v: Optional[ast.AST], sym: Symbol, scopes: list, seen: set):
        if isinstance(v, _Given):
            return v.proven
        if v is None or self._spent():
            return False
        if isinstance(v, (ast.Await, ast.NamedExpr)):
            return self.value(v.value, sym, scopes, seen)
        if isinstance(v, ast.IfExp):
            known = self._truth(v.test, scopes)
            arms = [v.body, v.orelse] if known is None else [v.body if known else v.orelse]
            return _every(self.value(x, sym, scopes, seen) for x in arms)
        if isinstance(v, ast.BoolOp):
            return _every(self.value(x, sym, scopes, seen) for x in v.values)
        if isinstance(v, ast.Lambda):
            return self._function(v, sym, scopes)
        if isinstance(v, ast.Name):
            for i, names in enumerate(scopes):
                if v.id in names:
                    mark = (id(names), v.id)
                    if mark in seen:
                        return self._loop(mark)  # `w = csrf_exempt(w)`: the other bindings decide
                    param, defs, held = names[v.id]
                    inner, again = scopes[i:], seen | {mark}
                    return self._once(mark, lambda: _without(_every(
                        [*([] if param is None else [param]),
                         *(self._function(d, sym, inner) for d in defs),
                         *(self.value(x, sym, inner, again) for x in held)]), mark))
        if isinstance(v, (ast.Name, ast.Attribute)):
            d = dotted_name(v)
            got = self.project.resolve(sym.module, d) if d else None
            if got is not None and got.kind in ("function", "method"):
                return self._function(got.node, got, [])
            return (got is None and bool(d) and d.rpartition(".")[2] in self.known - {"user_passes_test"}
                    and not self.project.local_unresolved(sym.module, d))
        if isinstance(v, ast.Call):
            return self._apply(v.func, v, sym, scopes, seen)
        return False

    def _apply(self, func: ast.AST, call: ast.Call, sym: Symbol, scopes: list, seen: set,
               site: Optional[tuple] = None):
        """What calling `func` with the arguments of `call` hands back is proven. `site`: (symbol, scopes, seen)
        where the arguments are written, when that is not where `func` is."""
        if self._spent():
            return False
        site = site or (sym, scopes, seen)

        def again(f, c=call, at=sym, around=scopes, past=seen, where=site):
            return self._apply(f, c, at, around, past, where)

        if isinstance(func, (ast.Await, ast.NamedExpr)):
            return again(func.value)
        if isinstance(func, ast.IfExp):
            known = self._truth(func.test, scopes)
            arms = [func.body, func.orelse] if known is None else [func.body if known else func.orelse]
            return _every(again(f) for f in arms)
        if isinstance(func, ast.BoolOp):
            return _every(again(f) for f in func.values)
        if isinstance(func, ast.Lambda):
            return self._called(func, sym, scopes, call, site, False)
        if isinstance(func, ast.Call):
            return self._made_by(func, call, sym, scopes, seen, site)
        if not isinstance(func, (ast.Name, ast.Attribute)):
            return False
        if isinstance(func, ast.Name):
            for i, names in enumerate(scopes):
                if func.id in names:
                    mark = ("call", id(names), func.id)
                    if mark in seen:
                        return self._loop(mark)
                    param, defs, held = names[func.id]
                    return _without(_every(
                        [*([] if param is None else [param]),  # calling what was given: only a proven one
                         *(self._called(d, sym, scopes[i:], call, site, False) for d in defs),
                         *(h is not None and again(h, around=scopes[i:], past=seen | {mark}) for h in held)]), mark)
        d = dotted_name(func)
        got = resolve_call(self.project, sym, ast.Call(func, [], []))
        if got is not None and got.kind in ("function", "method"):
            return self._called(got.node, got, [], call, site, self._bound(got, func, sym))
        if got is not None and got.kind == "class":
            return self._instance(got, call, site)
        held = self.project.resolve(sym.module, d) if d else None
        if held is not None and held.kind == "assign":
            value = getattr(held.node, "value", None)
            if ("call", held) in seen:
                return self._loop(("call", held))
            return value is not None and again(value, at=Symbol(held.module, held.qualname, held.kind, held.node),
                                               around=[], past=seen | {("call", held)})
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id in ("self", "cls"):
                return False  # not a method: what the object holds there is not written here
            cls = self._class_of(func.value, sym, scopes)
            if cls is not None:
                m = find_method(self.project, cls, func.attr)
                return m is not None and self._called(m.node, m, [], call, site, self._bound(m, func, sym))
        if d and self.project.local_unresolved(sym.module, d):
            return False
        return self._library(func, call, sym, scopes, seen, site)

    def _bound(self, m: Symbol, func: ast.AST, sym: Symbol) -> bool:
        """The first parameter of `m` is not filled by the arguments written."""
        if m.kind != "method" or not isinstance(func, ast.Attribute):
            return False
        leaves = {dotted_name(x) for x in m.node.decorator_list}
        if "staticmethod" in leaves:
            return False
        if "classmethod" in leaves:
            return True
        base = self._named(func.value, sym.module)
        return base is None or base.kind != "class"

    def _named(self, node: ast.AST, module: str) -> Optional[Symbol]:
        """What the dotted name `node` stands for, followed through plain `a = b`."""
        for _ in range(5):
            d = dotted_name(node)
            got = self.project.resolve(module, d) if d else None
            if got is None or got.kind != "assign":
                return got
            node, module = getattr(got.node, "value", None), got.module
        return None

    def _class_of(self, base: ast.AST, sym: Symbol, scopes: list, depth: int = 3) -> Optional[Symbol]:
        """The project class `base` is an object of, when that is written."""
        if depth < 0:
            return None
        if isinstance(base, ast.Call):
            got = resolve_call(self.project, sym, base)
            return got if got is not None and got.kind == "class" else None
        values: list = []
        if isinstance(base, ast.Name) and any(base.id in names for names in scopes):
            values = next(names[base.id][2] for names in scopes if base.id in names)
        else:
            d = dotted_name(base)
            got = self.project.resolve(sym.module, d) if d else None
            if got is not None and got.kind == "assign":
                named = self._named(base, sym.module)
                if named is not None and named.kind == "class":
                    return named  # the class under another name
                values = [getattr(got.node, "value", None)]
        for v in values:
            cls = v is not None and self._class_of(v, sym, scopes, depth - 1)
            if cls:
                return cls
        return None

    def _arguments(self, fn: ast.AST, call: ast.Call, site: tuple, bound: bool) -> tuple:
        """(the parameters of `fn` that `call` fills with something proven, its switches for that call)."""
        sym, scopes, seen = site
        names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)][1 if bound else 0:]
        given: dict = {}
        for name, a in zip(names, call.args):
            if isinstance(a, ast.Starred):
                break
            given[name] = self.value(a, sym, scopes, seen)
        given.update({k.arg: self.value(k.value, sym, scopes, seen) for k in call.keywords if k.arg is not None})
        return given, self.switches(fn, call, scopes[0]["<env>"][0] if scopes else {}, sym.module, bound)

    def switches(self, fn: ast.AST, call: ast.Call, env: dict, module: str, bound: bool) -> dict:
        """The literal values `call` gives the parameters of `fn`, defaults included, as callargs.py binds them."""
        if isinstance(fn, ast.Lambda):
            return {}
        first = ast.Name("_", ast.Load())
        written = ast.Call(ast.Attribute(first, "_", ast.Load()) if bound else first, call.args, call.keywords)
        held = SimpleNamespace(node=SimpleNamespace(_env=env))
        got = callargs.bind(self.project, held, module, written,
                            Symbol(module, "_", "method" if bound else "function", fn))
        unread = callargs.UNREAD
        return {k: v for k, v in got.items() if v is not unread and not (isinstance(v, tuple) and unread in v)}

    def _called(self, fn: ast.AST, sym: Symbol, scopes: list, call: ast.Call, site: tuple, bound: bool):
        given, switches = self._arguments(fn, call, site, bound)
        got = self.level(fn, sym, scopes, given, switches)
        return got and self.decorated(fn, sym, scopes, got)

    def _made_by(self, func: ast.Call, call: ast.Call, sym: Symbol, scopes: list, seen: set, site: tuple):
        """`func(...)(...)`: what the thing `func` makes hands back."""
        inner = func.func
        if self._spent():
            return False
        where, around, fn, bound = sym, scopes, None, False
        if isinstance(inner, ast.Name) and any(inner.id in names for names in scopes):
            i = next(i for i, names in enumerate(scopes) if inner.id in names)
            param, defs, held = scopes[i][inner.id]
            mark = ("made", id(scopes[i]), inner.id)
            if mark in seen:
                return self._loop(mark)
            if param is not None and not defs and not held:
                return bool(param)
            return _without(_every(
                [*(self._factory(d, sym, scopes[i:], func, call, seen, site, False) for d in defs),
                 *(h is not None and self._apply(ast.Call(h, func.args, func.keywords), call, sym, scopes[i:],
                                                 seen | {mark}, site) for h in held)]), mark)
        d = dotted_name(inner) if isinstance(inner, (ast.Name, ast.Attribute)) else None
        got = resolve_call(self.project, sym, func) if d or isinstance(inner, ast.Attribute) else None
        if got is not None and got.kind in ("function", "method"):
            where, around, fn, bound = got, [], got.node, self._bound(got, inner, sym)
        elif got is not None and got.kind == "class":
            run = find_method(self.project, got, "__call__")
            return (self._instance(got, func, (sym, scopes, seen)) is not False and run is not None
                    and self._called(run.node, run, [], call, site, True))
        else:
            held = self.project.resolve(sym.module, d) if d else None
            if held is not None and held.kind == "assign":
                value = getattr(held.node, "value", None)
                if ("made", held) in seen:
                    return self._loop(("made", held))
                return value is not None and self._apply(
                    ast.Call(value, func.args, func.keywords), call,
                    Symbol(held.module, held.qualname, held.kind, held.node), [], seen | {("made", held)}, site)
            if isinstance(inner, ast.Attribute):
                cls = self._class_of(inner.value, sym, scopes)
                if cls is not None:
                    m = find_method(self.project, cls, inner.attr)
                    if m is None:
                        return False
                    where, around, fn, bound = m, [], m.node, self._bound(m, inner, sym)
        if fn is not None:
            return self._factory(fn, where, around, func, call, seen, site, bound)
        q = self.project.qualify(sym.module, d) if d else ""
        given = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "wrapper"), None)
        if q == "functools.wraps":
            return given is not None and self.value(given, *site)
        if q == "functools.partial" and func.args:
            held = self.value(func, sym, scopes, set())
            if held:
                return held
            merged = _placed([*(_Given(self.value(a, sym, scopes, set())) for a in func.args[1:]),
                              *(_Given(self.value(a, *site)) for a in call.args)],
                             [*func.keywords, *call.keywords])
            return self._apply(func.args[0], merged, sym, scopes, seen)
        made = self.value(func, sym, scopes, set())  # a library guard factory, or one that wraps what it is given
        if made or (d and d.rpartition(".")[2] == "user_passes_test" and "user_passes_test" in self.known):
            return made or (given is not None and self.value(given, *site))
        if isinstance(inner, ast.Call) or pyauth.optional_login(self.project, site[0].module, call) != "no":
            return False
        return given is not None and self.value(given, *site)

    def _factory(self, fn: ast.AST, sym: Symbol, scopes: list, made: ast.Call, call: ast.Call, seen: set,
                 site: tuple, bound: bool):
        """`fn(...)(...)`: every value the factory `fn` returns, called with the arguments of `call`."""
        key = ("factory", id(fn), id(made), id(call))
        if key in self.busy:
            return self._loop(key)
        if len(self.busy) > 20:
            return False
        given, switches = self._arguments(fn, made, (sym, scopes, seen) if scopes else site, bound)
        self.busy.add(key)
        try:
            got = self._within(fn, sym, scopes, given, switches,
                               lambda v, inner: v is not None and self._apply(v, call, sym, inner, seen, site))
            return False if got is None else _without(_every(got), key)
        finally:
            self.busy.discard(key)

    def _library(self, func: ast.AST, call: ast.Call, sym: Symbol, scopes: list, seen: set, site: tuple):
        """A callee with no project code behind it."""
        d = dotted_name(func) or ""
        q = self.project.qualify(sym.module, d) if d else ""
        leaf = q.rpartition(".")[2]
        args = call.args

        def ok(x):
            return self.value(x, *site)

        if isinstance(func, ast.Attribute) and func.attr == "__new__":
            base = func.value
            if (isinstance(base, ast.Call) and dotted_name(base.func) == "super"
                    or isinstance(base, ast.Name) and base.id == "object") \
                    and args and isinstance(args[0], ast.Name):
                return True  # a new object of the class, not what was given
        if q in _CASTS:
            val = args[1] if len(args) > 1 else next((k.value for k in call.keywords if k.arg == "val"), None)
            return val is not None and ok(val)
        if q == "functools.partial" and args:
            held = ok(args[0])
            if held or len(args) > 1:
                return held
            # `partial(guard, role=role)`: the function comes later, as for `@guard` with these options
            return self._apply(args[0], _placed([_Given(False)], call.keywords), *site)
        if "user_passes_test" in self.known and leaf == "user_passes_test":
            return user_test(self.project, sym.module, call, self.prof).verdict == "protects"
        if pyauth.optional_login(self.project, sym.module, call) != "no":
            return False
        if leaf in self.known:
            return True
        # A library call hands on what it is given first: `csrf_exempt(wrapper)`, `update_wrapper(wrapper, f)`.
        first = next((k.value for k in call.keywords if k.arg == "wrapper"), args[0] if args else None)
        return first is not None and ok(first)

    def _instance(self, cls: Symbol, call: ast.Call, site: tuple):
        """An object of `cls` made with the arguments of `call`: calling it is the check, or hands back a proven
        one."""
        made = find_method(self.project, cls, "__new__")
        if made is not None and not self._called(made.node, made, [], call, site, True):
            return False
        run = find_method(self.project, cls, "__call__")
        got = run is not None and self._function(run.node, run, [])
        return got and self.decorated(cls.node, cls, [], got)  # `@d class C` is `C = d(C)`


class _Made(_HandsBack):
    """The same reading for a dependency made by a call: what the call hands back is run by the framework, so a
    function there is proven only when `denies` says that it, as a dependency, runs the check."""

    def __init__(self, project, prof: Profile, known: set, denies: Callable):
        super().__init__(project, prof, known)
        self.denies = denies

    def runs(self, node: ast.AST, sym: Symbol) -> bool:
        key = ("runs", id(node))
        if key not in self.memo:
            self.memo[key] = self.denies(node, sym)
        return self.memo[key]

    def _function(self, node: ast.AST, sym: Symbol, scopes: list):
        return self.decorated(node, sym, scopes, self.runs(node, sym))  # run, not called for what it returns

    def value(self, v: Optional[ast.AST], sym: Symbol, scopes: list, seen: set):
        if isinstance(v, (ast.Name, ast.Attribute)) \
                and not (isinstance(v, ast.Name) and any(v.id in names for names in scopes)):
            d = dotted_name(v)
            if d and self.project.ambiguous(sym.module, d):
                return False
            held = self.project.resolve(sym.module, d) if d else None
            if held is not None and held.kind == "assign":  # `admin = require('admin')`, then `return admin`
                if held in seen:
                    return self._loop(held)
                at = Symbol(held.module, held.qualname, held.kind, held.node)
                return self.value(getattr(held.node, "value", None), at, [], seen | {held})
        return super().value(v, sym, scopes, seen)


def makes_a_check(project, prof: Profile, known: set, denies: Callable, module: str, call: ast.Call,
                  sym: Symbol) -> bool:
    """Whether `call`, written in `module` for the project function or class `sym`, hands back on every path
    something that runs a check."""
    judge = _Made(project, prof, known, denies)
    site = (Symbol(module, "<dependency>", "function", call), [], set())
    try:
        if sym.kind == "class":
            return judge._instance(sym, call, site) is True
        run = callargs.specialise(project, sym, callargs.bind(project, None, module, call, sym))
        return judge._called(run.node, run, [], call, site, judge._bound(sym, call.func, site[0])) is True
    except RecursionError:
        return False


def always_wraps(project, sym: Symbol, prof: Profile, known: set, plain: bool = False) -> bool:
    """A login decorator, or a class used as one, never hands back a function that runs no check. `plain`: it is
    written without a call, so it runs with its default options."""
    done = project.__dict__.setdefault("_hands_back", {})
    key = (sym.module, id(sym.node), id(prof), frozenset(known), plain)
    if key not in done:
        done[key] = _always_wraps(project, sym, prof, known, plain)
    return done[key]


def _always_wraps(project, sym: Symbol, prof: Profile, known: set, plain: bool) -> bool:
    judge = _HandsBack(project, prof, known)
    try:
        if sym.kind in ("function", "method"):
            fn = sym.node
            env = {k: v for k, v in getattr(fn, "_env", {}).items() if v is not callargs.UNREAD
                   and not (isinstance(v, tuple) and callargs.UNREAD in v)}
            if plain:  # the function it decorates is its only argument
                env = judge.switches(fn, _placed([ast.Name("request", ast.Load())]), {}, sym.module,
                                     sym.kind == "method")
            got = judge.level(fn, sym, [], {}, env)
            return judge.decorated(fn, sym, [], got) is True
        if sym.kind != "class":
            return True
        made, run = (find_method(project, sym, n) for n in ("__new__", "__call__"))
        options = {} if made is None or not plain else judge.switches(
            made.node, _placed([ast.Name("request", ast.Load())]), {}, made.module, True)
        got = _every([made is None or judge.level(made.node, made, [], {}, options),
                      run is None or judge._function(run.node, run, [])])
        return judge.decorated(sym.node, sym, [], got) is True
    except RecursionError:
        return False


def _ended(project) -> set:
    """The functions of which a denial may be ended or skipped, as found while judging them."""
    return project.__dict__.setdefault("_ended_denials", set())


def gate(project, guard, prof: Profile, known: Optional[set] = None, plain: bool = False):
    """Downgrade a resolved "protects" guard to "unknown" unless its body is sound. `known`: the guard is
    used as a decorator, which also has to hand back the check on every path (see `_HandsBack`). `plain`: the
    decorator is written without a call."""
    sym = guard.symbol
    if guard.verdict != "protects" or sym is None:
        return guard
    sound = guard_sound(project, sym, prof)
    wraps = known is None or always_wraps(project, sym, prof, known, plain)
    if sound and wraps:
        return guard
    # Lowered: it holds a check that would protect, but a path can leave without it, so the rules on protected
    # routes go on.
    lowered = sound or not wraps and any(_HandsBack(project, prof, known).runs(n, sym) for n in ast.walk(sym.node)
                                         if isinstance(n, _FN) and n is not sym.node)
    return pyauth.Guard(guard.name, "unknown", sym, twice=pyauth.shaky(project, sym),
                        lowered=lowered or guard.lowered or pyauth.gapped(project, sym)
                        or any(s in _ended(project) for s in [sym, *pyauth.reached(project, sym)]),
                        switched=pyauth.switched(project, sym))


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
        if isinstance(n, ast.Call) and verifier_call(project, module, n, prof) \
                and pyauth.optional_login(project, module, n) == "no":
            return True
        if prof.server_leaf(project, module, n, svars):
            return True
    if depth > 0:
        for callee in pyauth.called(project, sym):
            if (callee.kind in ("function", "method")
                    and real_auth(project, callee.module, callee, prof, depth - 1, seen)):
                return True
    return False


# -- boolean predicates (DRF has_permission, test_func, user_passes_test callables) --------

_BOOL_WRAPPERS = frozenset({"bool", "all", "any"})


def _terminates(body: list) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise))


def predicate_sound(project, module: str, node: ast.AST, prof: Profile, owner: Optional[Symbol] = None,
                    user_params: Iterable = (), depth: int = 2, _seen: Optional[set] = None) -> bool:
    """A function whose truthy result lets the request through (`has_permission`, `test_func`, a
    `user_passes_test` callable) is trusted only when EVERY allowing path is gated by positive
    server-side evidence: a `return True` (or any truthy return) must sit behind an earlier
    auth-state deny, inside an auth-state `if`, or the returned expression itself must be positive
    (auth state, a verifier, a lookup or comparison of a request value). An allowing exit under a
    method, config or other non-auth condition, `A or <non-auth>`, an inverted test
    (`is_anonymous`, `== False`) and presence-only checks of request values are not sound.
    `user_params` name parameters that hold the user object itself (`lambda u: u.is_staff`)."""
    seen = _seen if _seen is not None else set()
    if id(node) in seen:
        return False
    seen.add(id(node))
    body = [ast.Return(value=node.body)] if isinstance(node, ast.Lambda) else list(getattr(node, "body", []))
    rebound = {nm for nm, _ in _bindings(node)}
    svars = set(_server_vars(project, module, node, prof)) | {"." + p for p in user_params if p not in rebound}
    reqv: set = set()
    lookups: set = set()
    if owner is not None:
        reqv = _req_vars(node, _bound_params(project, module, node, prof.plain_params) | _request_params(node))
        lookups = _lookup_vars(project, owner, reqv)

    def user_obj(n: ast.AST) -> bool:
        if prof.alias_leaf is not None and prof.alias_leaf(n):
            return True
        return isinstance(n, ast.Name) and "." + n.id in svars

    def evid(e: ast.AST) -> bool:
        for n in ast.walk(e):
            if prof.server_leaf(project, module, n, svars):
                return True
            if isinstance(n, ast.Call) and verifier_call(project, module, n, prof):
                return True
        return owner is not None and _test_evidence(project, module, owner, e, reqv, lookups)

    def neg_auth(t: ast.AST) -> bool:
        """`t` being falsy proves the caller is authenticated (`request.user.is_anonymous`,
        `request.user.id is None`, `... is False`)."""
        for n in ast.walk(t):
            if isinstance(n, ast.Attribute) and n.attr in _NEG_ATTRS and user_obj(n.value):
                return True
            if isinstance(n, ast.Compare) and len(n.ops) == 1:
                op, right = n.ops[0], n.comparators[0]
                if isinstance(op, (ast.Is, ast.Eq)) and _presence_const(right) and evid(n.left):
                    return True
        return False

    def returns_positive(callee: Symbol) -> bool:
        # A helper that only ever returns constants cannot carry evidence.
        return any(isinstance(r, ast.Return) and r.value is not None and not isinstance(r.value, ast.Constant)
                   for r in ast.walk(callee.node))

    def pos(e: ast.AST) -> bool:
        if isinstance(e, ast.BoolOp):
            return (any(pos(v) for v in e.values) if isinstance(e.op, ast.And)
                    else all(pos(v) for v in e.values))
        if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
            return neg_auth(e.operand)
        if isinstance(e, ast.IfExp):
            return pos(e.body) and pos(e.orelse)
        if isinstance(e, ast.Await):
            return pos(e.value)
        if isinstance(e, ast.Constant):
            return False
        if isinstance(e, ast.Compare):
            for op, c in zip(e.ops, e.comparators):
                if _presence_const(c) and isinstance(op, (ast.Eq, ast.Is, ast.In)):
                    return False
            if _presence_const(e.left) and isinstance(e.ops[0], (ast.Eq, ast.Is)):
                return False
            return evid(e)
        if isinstance(e, ast.Call):
            if _leaf_of(e) in _BOOL_WRAPPERS and e.args:
                return pos(e.args[0])
            callee = pyauth.at_call(project, owner, e) if owner is not None else None
            if callee is not None and callee.kind in ("function", "method") and depth > 0:
                cargs = getattr(callee.node, "args", None)
                cparams = [a.arg for a in (cargs.posonlyargs + cargs.args)] if cargs else []
                if cparams and cparams[0] in ("self", "cls"):
                    cparams = cparams[1:]
                ups = {cparams[i] for i, a in enumerate(e.args) if i < len(cparams) and user_obj(a)}
                return (predicate_sound(project, callee.module, callee.node, prof, callee, ups, depth - 1, seen)
                        and returns_positive(callee))
            return evid(e)
        return evid(e)

    def falsy(t: ast.AST) -> bool:
        """`t` being falsy implies the caller is authenticated."""
        if isinstance(t, ast.BoolOp):
            return (any(falsy(v) for v in t.values) if isinstance(t.op, ast.Or)
                    else all(falsy(v) for v in t.values))
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return pos(t.operand)
        return neg_auth(t)

    def gating_call(call: ast.Call) -> bool:
        if pyauth.optional_login(project, module, call) != "no":
            return False
        if verifier_call(project, module, call, prof):
            return True
        callee = pyauth.at_call(project, owner, call) if owner is not None else None
        return (callee is not None and callee.kind in ("function", "method")
                and pyauth.deny_strength(project, callee, 2) == "strong"
                and real_auth(project, callee.module, callee, prof) and guard_sound(project, callee, prof))

    def ret_ok(v: Optional[ast.AST], gated: bool) -> bool:
        if v is None:
            return True
        if isinstance(v, ast.Constant):
            return not v.value or gated
        return gated or pos(v)

    def walk(stmts: list, gated: bool) -> bool:
        for st in stmts:
            if isinstance(st, ast.Raise):
                gated = True  # an unconditional deny: whatever follows is unreachable
            if isinstance(st, ast.Return):
                if not ret_ok(st.value, gated):
                    return False
            elif isinstance(st, ast.If):
                if not (walk(st.body, gated or pos(st.test)) and walk(st.orelse, gated or falsy(st.test))):
                    return False
                if not st.orelse and _terminates(st.body) and falsy(st.test):
                    gated = True
            elif isinstance(st, ast.Try):
                if not (walk(st.body, gated) and all(walk(h.body, gated) for h in st.handlers)
                        and walk(st.orelse, gated) and walk(st.finalbody, gated)):
                    return False
            elif isinstance(st, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                if not (walk(st.body, gated) and walk(getattr(st, "orelse", []), gated)):
                    return False
            elif isinstance(st, ast.Expr):
                v = st.value.value if isinstance(st.value, ast.Await) else st.value
                if isinstance(v, ast.Call) and gating_call(v):
                    gated = True
            elif hasattr(ast, "Match") and isinstance(st, ast.Match):
                if not all(walk(c.body, gated) for c in st.cases):
                    return False
        return True

    return walk(body, False)
