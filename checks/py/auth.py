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

from checks.py.callgraph import call_name, callees, resolve_call
from checks.py.project import PyProject, Symbol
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
_VERIFY_LEAF = re.compile(r"(?i)verify|decode|authenticate|check_password|check_auth|validate_token|require_")
_DENY_CALLS = frozenset({
    "abort", "redirect_to_login", "HttpResponseForbidden", "HttpResponseNotAllowed",
    "PermissionDenied", "NotAuthenticated", "AuthenticationFailed", "Unauthorized",
    "Forbidden",
})
_REDIRECTS = frozenset({"redirect", "HttpResponseRedirect"})
_PERMISSION_METHODS = frozenset({"has_permission", "has_object_permission"})
_DENY_CODES = (401, 403)


def is_auth_named(name: str) -> bool:
    return bool(_AUTH_NAME.search(name))


def _leaf(name: str) -> str:
    return name.rpartition(".")[2]


def _is_deny_code(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        return expr.value in _DENY_CODES and not isinstance(expr.value, bool)
    if isinstance(expr, ast.Attribute):
        return any(str(c) in expr.attr for c in _DENY_CODES)
    if isinstance(expr, ast.Name):
        return any(str(c) in expr.id for c in _DENY_CODES)
    return False


def _has_login_string(call: ast.Call) -> bool:
    for arg in list(call.args) + [k.value for k in call.keywords]:
        for n in ast.walk(arg):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and "login" in n.value.lower():
                return True
    return False


def _node_denies(project: PyProject, sym: Symbol, node: ast.AST) -> bool:
    if isinstance(node, ast.Raise):
        return True
    if isinstance(node, ast.Return):
        v = node.value
        return isinstance(v, ast.Tuple) and bool(v.elts) and _is_deny_code(v.elts[-1])
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in _PERMISSION_METHODS:
        for r in ast.walk(node):
            if isinstance(r, ast.Return):
                v = r.value
                if not (isinstance(v, ast.Constant) and v.value is True):
                    return True
        return False
    if isinstance(node, ast.Call):
        name = call_name(project, sym, node)
        leaf = _leaf(name)
        if leaf in _DENY_CALLS:
            return True
        if leaf in _REDIRECTS and _has_login_string(node):
            return True
        for kw in node.keywords:
            if kw.arg in ("status", "status_code") and _is_deny_code(kw.value):
                return True
        if leaf and _VERIFY_LEAF.search(leaf) and resolve_call(project, sym, node) is None:
            return True
    return False


def body_denies(project: PyProject, sym: Symbol, depth: int = 3,
                _seen: Optional[set] = None) -> bool:
    """True when `sym` visibly denies a request: a raise, an abort/forbidden
    response, a login redirect, a 401/403 status, a falsy has_permission, a
    token/credential verifier call, or a resolved callee that does (depth-limited,
    cycle-safe)."""
    if depth <= 0:
        return False
    seen = _seen if _seen is not None else set()
    if sym in seen:
        return False
    seen.add(sym)
    for node in ast.walk(sym.node):
        if _node_denies(project, sym, node):
            return True
    for callee in callees(project, sym):
        if callee.kind != "assign" and body_denies(project, callee, depth - 1, seen):
            return True
    return False


@dataclass
class Guard:
    name: str
    verdict: str  # "protects" | "never" | "unknown" | "not_guard"
    symbol: Optional[Symbol] = None


def classify_guard(project: PyProject, module: str, dotted: str, known: set[str]) -> Guard:
    leaf = _leaf(dotted)
    if leaf in PUBLIC_MARKERS:
        return Guard(dotted, "not_guard")
    sym = project.resolve(module, dotted)
    if sym is not None and sym.kind != "assign":
        if body_denies(project, sym):
            return Guard(dotted, "protects", sym)
        return Guard(dotted, "never" if is_auth_named(leaf) else "not_guard", sym)
    if sym is not None:
        # Rebound in the project (e.g. `x = factory()`): its behaviour is not visible,
        # so a known library name must not be trusted here.
        if leaf in NON_AUTH_DECORATORS:
            return Guard(dotted, "not_guard", sym)
        return Guard(dotted, "unknown" if is_auth_named(leaf) else "not_guard", sym)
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


def _join(names: list[str]) -> str:
    return ", ".join(dict.fromkeys(n for n in names if n))


def decide(route_guards: list[Guard], globals_: list[tuple[str, str]]) -> AuthResult:
    for g in route_guards:
        if g.verdict == "protects":
            return AuthResult(PROTECTED, source=f"@{g.name}", guards=list(route_guards))
    for verdict, source in globals_:
        if verdict == "protects":
            return AuthResult(PROTECTED, source=source, guards=list(route_guards))
    unresolved = [g.name for g in route_guards if g.verdict == "unknown"]
    unresolved += [src for v, src in globals_ if v == "unknown"]
    if unresolved:
        return AuthResult(UNKNOWN, unresolved=_join(unresolved), guards=list(route_guards))
    return AuthResult(UNPROTECTED, guards=list(route_guards))


def apply(route: Route, result: AuthResult) -> None:
    route.meta["auth_state"] = result.state
    route.meta["auth_source"] = result.source
    if result.unresolved:
        route.meta["auth_unresolved"] = result.unresolved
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
        severity = "medium" if _SENSITIVE_METHODS & {m.upper() for m in route.methods} else "low"
        if state == UNKNOWN:
            unresolved = route.meta.get("auth_unresolved", "")
            out.append(Finding(
                check_id="AUTH-001",
                severity=severity,
                title="Auth mechanism on route could not be resolved",
                description=(
                    "This route uses an auth-looking mechanism whose definition could not be "
                    f"read ({unresolved}), so whether it enforces authentication is unknown. "
                    "Confirm it actually denies unauthenticated requests."
                ),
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
        if g.verdict != "never" or sym is None or sym in seen:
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
    return out
