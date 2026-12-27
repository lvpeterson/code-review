"""Which boto3 service a receiver expression is, when the code proves it.

`service_of(project, sym, expr)` answers "dynamodb", "rds-data", ... only when every binding of
the receiver that is in scope builds that service's client (`boto3.client`, a boto3 Session's
`.client`, `boto3.resource(...).meta.client`). A resource is "resource:<service>". A parameter, a
factory, a non-literal service name, a loop or unpacking target and two services for one name
all give None: the caller treats None as "cannot be told", never as "not this service".
"""
from __future__ import annotations

import ast
from typing import Optional

from checks.py.callgraph import enclosing_class
from checks.py.project import PyProject, Symbol

_SESSIONS = ("boto3.Session", "boto3.session.Session")
_MAX_DEPTH = 6


def _dotted(node) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def _none(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _index(project: PyProject, key: int, root: ast.AST) -> dict:
    """dotted name -> values it is bound to anywhere under `root`; None stands for a binding that
    cannot be read (loop target, unpacking, augmented assignment)."""
    cache = project.__dict__.setdefault("_aws_bindings", {})
    hit = cache.get(key)
    if hit is None:
        hit = cache[key] = {}
        read: set = set()
        for n in ast.walk(root):
            pairs: list = []
            if isinstance(n, ast.Assign):
                pairs = [(t, n.value) for t in n.targets]
            elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                pairs = [(n.target, n.value)]
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                pairs = [(i.optional_vars, i.context_expr) for i in n.items if i.optional_vars is not None]
            for target, value in pairs:
                d = _dotted(target)
                if d:
                    read.add(id(target))
                    if not _none(value):
                        hit.setdefault(d, []).append(value)
        for n in ast.walk(root):
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Store) and id(n) not in read:
                d = _dotted(n)
                if d:
                    hit.setdefault(d, []).append(None)
    return hit


def _bindings(project: PyProject, sym: Symbol, name: str) -> tuple:
    """(values, symbol whose scope they are in) for `name` as seen from `sym`."""
    mod = project.module(sym.module)
    if mod is None:
        return [], sym
    head = name.partition(".")[0]
    if head in ("self", "cls"):
        cls = enclosing_class(project, sym)
        if cls is None:
            return [], sym
        index = _index(project, id(cls.node), cls.node)
        attr = name.partition(".")[2]
        return index.get(f"self.{attr}", []) + index.get(f"cls.{attr}", []) + index.get(attr, []), sym
    fn = sym.node if isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
    if fn is not None:
        a = fn.args
        if head in {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if p is not None}:
            return [], sym
        local = _index(project, id(fn), fn)
        declared = any(isinstance(n, ast.Global) and head in n.names for n in ast.walk(fn))
        if name in local and not declared:
            return local[name], sym
        if head in local and not declared:
            return [], sym
    return _index(project, id(mod.pf.tree), mod.pf.tree).get(name, []), Symbol(sym.module, "<module>", "class", mod.pf.tree)


def service_of(project: PyProject, sym: Symbol, expr, depth: int = 0) -> Optional[str]:
    if depth > _MAX_DEPTH or expr is None:
        return None
    if isinstance(expr, ast.Await):
        return service_of(project, sym, expr.value, depth + 1)
    if isinstance(expr, ast.Call):
        return _constructed(project, sym, expr, depth)
    name = _dotted(expr)
    if name:
        values, scope = _bindings(project, sym, name)
        if values:
            found = {None if v is None else service_of(project, scope, v, depth + 1) for v in values}
            return found.pop() if len(found) == 1 else None
    if isinstance(expr, ast.Attribute) and expr.attr == "client" and isinstance(expr.value, ast.Attribute)             and expr.value.attr == "meta":
        base = service_of(project, sym, expr.value.value, depth + 1)
        return base[len("resource:"):] if base and base.startswith("resource:") else None
    if not name:
        return None
    other = project.resolve(sym.module, name)  # `from clients import db`
    if other is not None and other.kind == "assign" and other.module != sym.module:
        scope = Symbol(other.module, "<module>", "class", project.module(other.module).pf.tree)
        return service_of(project, scope, ast.Name(id=other.qualname, ctx=ast.Load()), depth + 1)
    return None


def _constructed(project: PyProject, sym: Symbol, call: ast.Call, depth: int) -> Optional[str]:
    func = call.func
    d = _dotted(func)
    q = project.qualify(sym.module, d) if d else ""
    if q in ("boto3.client", "boto3.resource"):
        kind = q.rsplit(".", 1)[-1]
    elif (isinstance(func, ast.Attribute) and func.attr in ("client", "resource")
          and _is_session(project, sym, func.value, depth + 1)):
        kind = func.attr
    else:
        return None
    name = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "service_name"), None)
    if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
        return None
    return name.value if kind == "client" else f"resource:{name.value}"


def _is_session(project: PyProject, sym: Symbol, expr, depth: int) -> bool:
    if depth > _MAX_DEPTH:
        return False
    if isinstance(expr, ast.Call):
        d = _dotted(expr.func)
        return bool(d) and project.qualify(sym.module, d) in _SESSIONS
    name = _dotted(expr)
    if not name:
        return False
    values, scope = _bindings(project, sym, name)
    return bool(values) and all(v is not None and _is_session(project, scope, v, depth + 1) for v in values)
