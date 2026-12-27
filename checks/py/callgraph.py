"""Call resolution for the Python engine: map calls inside a symbol to project
symbols (imports, self/cls, super(), inheritance, class instantiation) and give
qualified names to unresolved (external) calls.

Everything is cycle-safe; nothing raises on odd input. Results of `callees` are
cached per project because auth and taint passes call it repeatedly.
"""
from __future__ import annotations

import ast
from typing import Optional

from checks.py.project import PyProject, Symbol


def _dotted(expr: ast.AST) -> str:
    """Dotted name of a Name/Attribute chain, else ''."""
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if not isinstance(expr, ast.Name):
        return ""
    parts.append(expr.id)
    return ".".join(reversed(parts))


def enclosing_class(project: PyProject, sym: Symbol) -> Optional[Symbol]:
    head, sep, _ = sym.qualname.rpartition(".")
    if not sep:
        return None
    cls = project.symbols(sym.module).get(head)
    return cls if cls is not None and cls.kind == "class" else None


def class_bases(project: PyProject, cls: Symbol) -> list[Symbol]:
    """Resolved project bases, transitively, depth-first left to right."""
    out: list[Symbol] = []
    seen: set[Symbol] = {cls}

    def visit(c: Symbol) -> None:
        node = c.node
        if not isinstance(node, ast.ClassDef):
            return
        for b in node.bases:
            name = _dotted(b)
            if not name:
                continue
            base = project.resolve(c.module, name)
            if base is None or base.kind != "class" or base in seen:
                continue
            seen.add(base)
            out.append(base)
            visit(base)

    visit(cls)
    return out


def _own_method(project: PyProject, cls: Symbol, name: str) -> Optional[Symbol]:
    m = project.symbols(cls.module).get(f"{cls.qualname}.{name}")
    return m if m is not None and m.kind == "method" else None


def find_method(project: PyProject, cls: Symbol, name: str) -> Optional[Symbol]:
    found = _own_method(project, cls, name)
    if found is not None:
        return found
    for base in class_bases(project, cls):
        found = _own_method(project, base, name)
        if found is not None:
            return found
    return None


def _self_names(sym: Symbol) -> set[str]:
    names = {"self", "cls"}
    node = sym.node
    if sym.kind == "method" and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args.posonlyargs + node.args.args
        if args:
            names.add(args[0].arg)
    return names


def _usable(sym: Optional[Symbol]) -> Optional[Symbol]:
    return None if sym is None or sym.kind == "assign" else sym


def resolve_call(project: PyProject, sym: Symbol, call: ast.Call) -> Optional[Symbol]:
    func = call.func
    if isinstance(func, ast.Name):
        return _usable(project.resolve(sym.module, func.id))
    if not isinstance(func, ast.Attribute):
        return None
    base = func.value
    # super().name(...) -- bases only
    if (isinstance(base, ast.Call) and isinstance(base.func, ast.Name)
            and base.func.id == "super"):
        cls = enclosing_class(project, sym)
        if cls is None:
            return None
        for b in class_bases(project, cls):
            found = _own_method(project, b, func.attr)
            if found is not None:
                return found
        return None
    # self.name(...) / cls.name(...)
    if isinstance(base, ast.Name) and base.id in _self_names(sym):
        cls = enclosing_class(project, sym)
        return find_method(project, cls, func.attr) if cls is not None else None
    name = _dotted(func)
    if not name:
        return None
    found = _usable(project.resolve(sym.module, name))
    if found is not None:
        return found
    # Class.method where the method is inherited from a base class
    prefix = _dotted(base)
    if prefix:
        owner = project.resolve(sym.module, prefix)
        if owner is not None and owner.kind == "class":
            return find_method(project, owner, func.attr)
    return None


def callees(project: PyProject, sym: Symbol) -> list[Symbol]:
    cache = project.__dict__.setdefault("_callee_cache", {})
    hit = cache.get(sym)
    if hit is None:
        calls = [n for n in ast.walk(sym.node) if isinstance(n, ast.Call)]
        calls.sort(key=lambda n: (n.lineno, n.col_offset))
        hit = []
        seen: set[Symbol] = set()
        for c in calls:
            target = resolve_call(project, sym, c)
            if target is not None and target not in seen:
                seen.add(target)
                hit.append(target)
        cache[sym] = hit
    return list(hit)


def call_name(project: PyProject, sym: Symbol, call: ast.Call) -> str:
    name = _dotted(call.func)
    return project.qualify(sym.module, name) if name else ""
