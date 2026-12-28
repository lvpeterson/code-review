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


# Bases that change neither attribute lookup nor dispatch.
HARMLESS_BASES = frozenset({
    "object", "abc.ABC", "typing.Generic", "typing.Protocol", "typing_extensions.Generic",
    "typing_extensions.Protocol",
})


def external_name(project: PyProject, module: str, name: str) -> str:
    """The qualified name, followed through project modules that only re-export it."""
    out = project.qualify(module, name)
    for _ in range(4):
        mod, _sep, leaf = out.rpartition(".")
        if not mod or project.module(mod) is None:
            break
        out = project.qualify(mod, leaf)
    return out


def _direct_bases(project: PyProject, cls: Symbol) -> list:
    """Each base as written: a project class Symbol, or a tuple of the names a class that was not read may be."""
    out: list = []
    for b in getattr(cls.node, "bases", []):
        name = _dotted(b.value if isinstance(b, ast.Subscript) else b)
        base = project.resolve(cls.module, name, True) if name else None
        if base is not None and base.kind == "class":
            out.append(base)
            continue
        names = (external_name(project, cls.module, name),) if name else ("<expression>",)
        if name and project.ambiguous(cls.module, name):
            got = project.lookup(cls.module, name)[2]
            names = tuple(sorted({o if isinstance(o, str) else "<project>" for o in got})) or names
        out.append(names)
    return out


def _merge(rows: list) -> Optional[list]:
    """The C3 merge; None when there is no consistent order."""
    out: list = []
    rows = [list(r) for r in rows if r]
    while rows:
        for row in rows:
            head = row[0]
            if not any(head in other[1:] for other in rows):
                break
        else:
            return None
        out.append(head)
        rows = [r for r in ([x for x in r if x != head] for r in rows) if r]
    return out


def linearise(project: PyProject, cls: Symbol, _stack: tuple = ()) -> Optional[list]:
    """Python's method resolution order of `cls`, as far as it was read; None when it cannot be built. A base
    that was not read is one entry (a tuple of its names): what it inherits from is not known."""
    cache = project.__dict__.setdefault("_mro_cache", {})
    if cls in cache:
        return cache[cls]
    if cls in _stack or len(_stack) > 100:
        return None
    bases = _direct_bases(project, cls)
    rows: list = []
    for base in bases:
        row = linearise(project, base, (*_stack, cls)) if isinstance(base, Symbol) else [base]
        if row is None:
            break
        rows.append(row)
    else:
        merged = _merge([*rows, bases])
        cache[cls] = None if merged is None else [cls, *merged]
        return cache[cls]
    return None


def class_bases(project: PyProject, cls: Symbol) -> list[Symbol]:
    """Resolved project bases, transitively, in Python's order (depth-first where no order can be built)."""
    order = linearise(project, cls)
    if order is not None:
        return [c for c in order[1:] if isinstance(c, Symbol)]
    out: list[Symbol] = []
    seen: set[Symbol] = {cls}

    def visit(c: Symbol) -> None:
        for base in _direct_bases(project, c):
            if isinstance(base, Symbol) and base not in seen:
                seen.add(base)
                out.append(base)
                visit(base)

    visit(cls)
    return out


def unread_before(project: PyProject, cls: Symbol, owner: Symbol, known: frozenset = frozenset()) -> bool:
    """What `cls` takes from `owner` is not proven: a base that was not read stands before it, or there is no
    order. `known` names library bases that do not set it."""
    order = linearise(project, cls)
    if order is None:
        return True
    for c in order:
        if c == owner:
            return False
        if not isinstance(c, Symbol) and not all(n in HARMLESS_BASES or n in known for n in c):
            return True
    return True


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
