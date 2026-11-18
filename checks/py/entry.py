"""Route -> handler symbol link for the Python taint engine.

Analyzers record `Route.meta["handler"] = "<module>:<qualname>"` when the handler
resolved. Handlers nested in functions (app factories) use the Python qualname
convention, e.g. "app:create_app.<locals>.index"; they are not in the project's
symbol index, so `handler_symbol` finds them by walking the module AST.
"""
from __future__ import annotations

import ast
import weakref
from typing import Iterator, Optional

from checks.py.callgraph import class_bases
from checks.py.project import PyProject, Symbol
from core.models import Route

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_KEEP_DUNDER = ("__init__", "__call__")


def _walk_defs(tree: ast.AST) -> Iterator[tuple[str, str, ast.AST]]:
    """Yield (qualname, kind, node) for every def/class, with Python qualname rules."""
    def visit(node: ast.AST, prefix: str, in_class: bool) -> Iterator[tuple[str, str, ast.AST]]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                q = prefix + child.name
                yield q, "class", child
                yield from visit(child, q + ".", True)
            elif isinstance(child, _FUNC):
                q = prefix + child.name
                yield q, ("method" if in_class else "function"), child
                yield from visit(child, q + ".<locals>.", False)
            else:
                yield from visit(child, prefix, in_class)
    yield from visit(tree, "", False)


_DEFS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def _defs(tree: ast.AST) -> list[tuple[str, str, ast.AST]]:
    got = _DEFS.get(tree)
    if got is None:
        got = list(_walk_defs(tree))
        _DEFS[tree] = got
    return got


def handler_ref(project: PyProject, sym: Optional[Symbol]) -> Optional[str]:
    """The `meta["handler"]` string for a resolved handler symbol, or None.

    Never returns a string that would resolve to a different same-named symbol."""
    if sym is None:
        return None
    mod = project.module(sym.module)
    if mod is None:
        return None
    qual = None
    indexed = project.symbols(sym.module).get(sym.qualname)
    if indexed is not None and indexed.node is sym.node:
        qual = sym.qualname
    else:
        for q, _kind, node in _defs(mod.pf.tree):
            if node is sym.node:
                qual = q
                break
    if qual is None:
        return None
    ref = f"{sym.module}:{qual}"
    got = _lookup(project, sym.module, qual)
    if got is not None and got.node is sym.node:
        return ref
    # Same qualname defined more than once: pin this def by its line number.
    ref = f"{sym.module}:{qual}@{sym.node.lineno}"
    got = _lookup(project, sym.module, f"{qual}@{sym.node.lineno}")
    return ref if got is not None and got.node is sym.node else None


def _lookup(project: PyProject, module: str, qualname: str) -> Optional[Symbol]:
    q, at, line = qualname.partition("@")
    if not at:
        found = project.symbols(module).get(q)
        if found is not None:
            return found
        if "<locals>" not in q:
            return None
    mod = project.module(module)
    if mod is None:
        return None
    for dq, kind, node in _defs(mod.pf.tree):
        if dq == q and (not at or str(getattr(node, "lineno", "")) == line):
            return Symbol(module, qualname if at else dq, kind, node)
    return None


def handler_symbol(project: PyProject, route: Route) -> Optional[Symbol]:
    ref = route.meta.get("handler")
    if not isinstance(ref, str) or ":" not in ref:
        return None
    module, _, qualname = ref.partition(":")
    return _lookup(project, module, qualname)


def _unalias(project: PyProject, sym: Symbol) -> Optional[Symbol]:
    for _ in range(4):
        if sym.kind != "assign":
            return sym
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "as_view":
            value = value.func.value
        parts: list[str] = []
        while isinstance(value, ast.Attribute):
            parts.append(value.attr)
            value = value.value
        if not isinstance(value, ast.Name):
            return None
        parts.append(value.id)
        nxt = project.resolve(sym.module, ".".join(reversed(parts)))
        if nxt is None or nxt == sym:
            return None
        sym = nxt
    return None if sym.kind == "assign" else sym


def _class_funcs(project: PyProject, cls: Symbol) -> list[Symbol]:
    """Every method on the class and on every resolved project base (overridden
    base methods included; deduplicated by node identity only)."""
    out: list[Symbol] = []
    seen: set[int] = set()
    for c in [cls, *class_bases(project, cls)]:
        node = c.node
        if not isinstance(node, ast.ClassDef):
            continue
        for st in node.body:
            if not isinstance(st, _FUNC) or id(st) in seen:
                continue
            if st.name.startswith("__") and st.name.endswith("__") and st.name not in _KEEP_DUNDER:
                continue
            seen.add(id(st))
            q = f"{c.qualname}.{st.name}"
            indexed = project.symbols(c.module).get(q)
            out.append(indexed if indexed is not None and indexed.node is st
                       else Symbol(c.module, q, "method", st))
    return out


def handler_functions(project: PyProject, route: Route) -> list[Symbol]:
    """Function symbols to analyze for this route.

    A function handler is itself. A class handler yields every method defined on
    the class plus those inherited from resolved project bases (class first, then
    bases, source order; dunders other than __init__/__call__ dropped), because the
    real code often lives in hooks (get_queryset, perform_create, form_valid, ...)."""
    sym = handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = _unalias(project, sym)
    if sym is None:
        return []
    if sym.kind == "class":
        return _class_funcs(project, sym)
    return [sym] if sym.kind in ("function", "method") else []
