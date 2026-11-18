"""Route -> handler symbol link for the Python taint engine.

Analyzers record `Route.meta["handler"] = "<module>:<qualname>"` when the handler
resolved; these helpers turn that back into symbols to analyze.
"""
from __future__ import annotations

from typing import Optional

from checks.py.callgraph import find_method
from checks.py.project import PyProject, Symbol
from core.models import Route

_DRF_ACTIONS = ("list", "create", "retrieve", "update", "partial_update", "destroy")
_ALWAYS = ("dispatch", "__call__")


def handler_symbol(project: PyProject, route: Route) -> Optional[Symbol]:
    ref = route.meta.get("handler")
    if not isinstance(ref, str) or ":" not in ref:
        return None
    module, _, qualname = ref.partition(":")
    return project.symbols(module).get(qualname)


def handler_functions(project: PyProject, route: Route) -> list[Symbol]:
    """Function symbols to analyze for this route (the function, or a class's handler methods)."""
    sym = handler_symbol(project, route)
    if sym is None:
        return []
    if sym.kind != "class":
        return [sym] if sym.kind in ("function", "method") else []
    names: list[str] = [m.lower() for m in route.methods]
    names += _DRF_ACTIONS
    kind = route.meta.get("view_kind")
    if isinstance(kind, str) and kind.startswith("action:"):
        names.append(kind.split(":", 1)[1])
    names += _ALWAYS
    out: list[Symbol] = []
    seen: set[tuple[str, str]] = set()
    for name in names:
        found = find_method(project, sym, name)
        if found is None or found.kind == "assign":
            continue
        key = (found.module, found.qualname)
        if key not in seen:
            seen.add(key)
            out.append(found)
    return out
