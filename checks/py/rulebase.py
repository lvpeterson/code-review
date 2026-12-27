"""Shared plumbing for the Python configuration and API rules: finding constructor,
module and call-site iteration, a guarded rule runner and the failure note.

Rule kinds (registered in `checks/py/rules.py`):
  code rule       (project) -> list[Finding]
  framework rule  (project, routes, framework) -> list[Finding]
  Lambda rule     (project, entry_points) -> list[Finding]
"""
from __future__ import annotations

import ast
from pathlib import PurePath
from dataclasses import dataclass
from typing import Iterator, Optional

from checks.py.callgraph import _dotted
from checks.py.project import Module, PyProject, Symbol
from checks.py.rules_taint import _is_test_module
from core.models import Finding

_FAILED = "_rule_failures"
_SITES = "_call_sites"


def py_finding(check_id: str, severity: str, title: str, description: str, file: str, line: int, *,
               route=None, confidence: Optional[str] = None, api_surface: Optional[bool] = None) -> Finding:
    return Finding(check_id, severity, title, description, str(file).replace("\\", "/"), line,
                   route=route, confidence=confidence, api_surface=api_surface)


def app_modules(project: PyProject) -> Iterator[Module]:
    """Every parsed module except test modules."""
    for mod in project.iter_modules(include_tests=True):
        if not _is_test_module(mod.pf.rel):
            yield mod


def usable_location(f) -> bool:
    """True when a finding has an int line and a str or Path file, so it can be matched against
    source ranges. Anything else is left alone by attribution and stamping, never an error."""
    return isinstance(f.line, int) and isinstance(f.file, (str, PurePath))


def any_api(routes: list) -> Optional[bool]:
    """True when any route is on an API surface, else None (unknown), never False."""
    return True if any(r.meta.get("api_surface") is True for r in routes) else None


# -- call sites -----------------------------------------------------------------------------


@dataclass(frozen=True)
class CallSite:
    """One call expression of an application module.

    `qualified` is the dotted callee with the module's import aliases resolved
    (`project.qualify`), or "" when the callee is not a plain dotted name
    (`f()()`, `x[0]()`, `"".join()`).
    `func` is the nearest enclosing function that has a project Symbol (a top-level
    function or a direct method), which is the unit `callgraph.callees` works on, so a
    call inside a nested def or lambda belongs to the indexed function around it. It is
    None for module-level code, class bodies, and functions the symbol index does not cover
    that have no indexed function around them (methods of a class nested in another class,
    defs inside a module-level loop). Methods of a class nested inside a function belong to
    that function. A
    decorator, default value, base class or annotation runs in the scope around its
    `def`/`class`, so it carries that scope's func, not the function it decorates."""
    module: str
    call: ast.Call
    qualified: str
    func: Optional[Symbol]


def _module_sites(project: PyProject, mod: Module) -> list:
    by_node = {id(s.node): s for s in project.symbols(mod.name).values() if s.kind in ("function", "method")}
    out: list = []
    stack: list = [(mod.pf.tree, None)]
    while stack:
        node, func = stack.pop()
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            out.append(CallSite(mod.name, node, project.qualify(mod.name, dotted) if dotted else "", func))
        children: list = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = by_node.get(id(node), func)
            outer = (list(node.decorator_list) + [d for d in node.args.defaults]
                     + [d for d in node.args.kw_defaults if d is not None]
                     + ([node.returns] if node.returns is not None else []))
            for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs + [
                    x for x in (node.args.vararg, node.args.kwarg) if x is not None]:
                if a.annotation is not None:
                    outer.append(a.annotation)
            children = [(c, func) for c in outer] + [(c, inner) for c in node.body]
        else:  # a class body, lambda or plain node runs in the scope around it
            children = [(c, func) for c in ast.iter_child_nodes(node)]
        stack.extend(reversed(children))
    return out


def call_sites(project: PyProject) -> list:
    """Every call of every application module, in source order per module (cached, linear)."""
    hit = project.__dict__.get(_SITES)
    if hit is None:
        hit = []
        for mod in app_modules(project):
            hit.extend(_module_sites(project, mod))
        project.__dict__[_SITES] = hit
    return list(hit)


# -- runner ----------------------------------------------------------------------------------


def run(project: PyProject, funcs, *args) -> list:
    """Run each rule; one that raises is recorded by name and skipped, the others still run."""
    out: list = []
    for fn in funcs:
        try:
            out.extend(fn(project, *args))
        except Exception:
            project.__dict__.setdefault(_FAILED, set()).add(getattr(fn, "__name__", repr(fn)))
    return out


FAILURE_NOTE = "Python rule(s) failed and were skipped: "


def failed_rules(project: PyProject) -> set:
    return set(project.__dict__.get(_FAILED, ()))


def failure_note_for(names) -> str:
    return f"{FAILURE_NOTE}{', '.join(sorted(names))}. Review those areas by hand."


def failure_note(project: PyProject) -> Optional[str]:
    names = failed_rules(project)
    return failure_note_for(names) if names else None
