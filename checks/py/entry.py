"""Route -> handler symbol link for the Python taint engine.

Analyzers record `Route.meta["handler"] = "<module>:<qualname>"` when the handler
resolved. Handlers nested in functions (app factories) use the Python qualname
convention, e.g. "app:create_app.<locals>.index"; they are not in the project's
symbol index, so `handler_symbol` finds them by walking the module AST.
"""
from __future__ import annotations

import ast
import re
import weakref
from dataclasses import dataclass, field
from typing import Iterator, Optional

from checks.py.callgraph import class_bases
from checks.py.project import PyProject, Symbol
from checks.py.taint import Label, Taint, is_sanitizing_annotation, param_layout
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


# -- entry seeds ---------------------------------------------------------------


@dataclass
class Entry:
    """One function to analyze as a request entry point.

    `seeds` bind parameter names to taint; `request_params` name request objects
    (attribute reads such as `.GET` are sources; `self.request` is spelled that way).
    `self_taint` carries class-view `self.<attr>` request taint: merge it over
    `SummaryCache.self_taint(fn)` with `entry_self_taint`."""
    functions: list
    seeds: dict
    request_params: frozenset
    framework: str
    route: Optional[Route]
    self_taint: dict = field(default_factory=dict)


def entry_self_taint(project: PyProject, entry: Entry, fn: Symbol) -> dict:
    """Class-level stores for `self.<attr>` reads (SummaryCache) plus the entry's own."""
    from checks.py.summaries import get_summaries
    out = dict(get_summaries(project).self_taint(fn))
    for a, t in entry.self_taint.items():
        out[a] = out.get(a, frozenset()) | t
    return out


_PATH_PARAM = re.compile(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>|\{(\w+)(?::[^}]*)?\}|\(\?P<(\w+)>")
_FLASK_SAFE = frozenset({"int", "float", "uuid"})
_DJANGO_SAFE = frozenset({"int", "uuid", "slug"})
_FASTAPI_FRAMEWORK = frozenset({"Request", "WebSocket", "HTTPConnection", "BackgroundTasks", "Response",
                                "SecurityScopes"})
_FASTAPI_REQUEST = frozenset({"Request", "WebSocket", "HTTPConnection"})
_DJANGO_HANDLERS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace", "dispatch",
                              "list", "create", "retrieve", "update", "partial_update", "destroy"})


def _converters(path: str) -> dict:
    """name -> converter (None when untyped) for every path parameter in `path`."""
    out: dict = {}
    for m in _PATH_PARAM.finditer(path or ""):
        name = m.group(2) or m.group(3) or m.group(4)
        out[name] = m.group(1) if m.group(2) else None
    return out


def _params(fn: Symbol) -> list:
    """(name, annotation, default) for every parameter except self/cls, vararg/kwarg included."""
    node = fn.node
    if not isinstance(node, _FUNC):
        return []
    a = node.args
    pos = a.posonlyargs + a.args
    defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
    rows = [(p.arg, p.annotation, d) for p, d in zip(pos, defaults)]
    static = any(_leaf(d) == "staticmethod" for d in node.decorator_list)
    if fn.kind == "method" and rows and not static:
        rows = rows[1:]
    rows += [(p.arg, p.annotation, d) for p, d in zip(a.kwonlyargs, a.kw_defaults)]
    if a.vararg:
        rows.append((a.vararg.arg, None, None))
    if a.kwarg:
        rows.append((a.kwarg.arg, None, None))
    return rows


def _leaf(node) -> str:
    while isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _is_depends(node) -> bool:
    return isinstance(node, ast.Call) and _leaf(node) in ("Depends", "Security")


def _ann_parts(ann) -> tuple:
    """(base annotation, metadata nodes) for Annotated[...]; (ann, []) otherwise. String
    annotations are parsed."""
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            ann = ast.parse(ann.value, mode="eval").body
        except SyntaxError:
            return ann, []
    if isinstance(ann, ast.Subscript) and _leaf(ann.value) == "Annotated":
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return elts[0], list(elts[1:])
    return ann, []


def _ann_names(ann) -> set:
    """Leaf names mentioned at the top level of an annotation (Optional/Union/| unwrapped)."""
    ann, _ = _ann_parts(ann)
    if ann is None:
        return set()
    if isinstance(ann, ast.Subscript) and _leaf(ann.value) in ("Optional", "Union"):
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        out: set = set()
        for e in elts:
            out |= _ann_names(e)
        return out
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _ann_names(ann.left) | _ann_names(ann.right)
    return {_leaf(ann)} if _leaf(ann) else set()


def _seed(label_kind: str, origin: str) -> Taint:
    return frozenset({Label(label_kind, origin)})


def _flask_entry(project, route, fn) -> Entry:
    conv = _converters(route.path)
    seeds: dict = {}
    for name, _ann, _d in _params(fn):
        if conv.get(name) in _FLASK_SAFE:
            continue
        seeds[name] = _seed("request", f"path:{name}")
    return Entry([fn], seeds, frozenset(), "flask", route)


def _fastapi_entry(project, route, fn) -> Entry:
    seeds: dict = {}
    reqs: set = set()
    for name, ann, default in _params(fn):
        base, meta = _ann_parts(ann)
        if _is_depends(default) or any(_is_depends(m) for m in meta):
            continue
        names = _ann_names(ann)
        if names & _FASTAPI_REQUEST:
            reqs.add(name)
            continue
        if names & _FASTAPI_FRAMEWORK:
            continue
        if ann is not None and is_sanitizing_annotation(project, fn.module, base):
            continue
        seeds[name] = _seed("request", f"param:{name}")
    return Entry([fn], seeds, frozenset(reqs), "fastapi", route)


def _django_entry(project, route, fn, class_view: bool) -> Entry:
    conv = _converters(route.path)
    lay = param_layout(fn)
    first = lay.pos[0] if lay.pos else None
    is_req = first is not None and (not class_view or first in ("request", "req")
                                    or fn.node.name in _DJANGO_HANDLERS)
    reqs: set = {first} if is_req else set()
    seeds: dict = {}
    for name, _ann, _d in _params(fn):
        if name in reqs or conv.get(name) in _DJANGO_SAFE:
            continue
        seeds[name] = _seed("request", f"kwarg:{name}")
    self_taint: dict = {}
    if class_view and fn.kind == "method":
        reqs.add("self.request")
        self_taint = {"kwargs": _seed("request", "self.kwargs"), "args": _seed("request", "self.args")}
    return Entry([fn], seeds, frozenset(reqs), "django", route, self_taint)


def _generic_entry(framework, route, fn) -> Entry:
    seeds = {n: _seed("request", f"param:{n}") for n, _a, _d in _params(fn)}
    return Entry([fn], seeds, frozenset(), framework, route)


def entries_for_route(project: PyProject, route: Route, framework: str) -> list:
    """One Entry per function analyzed for the route, seeds bound to that function's own
    parameters. Unknown or untyped parameters are seeded (conservative); self/cls never."""
    sym = handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = _unalias(project, sym)
    class_view = sym is not None and sym.kind == "class"
    out: list = []
    for fn in handler_functions(project, route):
        if framework == "flask":
            out.append(_flask_entry(project, route, fn))
        elif framework == "fastapi":
            out.append(_fastapi_entry(project, route, fn))
        elif framework == "django":
            out.append(_django_entry(project, route, fn, class_view))
        else:
            out.append(_generic_entry(framework, route, fn))
    return out


def entries_for_lambda(project: PyProject, module: str, handler: Symbol) -> list:
    """The Lambda handler's first parameter (`event`) carries event taint; `context` does not."""
    rows = _params(handler)
    seeds: dict = {}
    if rows:
        seeds[rows[0][0]] = _seed("event", "event")
    return [Entry([handler], seeds, frozenset(), "lambda", None)]
