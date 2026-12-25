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

from checks.py.callgraph import class_bases, find_method
from checks.py.project import PyProject, Symbol
from checks.py.taint import Label, Taint, is_sanitizing_annotation, layout_keys, param_layout
from checks.py.parse import quiet_parse
from core.models import Route

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_KEEP_DUNDER = ("__init__", "__call__")


def _walk_defs(tree: ast.AST) -> Iterator[tuple[str, str, ast.AST]]:
    """Yield (qualname, kind, node) for every def/class, with Python qualname rules."""
    # an explicit stack: a long method chain nests deeper than the recursion limit
    stack = [(child, "", False) for child in reversed(list(ast.iter_child_nodes(tree)))]
    while stack:
        node, prefix, in_class = stack.pop()
        if isinstance(node, ast.ClassDef):
            q = prefix + node.name
            yield q, "class", node
            prefix, in_class = q + ".", True
        elif isinstance(node, _FUNC):
            q = prefix + node.name
            yield q, ("method" if in_class else "function"), node
            prefix, in_class = q + ".<locals>.", False
        stack += [(child, prefix, in_class) for child in reversed(list(ast.iter_child_nodes(node)))]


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
            ann = quiet_parse(ann.value, mode="eval").body
        except SyntaxError:
            return ann, []
    if isinstance(ann, ast.Subscript) and _leaf(ann.value) == "Annotated":
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return elts[0], list(elts[1:])
    return ann, []


def _members(ann) -> list:
    """Flattened member annotations: Annotated/Optional/Union/`|` unwrapped, None dropped."""
    ann, _ = _ann_parts(ann)
    if ann is None or (isinstance(ann, ast.Constant) and ann.value is None):
        return []
    if isinstance(ann, ast.Subscript) and _leaf(ann.value) in ("Optional", "Union"):
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return [m for e in elts for m in _members(e)]
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _members(ann.left) + _members(ann.right)
    return [ann]


def _dotted_name(node) -> str:
    parts: list = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _framework_kind(project: PyProject, module: str, ann) -> Optional[str]:
    """"request" / "framework" for a FastAPI/Starlette framework type, else None. A project
    class (or a name imported from elsewhere) that merely shares the leaf name is not one."""
    node = ann.value if isinstance(ann, ast.Subscript) else ann
    d = _dotted_name(node)
    leaf = d.rpartition(".")[2]
    if leaf not in _FASTAPI_FRAMEWORK:
        return None
    sym = project.resolve(module, d)
    if sym is not None and sym.kind == "class":
        return None
    q = project.qualify(module, d)
    if not (q.startswith(("fastapi.", "starlette.")) or "." not in q):
        return None
    return "request" if leaf in _FASTAPI_REQUEST else "framework"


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


def _depends_calls(node) -> list:
    """Depends(...)/Security(...) calls inside a default or Annotated metadata expression."""
    if node is None:
        return []
    return [n for n in ast.walk(node) if _is_depends(n)]


def _dep_target(project: PyProject, module: str, call: ast.Call, ann) -> list:
    """Project functions a Depends/Security call may run: a function, or a class's
    `__init__`/`__call__`. Empty when the target does not resolve to project code."""
    if call.args:
        node = call.args[0]
    else:
        mem = _members(ann)
        node = mem[0] if mem else None
    if node is None:
        return []
    d = _dotted_name(node)
    sym = project.resolve(module, d) if d else None
    if sym is not None and sym.kind == "assign":
        sym = _unalias(project, sym)
    if sym is None:
        return []
    if sym.kind in ("function", "method"):
        return [sym]
    if sym.kind == "class":
        out = [find_method(project, sym, n) for n in ("__init__", "__call__")]
        return [m for m in out if m is not None]
    return []


def _fastapi_rows(project: PyProject, fn: Symbol, stack: tuple) -> tuple:
    """(seeds, request_params, dependency targets) for one function under the FastAPI rules."""
    seeds: dict = {}
    reqs: set = set()
    deps: list = []
    for name, ann, default in _params(fn):
        base, meta = _ann_parts(ann)
        calls = _depends_calls(default) + [c for m in meta for c in _depends_calls(m)]
        if calls:
            taint: frozenset = frozenset()
            for c in calls:
                targets = _dep_target(project, fn.module, c, base)
                if not targets:
                    taint |= _seed("request", f"dep:{name}")
                for t in targets:
                    if t not in deps:
                        deps.append(t)
                    taint |= _dep_return_taint(project, t, stack)
            if taint:
                seeds[name] = taint
            continue
        members = _members(ann)
        kinds = [_framework_kind(project, fn.module, m) for m in members]
        if "request" in kinds:
            reqs.add(name)
        rest = [m for m, k in zip(members, kinds) if k is None]
        if ann is not None and not rest:
            continue  # only framework types (or a bare None)
        if ann is not None and all(is_sanitizing_annotation(project, fn.module, m) for m in rest):
            continue
        seeds[name] = _seed("request", f"param:{name}")
    return seeds, reqs, deps


def _dep_return_taint(project: PyProject, target: Symbol, stack: tuple) -> frozenset:
    """Taint a dependency hands to the handler parameter that consumes it."""
    conservative = _seed("request", f"dep:{target.qualname}")
    if target in stack:
        return conservative
    from checks.py.summaries import get_summaries
    summ = get_summaries(project).summary(target)
    if summ is None:
        return conservative
    seeds, _reqs, _deps = _fastapi_rows(project, target, stack + (target,))
    out = {lab for lab in summ.returns_sources if lab.kind != "param"}
    keys = {k: n for n, k in layout_keys(param_layout(target))}
    for key in summ.param_to_return:
        name = keys.get(key)
        if name is not None:
            out |= seeds.get(name, frozenset())
    if target.kind == "method" and target.node.name == "__init__":
        for t in seeds.values():  # a class dependency: the instance carries every constructor argument
            out |= t
    return frozenset(out)


def _route_level_deps(project: PyProject, fn: Symbol) -> list:
    """Targets of decorator `dependencies=[...]` on the handler and of any FastAPI()/APIRouter()/
    include_router()/add_api_route() `dependencies=[...]` in the project (router-level
    dependencies apply to routes that are registered elsewhere)."""
    calls: list = [(fn.module, d) for d in getattr(fn.node, "decorator_list", []) if isinstance(d, ast.Call)]
    calls += _project_dep_calls(project)
    out: list = []
    for module, call in calls:
        for kw in call.keywords:
            if kw.arg == "dependencies":
                for c in _depends_calls(kw.value):
                    for t in _dep_target(project, module, c, None):
                        if t not in out:
                            out.append(t)
    return out


def _project_dep_calls(project: PyProject) -> list:
    """Every router-level registration call in the project, walked once per project."""
    got = project.__dict__.get("_route_dep_calls")
    if got is None:
        got = []
        for mod in project.iter_modules():
            for n in ast.walk(mod.pf.tree):
                if isinstance(n, ast.Call) and _leaf(n.func) in (
                        "FastAPI", "APIRouter", "include_router", "add_api_route", "add_api_websocket_route"):
                    got.append((mod.name, n))
        project.__dict__["_route_dep_calls"] = got
    return got


def _fastapi_entry(project, route, fn) -> list:
    seeds, reqs, deps = _fastapi_rows(project, fn, (fn,))
    entries = [Entry([fn], seeds, frozenset(reqs), "fastapi", route)]
    seen = {fn}
    queue = deps + [t for t in _route_level_deps(project, fn) if t not in deps]
    while queue:
        t = queue.pop(0)
        if t in seen:
            continue
        seen.add(t)
        s, r, d = _fastapi_rows(project, t, (t,))
        entries.append(Entry([t], s, frozenset(r), "fastapi", route))
        queue.extend(d)
    return entries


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
            out.extend(_fastapi_entry(project, route, fn))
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
