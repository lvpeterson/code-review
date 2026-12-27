"""What a flask-restful / flask-restx resource method returns.

The Api serialises a returned value with a representation, JSON unless the project says otherwise,
so a plain value is not HTML output. A response object is passed through as it is, so a value that
may be one stays what it was. When the project has another representation, or replaces the step that
builds the response, the return is left for review."""
from __future__ import annotations

import ast
from typing import Optional

from checks.py import auth as pyauth
from checks.py import entry as pyentry
from checks.py.callgraph import class_bases, resolve_call
from checks.py.lambda_util import dotted
from checks.py.project import PyProject, Symbol

PLAIN, REVIEW, HTML = "plain", "review", "html"

_PACKAGES = ("flask_restful", "flask_restx")
_RESOURCES = frozenset(f"{p}.{n}" for p in _PACKAGES for n in ("Resource", "resource.Resource"))
_APIS = frozenset(f"{p}.{n}" for p in _PACKAGES for n in ("Api", "api.Api"))
_HOOKS = ("dispatch_request", "make_response")
_SETTINGS = frozenset({"representations", "default_mediatype"})
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_MAX_DEPTH = 5


def return_disposition(project: PyProject, route, fn: Symbol) -> str:
    """HTML: the returned value is the response body, as for any view. PLAIN: it is serialised.
    REVIEW: how it is turned into a response could not be established."""
    if not route.meta.get("resource_view"):
        return HTML
    cls = pyentry.handler_symbol(project, route)
    if cls is None or cls.kind != "class":
        return HTML
    chain = [cls, *class_bases(project, cls)]
    if not _is_resource(project, chain):
        return HTML
    if _project_has_representation(project) or _chain_builds_response(project, chain, fn):
        return REVIEW
    return PLAIN


def may_be_response(project: PyProject, fn: Symbol, expr, seen: Optional[set] = None, depth: int = 0) -> bool:
    """The returned expression may be a response object, which is sent as it is."""
    if depth > _MAX_DEPTH:
        return True
    seen = set() if seen is None else seen
    if isinstance(expr, ast.Await):
        expr = expr.value
    if isinstance(expr, ast.Tuple) and expr.elts:
        expr = expr.elts[0]
    if isinstance(expr, ast.IfExp):
        return any(may_be_response(project, fn, v, seen, depth) for v in (expr.body, expr.orelse))
    if isinstance(expr, ast.BoolOp):
        return any(may_be_response(project, fn, v, seen, depth) for v in expr.values)
    if isinstance(expr, ast.Name):
        if (fn, expr.id) in seen:
            return False
        seen.add((fn, expr.id))
        return any(may_be_response(project, fn, v, seen, depth + 1) for v in _bound_to(fn.node, expr.id))
    if not isinstance(expr, ast.Call):
        return False
    target = resolve_call(project, fn, expr)
    if target is not None and isinstance(target.node, _FUNC):
        if (target, None) in seen:
            return False
        seen.add((target, None))
        return any(may_be_response(project, target, r.value, seen, depth + 1)
                   for r in _own(target.node) if isinstance(r, ast.Return) and r.value is not None)
    if target is not None and target.kind == "class":
        return any(_says_response(dotted(b)) for c in [target, *class_bases(project, target)]
                   for b in c.node.bases)
    func = expr.func
    if isinstance(func, ast.Attribute):
        names = [func.attr]
    else:  # an imported or a local alias keeps what it stands for
        names = [project.qualify(fn.module, dotted(func))]
        if isinstance(func, ast.Name):
            names += [dotted(v) for v in _bound_to(fn.node, func.id)]
    if any(map(_says_response, names)):
        return True
    return isinstance(func, ast.Attribute) and may_be_response(project, fn, func.value, seen, depth + 1)


def _says_response(name: str) -> bool:
    leaf = name.rpartition(".")[2]
    return any(s.lower() == "response" for s in pyauth._NAME_SEGMENT.findall(leaf))


def _own(fn: ast.AST):
    """The nodes of a function, leaving out the functions and classes written inside it."""
    todo = list(ast.iter_child_nodes(fn))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (*_FUNC, ast.ClassDef, ast.Lambda)):
            todo += ast.iter_child_nodes(node)


def _bound_to(fn: ast.AST, name: str) -> list:
    out: list = []
    for n in _own(fn):
        if isinstance(n, ast.Assign):
            targets, value = n.targets, n.value
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)):
            targets, value = [n.target], n.value
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            targets, value = [n.optional_vars], n.context_expr
        else:
            continue
        if value is not None and any(isinstance(t, ast.Name) and t.id == name for t in targets):
            out.append(value)
    return out


def _external(project: PyProject, module: str, name: str) -> str:
    """The qualified name, followed through project modules that only re-export it."""
    out = project.qualify(module, name)
    for _ in range(4):
        mod, _sep, leaf = out.rpartition(".")
        if not mod or project.module(mod) is None:
            break
        out = project.qualify(mod, leaf)
    return out


def _is_resource(project: PyProject, chain: list) -> bool:
    """Every base is a project class, `object` or Resource, and one of them is Resource."""
    found = False
    for c in chain:
        for b in c.node.bases:
            name = dotted(b)
            if not name:
                return False
            base = project.resolve(c.module, name)
            if base is not None and base.kind == "class":
                continue
            if _external(project, c.module, name) in _RESOURCES:
                found = True
            elif name != "object":
                return False
    return found


def _json_type(node) -> bool:
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    mime = node.value.split(";")[0].strip().lower()
    return mime in ("application/json", "text/json") or mime.startswith("application/") and mime.endswith("+json")


def _project_has_representation(project: PyProject) -> bool:
    """Anywhere in the project: a representation that is not JSON, or an Api that builds its
    responses its own way."""
    hit = project.__dict__.get("_restful_representation")
    if hit is None:
        hit = project.__dict__["_restful_representation"] = _scan_representations(project)
    return hit


def _scan_representations(project: PyProject) -> bool:
    words = ("representation", "default_mediatype")
    if any(w in pf.text for pf in project.unparsed for w in words):
        return True
    for mod in project.iter_modules():
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Attribute) and n.func.attr == "representation" \
                        and not (n.args and _json_type(n.args[0])):
                    return True
                if any(k.arg in _SETTINGS for k in n.keywords):
                    return True
                if any(k.arg == "decorators" and _decorators_build(project, mod.name, k.value)
                       for k in n.keywords):
                    return True
            elif isinstance(n, ast.Attribute):
                if n.attr in _SETTINGS or n.attr in _HOOKS and isinstance(n.ctx, ast.Store):
                    return True
            elif isinstance(n, ast.Name):
                if n.id in _SETTINGS and isinstance(n.ctx, ast.Store):
                    return True
            elif isinstance(n, ast.Constant):
                if isinstance(n.value, str) and n.value in _SETTINGS:
                    return True
            elif isinstance(n, ast.ClassDef) and _is_custom_api(project, mod.name, n):
                return True
    return False


def _is_custom_api(project: PyProject, module: str, node: ast.ClassDef) -> bool:
    if not any(isinstance(st, _FUNC) and st.name in _HOOKS for st in node.body):
        return False
    cls = Symbol(module, node.name, "class", node)
    return any(_external(project, c.module, dotted(b)) in _APIS
               for c in [cls, *class_bases(project, cls)] for b in c.node.bases if dotted(b))


def _chain_builds_response(project: PyProject, chain: list, fn: Symbol) -> bool:
    """The class or its bases replace the step that builds the response, or wrap the method in a
    decorator that does."""
    for c in chain:
        if any(_decorators_build(project, c.module, d) for d in c.node.decorator_list):
            return True
        for st in c.node.body:
            if isinstance(st, _FUNC) and st.name in _HOOKS:
                method = Symbol(c.module, f"{c.qualname}.{st.name}", "method", st)
                if not _passes_on(project, method):
                    return True
            elif isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                names = {t.id for t in targets if isinstance(t, ast.Name)}
                if names & set(_HOOKS):
                    return True
                if "method_decorators" in names and _decorators_build(project, c.module, st.value):
                    return True
    return any(_decorators_build(project, fn.module, d) for d in getattr(fn.node, "decorator_list", ()))


def _is_super_call(node, name: str) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == name
            and isinstance(node.func.value, ast.Call) and dotted(node.func.value.func) == "super")


def _passes_on(project: PyProject, method: Symbol) -> bool:
    """An override that ends in `return super().<same>(...)` and returns no response of its own."""
    fn = method.node
    last = fn.body[-1]
    if not (isinstance(last, ast.Return) and _is_super_call(last.value, fn.name)):
        return False
    return all(r.value is None or _is_super_call(r.value, fn.name)
               or not may_be_response(project, method, r.value)
               and isinstance(r.value.elts[0] if isinstance(r.value, ast.Tuple) and r.value.elts else r.value,
                              (ast.Constant, ast.Dict))
               for r in _own(fn) if isinstance(r, ast.Return))


def _decorators_build(project: PyProject, module: str, expr) -> bool:
    """A project decorator named in `expr` does more with the wrapped view's result than return it,
    and so may build the response itself."""
    for n in ast.walk(expr):
        name = dotted(n) if isinstance(n, (ast.Name, ast.Attribute)) else ""
        sym = project.resolve(module, name) if name else None
        if sym is not None and isinstance(sym.node, _FUNC) and _uses_result(sym.node):
            return True
    return False


def _uses_result(decorator: ast.AST) -> bool:
    functions = [n for n in ast.walk(decorator) if isinstance(n, _FUNC)]
    wrapped = {a.arg for f in functions for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs}

    def calls_wrapped(node) -> bool:
        if isinstance(node, ast.Await):
            node = node.value
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in wrapped

    for f in functions:
        nodes = list(_own(f))
        returned: set = set()
        for n in nodes:
            if isinstance(n, ast.Return) and n.value is not None:
                v = n.value.value if isinstance(n.value, ast.Await) else n.value
                returned.add(id(v))
        held: set = set()  # names bound to the wrapped view's result
        direct = set(returned)
        for n in nodes:
            if isinstance(n, ast.Assign) and calls_wrapped(n.value) and all(isinstance(t, ast.Name) for t in n.targets):
                held |= {t.id for t in n.targets}
                v = n.value.value if isinstance(n.value, ast.Await) else n.value
                direct.add(id(v))
        if any(calls_wrapped(n) and not isinstance(n, ast.Await) and id(n) not in direct for n in nodes):
            return True
        if any(isinstance(n, ast.Name) and n.id in held and isinstance(n.ctx, ast.Load) and id(n) not in returned
               for n in nodes):
            return True
    return False
