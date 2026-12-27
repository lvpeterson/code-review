"""What a flask-restful / flask-restx resource method returns.

A value is serialised, JSON unless the project says otherwise; a response object is sent as it is. So a
plain return is for review unless all is proven: the class ends at the library's Resource, is registered
on a library Api or Namespace, nothing changes how a response is built, every decorator passes the value
on, and the value is data by its form."""
from __future__ import annotations

import ast
from typing import Optional

from checks.py import auth as pyauth
from checks.py import entry as pyentry
from checks.py.callgraph import (HARMLESS_BASES, class_bases, external_name as _external, linearise,
                                 resolve_call)
from checks.py.lambda_util import dotted
from checks.py.project import PyProject, Symbol

PLAIN, REVIEW, HTML = "plain", "review", "html"

_PACKAGES = ("flask_restful", "flask_restx")
_RESOURCES = frozenset(f"{p}.{n}" for p in _PACKAGES for n in ("Resource", "resource.Resource"))
# The classes whose `dispatch_request` applies `method_decorators` (restplus, restx's predecessor, too).
_RUNS_LIST = _RESOURCES | {"flask_restplus.Resource", "flask_restplus.resource.Resource"}
# Library MethodViews that set no decorator list and keep `as_view`; their dispatch reaches the next one.
LIBRARY_VIEWS = frozenset({
    "flasgger.SwaggerView", "flasgger.utils.SwaggerView", "flasgger.marshmallow_apispec.SwaggerView",
    "flask_apispec.MethodResource", "flask_apispec.views.MethodResource",
})
# The classes whose `as_view` wraps the view in the `decorators` list.
_VIEWS = _RUNS_LIST | LIBRARY_VIEWS | {"flask.views.View", "flask.views.MethodView"}
_APIS = frozenset(f"{p}.{n}" for p in _PACKAGES for n in ("Api", "api.Api"))
_SETTINGS = frozenset({"representation", "representations", "default_mediatype"})
_OVERRIDES = _SETTINGS | {"dispatch_request", "make_response", "output"}  # how a response is built
_DECORATOR_LISTS = frozenset({"method_decorators", "decorators"})
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNC, ast.ClassDef, ast.Lambda)
_MAX_DEPTH = 5
_NAMESPACES = frozenset(f"{p}.{n}" for p in _PACKAGES for n in ("Namespace", "namespace.Namespace"))
# Library decorators that hand on what the view returns.
_PASS_ON = frozenset({
    "flask_login.login_required", "flask_login.fresh_login_required", "flask_login.utils.login_required",
    "flask_login.utils.fresh_login_required", "flask_jwt_extended.jwt_required",
    "flask_jwt_extended.view_decorators.jwt_required", "functools.wraps", "staticmethod", "classmethod",
    *(f"{p}.{n}" for p in _PACKAGES for n in ("marshal_with", "marshal_list_with", "fields.marshal_with")),
})
# The same, written on an Api or a Namespace (`@ns.doc(..)`).
_ON_API = frozenset({"route", "doc", "expect", "param", "response", "header", "produces", "deprecated", "hide",
                     "marshal", "marshal_with", "marshal_list_with"})
# What the client sent, as `flask.request` holds it, and the reads that only give more of it.
_REQUEST_DATA = frozenset({"args", "form", "values", "json", "data", "headers", "cookies", "view_args", "files", "path",
                           "full_path", "url", "base_url", "query_string", "remote_addr", "method", "content_type",
                           "host"})
_REQUEST_READS = frozenset({"get_json", "get_data"})
_DATA_READS = frozenset({"get", "getlist", "to_dict", "strip", "lstrip", "rstrip", "lower", "upper", "title", "split",
                         "replace", "decode"})
_SCALARS = frozenset({"str", "int", "float", "bool", "len"})


def return_disposition(project: PyProject, route, fn: Symbol) -> str:
    """HTML: the value is the response body. PLAIN: it is serialised, if it is data. REVIEW: unproven."""
    if not route.meta.get("resource_view"):
        return HTML
    cls = pyentry.handler_symbol(project, route)
    if cls is None or cls.kind != "class":
        return HTML
    chain = [cls, *class_bases(project, cls)]
    if not _is_resource(project, chain):
        return HTML
    if _project_overrides(project) or _chain_builds_response(project, chain, fn) \
            or not _on_library_api(project, route):
        return REVIEW
    return PLAIN


def is_data(project: PyProject, fn: Symbol, expr) -> bool:
    """The returned value is data by its form, so it can only be serialised. Every part that may be the
    value is checked, each name once; a form not listed here is not proof."""
    local = bindings(fn.node)
    todo, seen = [(expr, False)], set()  # (value, it has to be request data)

    def builtin(node) -> bool:
        name = node.id if isinstance(node, ast.Name) else ""
        return name in _SCALARS and name not in local and project.binding(fn.module, name) is None \
            and name not in project.symbols(fn.module)

    def request(node) -> bool:
        name = dotted(node)
        return bool(name) and name.partition(".")[0] not in local \
            and project.qualify(fn.module, name) == "flask.request"

    def a_str(node) -> bool:  # a literal or `str(..)`, and whatever its methods give
        while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            node = node.func.value
        if isinstance(node, ast.Call):
            return builtin(node.func)
        return isinstance(node, ast.JoinedStr) or isinstance(node, ast.Constant) and isinstance(node.value, str)

    def built(node):  # the parts still to check of a value that is not read from the request; None: not one
        if isinstance(node, (ast.Dict, ast.List, ast.Set, ast.ListComp, ast.SetComp, ast.DictComp, ast.JoinedStr)):
            return []
        if isinstance(node, ast.Tuple):  # the body, then the status and headers
            return node.elts[:1]
        if isinstance(node, ast.NamedExpr):
            return [node.value]
        if isinstance(node, ast.UnaryOp):
            return [] if isinstance(node.op, ast.Not) else [node.operand]
        if isinstance(node, ast.BinOp):
            return [] if isinstance(node.op, ast.Mod) and a_str(node.left) else [node.left, node.right]
        if isinstance(node, ast.Compare):
            return [node.left, *node.comparators]
        return None

    while todo:
        node, sent = todo.pop()
        parts = None if sent else built(node)
        if parts is not None:
            todo += [(v, False) for v in parts]
        elif isinstance(node, ast.Name):
            held = local.get(node.id, ())
            if len(held) != 1 or held[0] is None:
                return False
            if (node.id, sent) not in seen:
                seen.add((node.id, sent))
                todo.append((held[0], sent))
        elif isinstance(node, (ast.BoolOp, ast.IfExp)):
            todo += [(v, sent) for v in (node.values if isinstance(node, ast.BoolOp) else (node.body, node.orelse))]
        elif isinstance(node, ast.Constant) or isinstance(node, ast.Call) and a_str(node) \
                or isinstance(node, (ast.Dict, ast.List)) and not (getattr(node, "keys", None)
                                                                   or getattr(node, "elts", None)) \
                or isinstance(node, ast.Attribute) and node.attr in _REQUEST_DATA and request(node.value):
            continue
        elif isinstance(node, ast.Subscript):
            todo.append((node.value, True))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if not (node.func.attr in _REQUEST_READS and request(node.func.value)):
                if node.func.attr not in _DATA_READS:
                    return False
                todo.append((node.func.value, True))
            # A default, or a `type=` that builds the result, is returned in the value's place.
            todo += [(v, False) for v in node.args]
            todo += [(k.value, False) for k in node.keywords if not (k.arg == "type" and builtin(k.value))]
        else:
            return False
    return True


def may_be_response(project: PyProject, fn: Symbol, expr, seen: Optional[set] = None, depth: int = 0) -> bool:
    """The returned expression may be a response object, which is sent as it is."""
    if depth > _MAX_DEPTH:
        return False  # not followed further: no proof of a response, and `is_data` has to prove data
    seen = set() if seen is None else seen
    expr = _awaited(expr)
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
    return [v for v in bindings(fn).get(name, ()) if v is not None]


def bindings(scope: ast.AST) -> dict:
    """name -> one entry for each way the scope binds it: the value of a plain assignment, else None."""
    found = scope.__dict__.get("_restful_bindings")
    if found is not None:
        return found
    found = scope.__dict__["_restful_bindings"] = {}

    def add(name, value=None):
        found.setdefault(name, []).append(value)

    nodes = list(_own(scope))
    values = {id(t): n.value for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
              for t in (n.targets if isinstance(n, ast.Assign) else [n.target])}
    values.update({id(n.optional_vars): n.context_expr for n in nodes if isinstance(n, ast.withitem)})
    for n in nodes:
        if isinstance(n, ast.arg):
            add(n.arg)
        elif isinstance(n, ast.arguments):
            nodes += [a for a in (*n.posonlyargs, *n.args, *n.kwonlyargs, n.vararg, n.kwarg) if a is not None]
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            add(n.id, values.get(id(n)))
        elif isinstance(n, (*_FUNC, ast.ClassDef)):
            add(n.name)
        elif isinstance(n, ast.alias):
            add(n.asname or n.name.partition(".")[0])
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            add(n.rest)
    for n in ast.walk(scope):
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            for name in n.names:
                add(name)
    return found


def _library_object(project: PyProject, module: str, name: str, scopes: tuple = ()) -> bool:
    """`name`, read inside `scopes`, is bound once, to an Api or a Namespace the library itself made."""
    head = name.partition(".")[0]
    for scope in reversed(scopes):
        held = bindings(scope).get(head)
        if held:
            break
    else:
        m, sym = project.module(module), project.resolve(module, name)
        if m is None or sym is None or sym.kind != "assign" or len(bindings(m.pf.tree).get(head, ())) != 1:
            return False
        module, name = sym.module, sym.qualname
        head, held = name, bindings(project.module(module).pf.tree).get(name, ())
    value = held[0] if len(held) == 1 and head == name else None
    made = dotted(value.func) if isinstance(value, ast.Call) else ""
    imported = len(bindings(project.module(module).pf.tree).get(made.partition(".")[0], ())) == 1
    return imported and _external(project, module, made) in _APIS | _NAMESPACES


def _on_library_api(project: PyProject, route) -> bool:
    """The route's own line registers on a library Api or Namespace; a call of a project wrapper does not."""
    mod = project._by_rel.get(route.file)
    if mod is None:
        return False
    sites = mod.pf.tree.__dict__.get("_restful_sites")
    if sites is None:  # line -> (what `add_resource` / a class `route` is called on, the scopes around it)
        sites = mod.pf.tree.__dict__["_restful_sites"] = {}
        todo = [(mod.pf.tree, ())]
        while todo:
            node, scopes = todo.pop()
            calls = [(node, "add_resource")]
            if isinstance(node, ast.ClassDef):
                calls = [(d, "route") for d in node.decorator_list]
            for call, attr in calls:
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == attr:
                    sites.setdefault(call.lineno, []).append((dotted(call.func.value), scopes))
            if isinstance(node, _SCOPES):
                scopes = (*scopes, node)
            todo += [(c, scopes) for c in ast.iter_child_nodes(node)]
    found = sites.get(route.line, ())
    return bool(found) and all(_library_object(project, mod.name, name, scopes) for name, scopes in found)


def list_runs(project: PyProject, cls: Symbol, attr: str) -> bool:
    """Something proven runs the class list `attr`. `decorators` is applied by `as_view` of Flask's views;
    `method_decorators` only by the `dispatch_request` of a flask-restful / flask-restx Resource."""
    by_resource = attr == "method_decorators"
    chain = [cls, *class_bases(project, cls)]
    if not _reaches(project, cls, _RUNS_LIST if by_resource else _VIEWS):
        return False
    for c in chain:
        held = bindings(c.node)
        if "as_view" in held:
            return False
        if by_resource and "dispatch_request" in held:
            own = [st for st in c.node.body if isinstance(st, _FUNC) and st.name == "dispatch_request"]
            if len(held["dispatch_request"]) != 1 or len(own) != 1 or not _calls_super_dispatch(own[0]):
                return False
    return True


def _calls_super_dispatch(fn: ast.AST) -> bool:
    """A top-level statement of `fn` is `super().dispatch_request(..)`, and no return comes before it."""
    for st in fn.body:
        value = st.value if isinstance(st, (ast.Return, ast.Assign, ast.AnnAssign, ast.Expr)) else None
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                and value.func.attr == "dispatch_request" and isinstance(value.func.value, ast.Call) \
                and dotted(value.func.value.func) == "super":
            return True
        if any(isinstance(n, ast.Return) for n in ast.walk(st)):
            return False
    return False


def _reaches(project: PyProject, cls: Symbol, roots: frozenset) -> bool:
    """One of `roots` comes, in Python's order, before any library base that could replace how it runs. A
    library base after it cannot."""
    for c in linearise(project, cls) or ():
        if isinstance(c, Symbol):
            continue
        if all(n in roots for n in c):
            return True
        if not all(n in HARMLESS_BASES or n in LIBRARY_VIEWS for n in c):
            return False
    return False


def takes_verb_dict(project: PyProject, cls: Symbol) -> bool:
    """flask-restful looks a dict `method_decorators` up by the lower-case verb; restx and restplus call each
    item of it, and no other class reads it."""
    found = [n for c in linearise(project, cls) or () if not isinstance(c, Symbol) for n in c if n in _RUNS_LIST]
    return bool(found) and all(n.startswith("flask_restful.") for n in found)


def _is_resource(project: PyProject, chain: list) -> bool:
    """Every base is a project class, `object` or a Resource of the library, and one of them is one."""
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


def _project_overrides(project: PyProject) -> bool:
    """Anywhere in the project: something that changes how a returned value becomes a response."""
    hit = project.__dict__.get("_restful_overrides")
    if hit is None:
        hit = project.__dict__["_restful_overrides"] = any(
            w in pf.text for pf in project.unparsed for w in ("representation", "default_mediatype")) or any(
            _changes_output(project, mod.name, n) for mod in project.iter_modules() for n in ast.walk(mod.pf.tree))
    return hit


def _changes_output(project: PyProject, module: str, n: ast.AST) -> bool:
    def wraps(value) -> bool:
        return _may_build(project, module, value)

    if isinstance(n, ast.Call):
        func = n.func
        return any(k.arg in _SETTINGS or k.arg == "decorators" and wraps(k.value) for k in n.keywords) \
            or isinstance(func, ast.Attribute) and func.attr in ("append", "extend", "insert") \
            and dotted(func.value).rpartition(".")[2] in _DECORATOR_LISTS and any(map(wraps, n.args[-1:]))
    if isinstance(n, ast.Assign):
        return any(isinstance(t, ast.Attribute) and t.attr in _DECORATOR_LISTS for t in n.targets) and wraps(n.value)
    if isinstance(n, ast.Attribute):
        return n.attr in _SETTINGS or n.attr in _OVERRIDES and isinstance(n.ctx, ast.Store) \
            and dotted(n.value) not in ("self", "cls")
    if isinstance(n, ast.Constant):
        return isinstance(n.value, str) and n.value in _SETTINGS
    if not (isinstance(n, ast.ClassDef) and _overrides(n)):
        return False
    cls = Symbol(module, n.name, "class", n)  # a project Api that builds its responses its own way
    return any(_external(project, c.module, dotted(b)) in _APIS
               for c in [cls, *class_bases(project, cls)] for b in c.node.bases if dotted(b))


def _overrides(node: ast.ClassDef) -> bool:
    """The class body defines or assigns a step that builds the response."""
    return not _OVERRIDES.isdisjoint(bindings(node))


def _chain_builds_response(project: PyProject, chain: list, fn: Symbol) -> bool:
    """The class or its bases replace the step that builds the response, or wrap the method in a
    decorator not proven to pass the value on."""
    for c in chain:
        if c.node.keywords or _overrides(c.node) \
                or any(_may_build(project, c.module, d) for d in c.node.decorator_list):
            return True
        if any(_may_build(project, c.module, v) for n in _DECORATOR_LISTS for v in bindings(c.node).get(n, ())):
            return True
    return any(_may_build(project, fn.module, d) for d in getattr(fn.node, "decorator_list", ()))


def _may_build(project: PyProject, module: str, expr, depth: int = 0) -> bool:
    """The decorator, or a decorator in the list `expr`, is not proven to pass on what the view returns."""
    if depth > _MAX_DEPTH:
        return True

    def again(value, at: str = module) -> bool:
        return _may_build(project, at, value, depth + 1)

    if isinstance(expr, (ast.List, ast.Tuple)):
        return any(map(again, expr.elts))
    if isinstance(expr, ast.Dict):
        return any(map(again, expr.values))
    if isinstance(expr, ast.BinOp):
        return again(expr.left) or again(expr.right)
    if isinstance(expr, ast.Constant):
        return expr.value is not None
    name = dotted(expr.func if isinstance(expr, ast.Call) else expr)
    if not name:
        return True
    sym = project.resolve(module, name)
    if sym is not None and sym.kind == "assign":  # a list kept under a name
        value = getattr(sym.node, "value", None)
        return not isinstance(value, (ast.List, ast.Tuple)) or again(value, sym.module)
    if sym is not None:
        return not (isinstance(sym.node, _FUNC) and _returns_view_result(project, sym.module, sym.node))
    if _external(project, module, name) in _PASS_ON:
        return False
    head, _sep, leaf = name.partition(".")
    return not (leaf in _ON_API and _library_object(project, module, head))


def _returns_view_result(project: PyProject, module: str, decorator: ast.AST) -> bool:
    """A project decorator every return of which is the view as it is, or a wrapper that returns what
    the view returned."""
    if _uses_result(decorator):
        return False
    stored = {n.id for n in ast.walk(decorator) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}

    def passes(fn: ast.AST, outer: set, depth: int) -> bool:
        args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs + [fn.args.vararg]
        params = outer | {a.arg for a in args if a is not None} - stored  # a name bound again is not the view
        nested = {n.name: n for n in _own(fn) if isinstance(n, _FUNC)}
        returns = [n.value for n in _own(fn) if isinstance(n, ast.Return)]

        def ok(value) -> bool:
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Call) and len(value.args) == 1 \
                    and _external(project, module, dotted(value.func.func)) == "functools.wraps":
                value = value.args[0]
            if not isinstance(value, ast.Name) or value.id in stored:
                return False
            inner = nested.get(value.id)
            if inner is None:
                return value.id in params
            if not all(_external(project, module, dotted(d.func if isinstance(d, ast.Call) else d)) == "functools.wraps"
                       for d in inner.decorator_list):
                return False
            return _returns_call_of(inner, params) or depth < _MAX_DEPTH and passes(inner, params, depth + 1)

        return bool(returns) and all(map(ok, returns))

    return passes(decorator, set(), 0)


def _awaited(node):
    return node.value if isinstance(node, ast.Await) else node


def _calls_one_of(node, wrapped: set) -> bool:
    """`f(..)` or `current_app.ensure_sync(f)(..)` for a name in `wrapped`, awaited or not."""
    node = _awaited(node)
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Call) and dotted(func.func).rpartition(".")[2] == "ensure_sync" and func.args:
        func = func.args[0]
    return isinstance(func, ast.Name) and func.id in wrapped


def _returns_call_of(fn: ast.AST, wrapped: set) -> bool:
    """A return of `fn` is what a call of a name in `wrapped` gave."""
    nodes = list(_own(fn))
    held = {t.id for n in nodes if isinstance(n, ast.Assign) and _calls_one_of(n.value, wrapped)
            for t in n.targets if isinstance(t, ast.Name)}
    return any(isinstance(n, ast.Return) and n.value is not None
               and (_calls_one_of(n.value, wrapped) or isinstance(n.value, ast.Name) and n.value.id in held)
               for n in nodes)


def _uses_result(decorator: ast.AST) -> bool:
    functions = [n for n in ast.walk(decorator) if isinstance(n, _FUNC)]
    wrapped = {a.arg for f in functions for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs}

    for f in functions:
        nodes = list(_own(f))
        returned = {id(_awaited(n.value)) for n in nodes if isinstance(n, ast.Return) and n.value is not None}
        held: set = set()  # names bound to the wrapped view's result
        direct = set(returned)
        for n in nodes:
            if isinstance(n, ast.Assign) and _calls_one_of(n.value, wrapped) \
                    and all(isinstance(t, ast.Name) for t in n.targets):
                held |= {t.id for t in n.targets}
                direct.add(id(_awaited(n.value)))
        if any(_calls_one_of(n, wrapped) and not isinstance(n, ast.Await) and id(n) not in direct for n in nodes):
            return True
        if any(isinstance(n, ast.Name) and n.id in held and isinstance(n.ctx, ast.Load) and id(n) not in returned
               for n in nodes):
            return True
    return False
