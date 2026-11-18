"""Deep-dive analyzer for Django targets.

Routes are resolved on the shared project model: the URLconf tree starts at
ROOT_URLCONF (a literal in any module; else every urls.py that no other urls.py
includes), follows include() prefixes (module string, imported module,
`(patterns, app_name)` tuple, list, DRF `router.urls`), and resolves each view
through the importing module's import bindings -- there is no bare-name view
index, so same-named views in two apps never collide. Methods are derived from
the view (class handlers, DRF generic/viewset tables, method decorators,
request.method comparisons); when nothing can be derived the route carries all
five verbs and meta["methods_unknown"] = True. urls.py files not reached from
the root are still listed, flagged meta["unreached"] = True.
"""
from __future__ import annotations

import ast
from typing import Optional

from checks import auth as auth_checks
from checks import config as config_checks
from checks import idor as idor_checks
from checks.py.callgraph import class_bases, find_method
from checks.py.project import PyProject, Symbol, get_project
from checks.py.surface import return_kind
from core.base import BaseFrameworkAnalyzer
from core.bodyscan import extract_request_field_names
from core.fsutil import iter_files, read_text_safe
from core.models import Finding, Route, ScanResult
from checks.py.owner import append_project_level
from core.registry import register
from languages.python._ast_utils import dotted_name, literal, parse_decorators, parse_source, source_range

_URL_FUNCS = {"path", "re_path", "url"}
_HANDLERS = ("get", "post", "put", "patch", "delete", "head", "options")
_FIVE = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_MAX_DEPTH = 24

KNOWN_AUTH_INDICATORS = {
    "login_required",
    "permission_required",
    "staff_member_required",
    "LoginRequiredMixin",
    "IsAuthenticated",
    "permission_classes",
}

_GENERIC_METHODS = {
    "ListAPIView": ["GET"],
    "CreateAPIView": ["POST"],
    "ListCreateAPIView": ["GET", "POST"],
    "RetrieveAPIView": ["GET"],
    "RetrieveUpdateAPIView": ["GET", "PATCH", "PUT"],
    "RetrieveDestroyAPIView": ["DELETE", "GET"],
    "RetrieveUpdateDestroyAPIView": ["DELETE", "GET", "PATCH", "PUT"],
    "UpdateAPIView": ["PATCH", "PUT"],
    "DestroyAPIView": ["DELETE"],
    # Django generic class views
    "TemplateView": ["GET"],
    "RedirectView": ["DELETE", "GET", "PATCH", "POST", "PUT"],
    "ListView": ["GET"],
    "DetailView": ["GET"],
    "ArchiveIndexView": ["GET"],
    "YearArchiveView": ["GET"],
    "MonthArchiveView": ["GET"],
    "DayArchiveView": ["GET"],
    "DateDetailView": ["GET"],
    "FormView": ["GET", "POST"],
    "CreateView": ["GET", "POST"],
    "UpdateView": ["GET", "POST"],
    "DeleteView": ["GET", "POST"],
}
# action -> (route kind, method)
_ACTION_ROUTE = {
    "list": ("list", "GET"), "create": ("list", "POST"),
    "retrieve": ("detail", "GET"), "update": ("detail", "PUT"),
    "partial_update": ("detail", "PATCH"), "destroy": ("detail", "DELETE"),
}
_VIEWSET_CAPS = {
    "ModelViewSet": set(_ACTION_ROUTE),
    "ReadOnlyModelViewSet": {"list", "retrieve"},
    "ListModelMixin": {"list"},
    "CreateModelMixin": {"create"},
    "RetrieveModelMixin": {"retrieve"},
    "UpdateModelMixin": {"update", "partial_update"},
    "DestroyModelMixin": {"destroy"},
}


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _describe_view(node: ast.AST) -> str:
    """Display name for a urlpatterns view argument -- handles `views.foo`,
    `views.Foo.as_view()`, and bare `foo`.
    """
    if isinstance(node, ast.Call):
        return _describe_view(node.func)
    if isinstance(node, ast.Attribute):
        if node.attr == "as_view":
            return _describe_view(node.value)
        return dotted_name(node) or node.attr
    if isinstance(node, ast.Name):
        return node.id
    return "?"


def _upper(values) -> Optional[list[str]]:
    if not isinstance(values, (list, tuple, set)) or not all(isinstance(v, str) for v in values):
        return None
    return sorted({v.upper() for v in values})


def _ancestor_names(project: PyProject, cls: Symbol) -> set[str]:
    """Last-segment names of every base of the class, resolved or external."""
    names: set[str] = set()
    for c in [cls, *class_bases(project, cls)]:
        if isinstance(c.node, ast.ClassDef):
            for b in c.node.bases:
                n = dotted_name(b)
                if n:
                    names.add(_last(n))
    return names


def _class_attr(project: PyProject, cls: Symbol, attr: str):
    """(found, literal value) of a class attribute, own class first."""
    for c in [cls, *class_bases(project, cls)]:
        if not isinstance(c.node, ast.ClassDef):
            continue
        for st in c.node.body:
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets):
                return True, literal(st.value)
    return False, None


_PLAIN_BASES = {
    "object", "View", "APIView", "GenericAPIView", "ViewSet", "GenericViewSet", "ViewSetMixin",
    "PermissionRequiredMixin", "UserPassesTestMixin", "AccessMixin",
} | KNOWN_AUTH_INDICATORS


def _fully_known(project: PyProject, cls: Symbol, extra: set) -> bool:
    """True when every base of the class (transitively) is a project class or a
    recognised framework base, so its method surface is fully derivable."""
    known = _PLAIN_BASES | extra
    for c in [cls, *class_bases(project, cls)]:
        if not isinstance(c.node, ast.ClassDef):
            return False
        for b in c.node.bases:
            n = dotted_name(b)
            if not n:
                return False
            r = project.resolve(c.module, n)
            if r is not None and r.kind == "class":
                continue
            if _last(n) not in known:
                return False
    return True


def _auth_tokens(project: PyProject, sym: Symbol) -> list[str]:
    tokens: list[str] = []

    def add(t: str) -> None:
        if t not in tokens:
            tokens.append(t)

    if sym.kind == "class":
        for c in [sym, *class_bases(project, sym)]:
            node = c.node
            for d in parse_decorators(node):
                if d.name in KNOWN_AUTH_INDICATORS:
                    add(d.name)
            for b in node.bases:
                n = _last(dotted_name(b) or "")
                if n in KNOWN_AUTH_INDICATORS:
                    add(n)
            for st in node.body:
                if (isinstance(st, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "permission_classes" for t in st.targets)
                        and isinstance(literal(st.value), (list, tuple))):
                    add("permission_classes")
    else:
        for d in parse_decorators(sym.node):
            if d.name in KNOWN_AUTH_INDICATORS:
                add(d.name)
    return tokens


def _function_methods(project: PyProject, sym: Symbol):
    """(methods or None when unknown, api surface True when @api_view, methods seen).
    Only a bounding decorator bounds the methods; request.method comparisons are
    recorded as "seen" but never narrow the verbs."""
    node = sym.node
    for d in parse_decorators(node):
        name = _last(project.qualify(sym.module, d.dotted))
        if name == "api_view":
            call = d.node if isinstance(d.node, ast.Call) else None
            if call is None or not (call.args or call.keywords):
                return ["GET"], True, []
            arg = d.args[0] if d.args else d.kwargs.get("http_method_names")
            return _upper(arg), True, []
        if name == "require_http_methods":
            arg = d.args[0] if d.args else d.kwargs.get("request_method_list")
            return _upper(arg), None, []
        if name in ("require_GET", "require_safe"):
            return ["GET"], None, []
        if name == "require_POST":
            return ["POST"], None, []
    found: set[str] = set()
    for cmp_ in ast.walk(node):
        if not (isinstance(cmp_, ast.Compare) and isinstance(cmp_.left, ast.Attribute)
                and cmp_.left.attr == "method"):
            continue
        for op, comp in zip(cmp_.ops, cmp_.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                found.add(comp.value.upper())
            elif isinstance(op, (ast.In, ast.NotIn)) and isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
                found.update(e.value.upper() for e in comp.elts
                             if isinstance(e, ast.Constant) and isinstance(e.value, str))
    return None, None, sorted(found)


def _class_methods(project: PyProject, cls: Symbol):
    names = _ancestor_names(project, cls)
    methods = {m.upper() for m in _HANDLERS if find_method(project, cls, m) is not None}
    for n in names:
        methods.update(_GENERIC_METHODS.get(n, ()))
    if "GET" in methods:
        methods.discard("HEAD")
    found, listed = _class_attr(project, cls, "http_method_names")
    allowed = _upper(listed) if found else None
    drf = any(n.endswith("APIView") or n.endswith("ViewSet") for n in names)
    surface = True if drf else None
    if not _fully_known(project, cls, set(_GENERIC_METHODS)):
        # An unrecognised base may add handlers: err high, record what is defined.
        return (list(allowed) if allowed else None), surface, sorted(methods)
    if allowed is not None:
        methods = (methods & set(allowed)) if methods else set(allowed)
    return (sorted(methods) or None), surface, sorted(methods)


def _cat(prefix: str, path: str) -> str:
    """Join URL pieces; an unknown ("?") piece makes the whole path unknown."""
    return "?" if "?" in (prefix, path) else prefix + path


def _entry_parts(call: ast.Call):
    """(path, view_node) for a path()/re_path()/url() call, else None."""
    func = dotted_name(call.func) or ""
    kw = {k.arg: k.value for k in call.keywords if k.arg}
    route = call.args[0] if call.args else kw.get("route", kw.get("regex"))
    view = call.args[1] if len(call.args) > 1 else kw.get("view")
    if route is None or view is None:
        return None
    path = literal(route)
    if not isinstance(path, str):
        return "?", view
    if _last(func) != "path":
        path = path[1:] if path.startswith("^") else path
        path = path[:-1] if path.endswith("$") else path
    return path, view


def _var_exprs(mod, name: str) -> list[ast.AST]:
    """Expressions assigned to / appended to a module-level name, in order."""
    out: list[ast.AST] = []

    def visit(body: list) -> None:
        for st in body:
            if isinstance(st, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in st.targets):
                    out.append(st.value)
            elif isinstance(st, ast.AnnAssign):
                if isinstance(st.target, ast.Name) and st.target.id == name and st.value is not None:
                    out.append(st.value)
            elif isinstance(st, ast.AugAssign):
                if isinstance(st.target, ast.Name) and st.target.id == name and isinstance(st.op, ast.Add):
                    out.append(st.value)
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                f = st.value.func
                if (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == name
                        and f.attr in ("append", "extend") and st.value.args):
                    out.append(st.value.args[0])
            elif isinstance(st, (ast.If, ast.With, ast.AsyncWith)):
                visit(st.body)
                if isinstance(st, ast.If):
                    visit(st.orelse)
            elif isinstance(st, ast.Try):
                visit(st.body)
                for h in st.handlers:
                    visit(h.body)
                visit(st.orelse)
                visit(st.finalbody)

    visit(mod.pf.tree.body)
    return out


class _Walker:
    def __init__(self, project: PyProject):
        self.project = project
        self.routes: list[Route] = []
        self.reached: set[str] = set()
        self.unreached = False
        self._mstack: set = set()
        self._estack: set = set()

    # -- URLconf traversal --------------------------------------------

    def walk_module(self, mod, prefix: str) -> None:
        key = (mod.name, prefix)
        self.reached.add(mod.name)
        if key in self._mstack or len(self._mstack) > _MAX_DEPTH:
            return
        self._mstack.add(key)
        try:
            for e in _var_exprs(mod, "urlpatterns"):
                self.walk(mod, e, prefix)
        finally:
            self._mstack.discard(key)

    def walk(self, mod, expr: ast.AST, prefix: str) -> None:
        key = (id(expr), prefix)
        if key in self._estack or len(self._estack) > _MAX_DEPTH * 4:
            return
        self._estack.add(key)
        try:
            self._walk(mod, expr, prefix)
        finally:
            self._estack.discard(key)

    def _walk(self, mod, expr: ast.AST, prefix: str) -> None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            m = self.project.module(expr.value)
            if m is not None:
                self.walk_module(m, prefix)
        elif isinstance(expr, ast.Starred):
            self.walk(mod, expr.value, prefix)
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            if (isinstance(expr, ast.Tuple) and len(expr.elts) == 2
                    and isinstance(expr.elts[1], ast.Constant) and isinstance(expr.elts[1].value, str)):
                self.walk(mod, expr.elts[0], prefix)  # (patterns, app_name)
                return
            for e in expr.elts:
                self.walk(mod, e, prefix)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            self.walk(mod, expr.left, prefix)
            self.walk(mod, expr.right, prefix)
        elif isinstance(expr, ast.Call):
            name = _last(dotted_name(expr.func) or "")
            if name in _URL_FUNCS:
                self._entry(mod, expr, prefix)
            elif name in ("include", "format_suffix_patterns") and expr.args:
                self.walk(mod, expr.args[0], prefix)
        elif isinstance(expr, (ast.Name, ast.Attribute)):
            self._walk_name(mod, expr, prefix)

    def _walk_name(self, mod, expr: ast.AST, prefix: str) -> None:
        project = self.project
        d = dotted_name(expr)
        if not d:
            return
        if isinstance(expr, ast.Attribute) and expr.attr == "urls":
            router = self._router(mod, dotted_name(expr.value) or "")
            if router is not None:
                self._expand_router(router, prefix)
                return
        m = project.module(project.qualify(mod.name, d))
        if m is not None:
            self.walk_module(m, prefix)
            return
        sym = project.resolve(mod.name, d)
        if sym is not None and sym.kind == "assign":
            owner = project.module(sym.module)
            if owner is not None:
                self.reached.add(owner.name)
                for e in _var_exprs(owner, sym.qualname):
                    self.walk(owner, e, prefix)

    def _entry(self, mod, call: ast.Call, prefix: str) -> None:
        got = _entry_parts(call)
        if got is None:
            return
        path, view = got
        if isinstance(view, ast.Call) and _last(dotted_name(view.func) or "") == "include":
            if view.args:
                self.walk(mod, view.args[0], _cat(prefix, path))
            return
        self._emit_view(mod, call, _cat(prefix, path), view)

    # -- views --------------------------------------------------------

    def _emit_view(self, mod, call: ast.Call, path: str, view: ast.AST) -> None:
        project = self.project
        target = view
        as_view: Optional[ast.Call] = None
        tokens: list[str] = []
        for _ in range(4):
            if not isinstance(target, ast.Call):
                break
            f = target.func
            if isinstance(f, ast.Attribute) and f.attr == "as_view":
                as_view, target = target, f.value
                break
            wrapper = _last(dotted_name(f) or "")
            if len(target.args) == 1 and wrapper:
                # login_required(views.f), csrf_exempt(views.f), ...
                if wrapper in KNOWN_AUTH_INDICATORS:
                    tokens.append(wrapper)
                target = target.args[0]
            else:
                break
        d = dotted_name(target) or ""
        sym = project.resolve(mod.name, d) if d else None
        if sym is not None and sym.kind not in ("class", "function"):
            sym = None
        methods: Optional[list[str]] = None
        surface: Optional[bool] = None
        seen: list[str] = []
        if sym is not None:
            if sym.kind == "class":
                methods, surface, seen = _class_methods(project, sym)
                if as_view is not None and as_view.args and isinstance(as_view.args[0], ast.Dict):
                    mapped = _upper([literal(k) for k in as_view.args[0].keys if k is not None])
                    if mapped:
                        methods, surface = mapped, True
            else:
                methods, surface, seen = _function_methods(project, sym)
            if surface is None:
                surface = {"json": True, "html": False}.get(return_kind(project, sym))
            for t in _auth_tokens(project, sym):
                if t not in tokens:
                    tokens.append(t)
        handler = _describe_view(view)
        func = dotted_name(call.func) or "path"
        self._add(mod, call.lineno, path, handler, methods, surface, sym, tokens,
                  f"{func}({path!r}, {handler})", seen)

    def _add(self, mod, line: int, path: str, handler: str, methods, surface,
             sym: Optional[Symbol], tokens: list[str], snippet: str, seen: Optional[list[str]] = None,
             kind: str = "view") -> None:
        meta: dict = {"view_kind": kind}
        unknown = not methods
        route = Route(path=path, methods=list(_FIVE) if unknown else list(methods), handler_name=handler,
                      file=mod.pf.rel, line=line, auth_decorators=list(tokens), raw_snippet=snippet, meta=meta)
        if unknown:
            meta["methods_unknown"] = True
            if seen:
                meta["methods_seen"] = sorted(seen)
        if surface is not None:
            meta["api_surface"] = surface
        if self.unreached:
            meta["unreached"] = True
        if sym is not None:
            meta["view"] = f"{sym.module}.{sym.qualname}"
            hmod = self.project.module(sym.module) or mod
            start, end = source_range(sym.node)
            body = "\n".join(hmod.pf.text.split("\n")[start - 1:end])
            route.source_file = hmod.pf.rel
            route.source_start_line, route.source_end_line = start, end
            route.extra_param_names = extract_request_field_names(body)
        self.routes.append(route)

    # -- DRF routers --------------------------------------------------

    def _router(self, mod, dotted: str) -> Optional[Symbol]:
        if not dotted:
            return None
        sym = self.project.resolve(mod.name, dotted)
        if sym is None or sym.kind != "assign":
            return None
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call) and _last(dotted_name(value.func) or "").endswith("Router"):
            return sym
        return None

    def _expand_router(self, router: Symbol, prefix: str) -> None:
        project = self.project
        rmod = project.module(router.module)
        if rmod is None:
            return
        self.reached.add(rmod.name)
        sl = "/"
        for kw in router.node.value.keywords:
            if kw.arg == "trailing_slash" and literal(kw.value) is False:
                sl = ""
        for node in ast.walk(rmod.pf.tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "register" and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == router.qualname and len(node.args) >= 2):
                continue
            reg = literal(node.args[0])
            if not isinstance(reg, str):
                reg = "?"
            reg = reg[1:] if reg.startswith("^") else reg
            reg = reg[:-1] if reg.endswith("$") else reg
            vname = dotted_name(node.args[1]) or ""
            vsym = project.resolve(rmod.name, vname) if vname else None
            self._viewset_routes(rmod, node.lineno, prefix, reg, sl, vname or "?",
                                 vsym if vsym is not None and vsym.kind == "class" else None)

    def _viewset_routes(self, rmod, line: int, prefix: str, reg: str, sl: str, vname: str,
                        cls: Optional[Symbol]) -> None:
        project = self.project
        lookup = "pk"
        caps: set[str] = set()
        tokens: list[str] = []
        if cls is not None:
            for attr in ("lookup_url_kwarg", "lookup_field"):
                found, val = _class_attr(project, cls, attr)
                if found and isinstance(val, str) and val:
                    lookup = val
                    break
            for n in _ancestor_names(project, cls):
                caps |= _VIEWSET_CAPS.get(n, set())
            caps |= {a for a in _ACTION_ROUTE if find_method(project, cls, a) is not None}
            tokens = _auth_tokens(project, cls)
        head = f"{prefix}{reg}/" if reg else prefix
        list_path = f"{prefix}{reg}{sl}" if reg else prefix
        known = cls is not None and _fully_known(project, cls, set(_VIEWSET_CAPS))
        for kind, path in (("list", list_path), ("detail", f"{head}<{lookup}>{sl}")):
            methods = sorted(m for a, (k, m) in _ACTION_ROUTE.items() if k == kind and a in caps)
            if known and not methods:
                continue  # fully resolved and exposes nothing here
            if "?" in (prefix, reg):
                path = "?"
            self._add(rmod, line, path, vname, methods or None, True, cls, tokens,
                      f"router.register({reg!r}, {vname})", kind=kind)
        if cls is None:
            return
        seen: set[str] = set()
        for c in [cls, *class_bases(project, cls)]:
            for st in c.node.body:
                if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) or st.name in seen:
                    continue
                for d in parse_decorators(st):
                    if _last(project.qualify(c.module, d.dotted)) != "action":
                        continue
                    seen.add(st.name)
                    methods = _upper(d.kwargs.get("methods")) or ["GET"]
                    url_path = d.kwargs.get("url_path")
                    url_path = url_path if isinstance(url_path, str) else st.name
                    mid = f"<{lookup}>/" if d.kwargs.get("detail") else ""
                    path = "?" if "?" in (prefix, reg) else f"{head}{mid}{url_path}{sl}"
                    msym = project.symbols(c.module).get(f"{c.qualname}.{st.name}")
                    atokens = list(tokens)
                    if (isinstance(d.node, ast.Call) and any(k.arg == "permission_classes" for k in d.node.keywords)
                            and "permission_classes" not in atokens):
                        atokens.append("permission_classes")
                    self._add(rmod, st.lineno, path, f"{vname}.{st.name}", methods, True, msym, atokens,
                              f"@action {vname}.{st.name}", kind=f"action:{st.name}")
                    break


def _roots(project: PyProject, urlmods: list) -> list:
    """ROOT_URLCONF modules (a literal in any module); else the urls.py files
    that no other urls.py includes (every urls.py when they all include each other)."""
    declared: list = []
    for m in project.iter_modules():
        for e in _var_exprs(m, "ROOT_URLCONF"):
            v = literal(e)
            target = project.module(v) if isinstance(v, str) else None
            if target is not None and target not in declared:
                declared.append(target)
    if declared:
        return declared
    included: set[str] = set()
    for m in urlmods:
        probe = _Walker(project)
        probe.walk_module(m, "")
        included |= probe.reached - {m.name}
    return [m for m in urlmods if m.name not in included] or list(urlmods)


def _permission_names(node: ast.AST) -> list[str]:
    """Extract permission class names whether they're written as string
    paths (`'rest_framework.permissions.IsAuthenticated'`, the usual style
    in settings.py) or bare class references (`permissions.IsAuthenticated`).
    """
    if not isinstance(node, (ast.List, ast.Tuple)):
        return []
    names = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            names.append(elt.value)
        else:
            name = dotted_name(elt)
            if name:
                names.append(name)
    return names


def _detect_drf_default_permissions(target_path) -> tuple[str, int, str] | None:
    """DRF's REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] in settings.py
    applies to every DRF view by default unless a view overrides it --
    doesn't require any per-view decorator, so it's invisible to the
    per-view auth-decorator scan above.
    """
    for py_file in iter_files(target_path, (".py",)):
        if py_file.name != "settings.py":
            continue
        text = read_text_safe(py_file)
        tree = parse_source(text, str(py_file))
        if tree is None:
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            if not any(isinstance(t, ast.Name) and t.id == "REST_FRAMEWORK" for t in node.targets):
                continue
            if not isinstance(node.value, ast.Dict):
                continue
            for key_node, val_node in zip(node.value.keys, node.value.values):
                if not (isinstance(key_node, ast.Constant) and key_node.value == "DEFAULT_PERMISSION_CLASSES"):
                    continue
                perms = _permission_names(val_node)
                if perms and any("AllowAny" not in p for p in perms):
                    relative_file = str(py_file.relative_to(target_path))
                    return relative_file, node.lineno, f"REST_FRAMEWORK DEFAULT_PERMISSION_CLASSES={perms}"
    return None


def _detect_debug_mode(target_path) -> list[Finding]:
    """`DEBUG = True` in settings.py -- Django's debug page dumps full
    stack traces, local variable values, and request data to any error.
    """
    findings: list[Finding] = []
    for py_file in iter_files(target_path, (".py",)):
        if py_file.name != "settings.py":
            continue
        text = read_text_safe(py_file)
        tree = parse_source(text, str(py_file))
        if tree is None:
            continue
        relative_file = str(py_file.relative_to(target_path))

        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            if not any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets):
                continue
            if literal(node.value) is True:
                findings.append(config_checks.debug_mode_finding(relative_file, node.lineno, "DEBUG = True"))
    return findings


@register("python", "django")
class DjangoAnalyzer(BaseFrameworkAnalyzer):
    def find_routes(self) -> list[Route]:
        project = get_project(self.target_path)
        urlmods = [m for m in project.iter_modules() if m.pf.path.name == "urls.py"]
        walker = _Walker(project)
        for root in _roots(project, urlmods):
            walker.walk_module(root, "")
        walker.unreached = True
        for m in urlmods:
            if m.name not in walker.reached:
                walker.walk_module(m, "")
        seen: set = set()
        routes: list[Route] = []
        for r in walker.routes:
            key = (r.file, r.line, r.path, tuple(r.methods), r.handler_name, r.meta.get("view_kind"))
            if key not in seen:
                seen.add(key)
                routes.append(r)
        return routes

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        findings: list[Finding] = []
        findings += idor_checks.check_id_param_routes(routes)
        findings += auth_checks.check_missing_auth_indicator(routes, KNOWN_AUTH_INDICATORS)
        findings += _detect_debug_mode(self.target_path)
        # TODO: Django-specific checks -- e.g. missing @csrf_protect on
        # state-changing views, raw SQL via .raw()/extra() with unsanitized
        # input.
        return findings

    def analyze(self) -> ScanResult:
        result = super().analyze()
        detected = _detect_drf_default_permissions(self.target_path)
        if detected:
            auth_checks.apply_global_auth_note(result, *detected)
        append_project_level(self, result)
        return result
