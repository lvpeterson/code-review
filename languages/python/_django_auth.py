"""Three-state auth resolution for Django and DRF routes.

Everything here errs toward "unknown": a route is reported protected only when a guard
visibly denies the request AND is sound (see `checks/py/guards.py`). Sources of protection
are view decorators, `method_decorator`, mixins (MRO-aware: a mixin to the right of a base that
defines `dispatch` is bypassed), wrapping calls in urls.py (also `decorator_include`), DRF
`permission_classes` (view, `as_view()` kwargs, `@permission_classes`, `@action`) and the
`REST_FRAMEWORK` defaults of non-dev settings modules, `LoginRequiredMiddleware` and project
middleware (path exemptions read as in the Flask/FastAPI analyzers).
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Optional

from checks.py import auth as pyauth
from checks.py import env
from checks.py.env import abs_import as _abs_import
from checks.py.env import is_dev_settings as _is_dev_settings
from checks.py.env import is_settings_module as _is_settings_module
from checks.py import guards
from checks.py.callgraph import find_method
from checks.py.project import PyProject, Symbol
from languages.python._ast_utils import dotted_name

KNOWN_AUTH_INDICATORS = {
    "login_required",
    "permission_required",
    "staff_member_required",
    "user_passes_test",
    "LoginRequiredMixin",
    "PermissionRequiredMixin",
    "UserPassesTestMixin",
    "StaffuserRequiredMixin",
    "SuperuserRequiredMixin",
    "IsAuthenticated",
    "IsAdminUser",
    "DjangoModelPermissions",
    "DjangoObjectPermissions",
    "TokenHasScope",
    "permission_classes",
}

# Decorators classified by name need `permission_classes` removed: it is DRF configuration, not a guard.
_DECORATOR_KNOWN = KNOWN_AUTH_INDICATORS - {"permission_classes"}

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_LRM = "django.contrib.auth.middleware.LoginRequiredMiddleware"
_AUTH_MIXINS = frozenset({
    "LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin", "StaffuserRequiredMixin",
    "SuperuserRequiredMixin", "GroupRequiredMixin", "MultiplePermissionsRequiredMixin",
})
_MIXIN_PKGS = ("django.contrib.auth.mixins.", "braces.views.", "braces.")
_PERM_PROTECT = frozenset({
    "IsAuthenticated", "IsAdminUser", "DjangoModelPermissions", "DjangoObjectPermissions", "TokenHasScope",
    "TokenHasReadWriteScope", "TokenHasResourceScope", "IsAuthenticatedOrTokenHasScope", "HasAPIKey",
})
_PERM_SAFE_ONLY = frozenset({"IsAuthenticatedOrReadOnly", "DjangoModelPermissionsOrAnonReadOnly"})
_PERM_PUBLIC = frozenset({"AllowAny"})
_PERM_PKGS = ("rest_framework", "oauth2_provider")
_BENIGN_MW = frozenset({
    "SessionMiddleware", "CommonMiddleware", "CsrfViewMiddleware", "AuthenticationMiddleware",
    "MessageMiddleware", "XFrameOptionsMiddleware", "SecurityMiddleware", "GZipMiddleware",
    "ConditionalGetMiddleware", "LocaleMiddleware", "CorsMiddleware", "RemoteUserMiddleware",
    "PersistentRemoteUserMiddleware", "WhiteNoiseMiddleware", "DebugToolbarMiddleware",
})
_DRF_ENDS = ("APIView", "ViewSet")
_ENTRY_METHODS = ("__call__", "process_request", "process_view")
_MW_SCOPE_NAMES = frozenset({"view_func", "view_args", "view_kwargs"})
_META_SCOPE_KEYS = frozenset({"PATH_INFO", "REQUEST_URI", "RAW_URI", "SCRIPT_NAME", "HTTP_HOST", "SERVER_NAME"})
_SESSION_KEY = re.compile(r"(?i)user|uid|auth|login|token|identity|account")


# -- Django profile for the shared guard-soundness analysis -------------------------------

def _req_parts(n: ast.AST) -> Optional[list]:
    """`request.a.b` / `self.request.a.b` -> ["request", "a", "b"], else None."""
    d = dotted_name(n) if isinstance(n, (ast.Name, ast.Attribute)) else None
    if not d:
        return None
    parts = d.split(".")
    if parts[:2] == ["self", "request"]:
        parts = parts[1:]
    return parts if parts[0] == "request" else None


def _is_request(n: ast.AST) -> bool:
    return _req_parts(n) == ["request"]


def _const_str(n: ast.AST) -> Optional[str]:
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def _session_key(n: Optional[ast.AST]) -> bool:
    s = _const_str(n) if n is not None else None
    return s is not None and bool(_SESSION_KEY.search(s))


def _server_leaf(project, module: str, n: ast.AST, svars: set) -> bool:
    """Server-side auth state only: `request.user.<attr>`, `request.auth`, the session, never a
    client-supplied header/cookie/query value, never a negative flag, never bare `request.user`
    (AnonymousUser is truthy)."""
    if guards.negative_attr(n):
        return False
    if isinstance(n, ast.Name):
        return n.id in svars
    if isinstance(n, ast.Compare):
        return (len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn)) and _session_key(n.left)
                and _req_parts(n.comparators[0]) == ["request", "session"])
    if isinstance(n, ast.Call):
        f = n.func
        parts = _req_parts(f) if isinstance(f, ast.Attribute) else None
        if parts and len(parts) >= 3 and parts[1] == "user":
            return True
        if parts == ["request", "session", "get"]:
            return bool(n.args) and _session_key(n.args[0])
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and "." + f.value.id in svars:
            return True
        return guards.verifier_call(project, module, n, _PROFILE)
    if isinstance(n, ast.Subscript):
        return _req_parts(n.value) == ["request", "session"] and _session_key(n.slice)
    if isinstance(n, ast.Attribute):
        parts = _req_parts(n)
        if parts:
            return (len(parts) >= 3 and parts[1] == "user") or (len(parts) >= 2 and parts[1] == "auth")
        root = n
        while isinstance(root, ast.Attribute):
            root = root.value
        return isinstance(root, ast.Name) and "." + root.id in svars
    return False


def _credential_read(n: ast.AST) -> bool:
    def src(x: ast.AST) -> bool:
        parts = _req_parts(x)
        return bool(parts) and len(parts) == 2 and parts[1] in ("headers", "META", "COOKIES")

    key = None
    if isinstance(n, ast.Subscript) and src(n.value):
        key = n.slice
    elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
          and src(n.func.value) and n.args):
        key = n.args[0]
    elif (isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn))
          and src(n.comparators[0])):
        key = n.left
    s = _const_str(key) if key is not None else None
    return s is not None and bool(guards.AUTH_KEY.search(s))


def _auth_leaf(project, module: str, n: ast.AST) -> bool:
    if isinstance(n, (ast.Name, ast.Attribute)):
        parts = _req_parts(n)
        if parts and len(parts) >= 2 and parts[1] in ("user", "session", "auth"):
            return True
    return _credential_read(n)


def _scope_attr(n: ast.AST) -> Optional[str]:
    if isinstance(n, ast.Attribute) and n.attr in ("path", "path_info") and _is_request(n.value):
        return "path"
    return None


def _scope_nodes(root: ast.AST):
    for n in ast.walk(root):
        if _scope_attr(n):
            yield n
        elif (isinstance(n, ast.Attribute) and _is_request(n.value)
              and n.attr in ("resolver_match", "urlconf", "get_full_path", "get_host", "build_absolute_uri",
                             "get_raw_uri")):
            yield n
        elif isinstance(n, ast.Name) and n.id in _MW_SCOPE_NAMES and isinstance(n.ctx, ast.Load):
            yield n  # process_view(view_func, ...): branching on the view is route-dependent
        elif isinstance(n, ast.Subscript) and _req_parts(n.value) == ["request", "META"] \
                and _const_str(n.slice) in _META_SCOPE_KEYS:
            yield n
        elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
              and _req_parts(n.func.value) == ["request", "META"] and n.args
              and _const_str(n.args[0]) in _META_SCOPE_KEYS):
            yield n


def _proceed(s: ast.AST) -> bool:
    """A `return` that lets the request continue: `return self.get_response(request)`, a bare/None
    return (process_request / process_view) or `return response`."""
    if not isinstance(s, ast.Return):
        return False
    v = s.value
    if v is None or (isinstance(v, ast.Constant) and v.value is None):
        return True
    if isinstance(v, ast.Await):
        v = v.value
    if isinstance(v, ast.Name):
        return True
    return isinstance(v, ast.Call) and (dotted_name(v.func) or "").rpartition(".")[2] == "get_response"


def _alias_leaf(value: ast.AST) -> bool:
    """`user = request.user` / `user = get_user(request)`: `user.<attr>` is auth state."""
    if _req_parts(value) == ["request", "user"]:
        return True
    return (isinstance(value, ast.Call) and (dotted_name(value.func) or "").rpartition(".")[2] == "get_user"
            and bool(value.args) and _is_request(value.args[0]))


PROFILE = guards.Profile(
    scope_attr=_scope_attr,
    scope_nodes=_scope_nodes,
    auth_leaf=_auth_leaf,
    server_leaf=_server_leaf,
    proceed=_proceed,
    verifier_prefixes=("django.contrib.auth.get_user", "rest_framework_simplejwt.",
                       "rest_framework.authentication.", "oauth2_provider.", "knox."),
    alias_leaf=_alias_leaf,
    broad_exc=guards.BROAD_EXC | frozenset({"PermissionDenied", "NotAuthenticated", "AuthenticationFailed",
                                            "APIException", "SuspiciousOperation"}),
)
_PROFILE = PROFILE


# -- settings ---------------------------------------------------------------

@dataclass
class _MwItem:
    dotted: Optional[str]   # None: not a string literal
    certain: bool
    line: int
    file: str


@dataclass
class _Opt:
    status: str = "absent"  # absent | known | unknown
    value: object = None    # REST_FRAMEWORK: {key: (node, module)}; MIDDLEWARE: [_MwItem]
    line: int = 0
    file: str = ""
    shaky: bool = False      # a local settings file may set it again: what it guards is not proven


@dataclass
class _Cfg:
    module: str
    rest: _Opt
    mw: _Opt


class _Settings:
    def __init__(self, project: PyProject):
        self.project = project
        self._memo: dict = {}

    def leaves(self) -> list:
        """Effective settings of every non-dev settings module not star-imported by another one."""
        project = self.project
        cands = [m for m in project.iter_modules() if _is_settings_module(m) and not _is_dev_settings(m.pf.rel)]
        names = {m.name for m in cands}
        imported: set = set()
        for m in cands:
            for st in m.pf.tree.body:
                if isinstance(st, ast.ImportFrom) and any(a.name == "*" for a in st.names):
                    t = project.module_for_import(m.name, _abs_import(m, st))
                    if t is not None and t.name in names and t.name != m.name:
                        imported.add(t.name)
        leaves = [m for m in cands if m.name not in imported] or cands
        out = []
        for m in leaves:
            st = self._state(m.name, ())
            out.append(_Cfg(m.name, st["REST_FRAMEWORK"], st["MIDDLEWARE"]))
        return out

    def _state(self, name: str, stack: tuple) -> dict:
        hit = self._memo.get(name)
        if hit is not None:
            return {k: _copy(v) for k, v in hit.items()}
        st = {"REST_FRAMEWORK": _Opt(), "MIDDLEWARE": _Opt()}
        mod = self.project.module(name)
        if mod is None or name in stack:
            st = {k: _Opt("unknown") for k in st}
        else:
            self._body(mod, mod.pf.tree.body, st, True, stack + (name,))
        self._memo[name] = {k: _copy(v) for k, v in st.items()}
        return st

    # -- statements --

    def _body(self, mod, stmts: list, st: dict, top: bool, stack: tuple) -> None:
        for s in stmts:
            if isinstance(s, ast.ImportFrom):
                self._import(mod, s, st, top, stack)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                targets = s.targets if isinstance(s, ast.Assign) else [s.target]
                value = s.value
                for t in targets:
                    self._assign(mod, t, value, st, top, s.lineno)
            elif isinstance(s, ast.AugAssign):
                if isinstance(s.target, ast.Subscript):
                    self._assign(mod, s.target, None, st, top, s.lineno)  # MIDDLEWARE[0] += ...
                else:
                    self._mutate(mod, s.target, "+=", s.value, st, top, s.lineno)
            elif isinstance(s, ast.Delete):
                for t in s.targets:
                    self._assign(mod, t, None, st, top, s.lineno)
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute):
                c = s.value
                if isinstance(c.func.value, ast.Subscript):
                    # REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"].append(...), MIDDLEWARE[:].sort()
                    self._assign(mod, c.func.value, None, st, top, s.lineno)
                    continue
                self._mutate(mod, c.func.value, c.func.attr, c.args[-1] if c.args else None, st, top, s.lineno)
            elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
                    sub = getattr(s, field_name, None)
                    if not isinstance(sub, list):
                        continue
                    for item in sub:
                        if isinstance(item, (ast.ExceptHandler, getattr(ast, "match_case", ()))):
                            self._body(mod, item.body, st, False, stack)
                        elif isinstance(item, ast.stmt):
                            self._body(mod, [item], st, False, stack)

    def _import(self, mod, node: ast.ImportFrom, st: dict, top: bool, stack: tuple) -> None:
        file = mod.pf.rel.replace("\\", "/")
        star = any(a.name == "*" for a in node.names)
        if not star:
            for a in node.names:
                if (a.asname or a.name) in st:
                    st[a.asname or a.name] = _Opt("unknown", None, node.lineno, file)
            return
        target = self.project.module_for_import(mod.name, _abs_import(mod, node))
        if target is not None and _is_dev_settings(target.pf.rel):
            # Dev-only values never count, but where the file sets one again the shipped value is not proven.
            for k, v in self._state(target.name, stack).items():
                if v.status != "absent" and (v.status, v.value) != (st[k].status, st[k].value):
                    st[k].shaky = True
            return
        if target is None or not top:
            # External star import, or a conditional one: it may redefine anything.
            for k in st:
                st[k] = _Opt("unknown", None, node.lineno, file)
            return
        sub = self._state(target.name, stack)
        # found only by the ending of its path: an installed package may set other values
        unproven = self.project.only_by_ending(mod, _abs_import(mod, node))
        for k, v in sub.items():
            if v.status != "absent":
                st[k] = v
                st[k].shaky = st[k].shaky or unproven

    def _assign(self, mod, target: ast.AST, value: Optional[ast.AST], st: dict, top: bool, line: int) -> None:
        file = mod.pf.rel.replace("\\", "/")
        if isinstance(target, ast.Name) and target.id in st and value is not None:
            if not top:
                st[target.id] = _Opt("unknown", None, line, file)
            elif target.id == "REST_FRAMEWORK":
                d = _rest_value(self.project, value, mod.name)
                st[target.id] = _Opt("unknown" if d is None else "known", d, line, file)
            else:
                items = _mw_value(self.project, value, mod.name, True, file)
                st[target.id] = _Opt("unknown" if items is None else "known", items, line, file)
        elif isinstance(target, ast.Name) and target.id in st:
            st[target.id] = _Opt("unknown", None, line, file)  # `del MIDDLEWARE`
        elif isinstance(target, ast.Subscript):
            # Any item/slice store, `del X[...]` or augmented store on a setting that is not the one
            # precisely modelled shape (top-level `REST_FRAMEWORK["KEY"] = value`) makes it unknown,
            # except an edit of a REST_FRAMEWORK key that is not the permission default.
            root, first = target, None
            while isinstance(root, ast.Subscript):
                root, first = root.value, root.slice
            if not (isinstance(root, ast.Name) and root.id in st):
                return
            direct = root is target.value
            if root.id == "REST_FRAMEWORK":
                key = _const_str(first) if first is not None else None
                cur = st["REST_FRAMEWORK"]
                if direct and top and value is not None and key is not None and cur.status == "known":
                    cur.value[key] = (value, mod.name)
                    return
                if key is not None and key != "DEFAULT_PERMISSION_CLASSES" and cur.status != "absent":
                    return
            st[root.id] = _Opt("unknown", None, line, file)

    def _mutate(self, mod, target: ast.AST, op: str, arg: Optional[ast.AST], st: dict, top: bool, line: int) -> None:
        if not isinstance(target, ast.Name) or target.id not in st:
            return
        file = mod.pf.rel.replace("\\", "/")
        cur = st[target.id]
        if target.id == "REST_FRAMEWORK":
            if op == "update" and isinstance(arg, ast.Dict) and all(
                    k is not None and _const_str(k) is not None for k in arg.keys):
                keys = [_const_str(k) for k in arg.keys]
                if top and cur.status == "known":
                    for k, v in zip(arg.keys, arg.values):
                        cur.value[_const_str(k)] = (v, mod.name)
                    return
                if not top and "DEFAULT_PERMISSION_CLASSES" not in keys:
                    return
            st["REST_FRAMEWORK"] = _Opt("unknown", None, line, file)
            return
        # MIDDLEWARE
        if op in ("+=", "extend", "append", "insert") and arg is not None and cur.status == "known":
            node = arg
            if op in ("append", "insert"):
                node = ast.List(elts=[arg], ctx=ast.Load())
            items = _mw_value(self.project, node, mod.name, top, file)
            if items is None:
                st["MIDDLEWARE"] = _Opt("unknown", None, line, file)
            else:
                cur.value.extend(items)
            return
        if cur.status != "unknown":
            st["MIDDLEWARE"] = _Opt("unknown", None, line, file)


def _copy(o: _Opt) -> _Opt:
    v = o.value
    if isinstance(v, dict):
        v = dict(v)
    elif isinstance(v, list):
        v = list(v)
    return _Opt(o.status, v, o.line, o.file, o.shaky)


def _resolve_assign(project: PyProject, module: str, node: ast.AST):
    d = dotted_name(node)
    sym = project.resolve(module, d, True) if d else None
    if sym is None or sym.kind != "assign" or project.redefined(module, d) or project.by_ending(module, d):
        return None
    v = getattr(sym.node, "value", None)
    return (v, sym.module) if v is not None else None


def _rest_value(project, node: ast.AST, module: str, depth: int = 0) -> Optional[dict]:
    if depth > 3:
        return None
    if isinstance(node, ast.Dict):
        out: dict = {}
        for k, v in zip(node.keys, node.values):
            if k is None:
                sub = _rest_value(project, v, module, depth + 1)
                if sub is None:
                    return None
                out.update(sub)
                continue
            key = _const_str(k)
            if key is None:
                return None
            out[key] = (v, module)
        return out
    if isinstance(node, ast.Call) and dotted_name(node.func) == "dict" and not node.args:
        out = {}
        for kw in node.keywords:
            if kw.arg is None:
                sub = _rest_value(project, kw.value, module, depth + 1)
                if sub is None:
                    return None
                out.update(sub)
            else:
                out[kw.arg] = (kw.value, module)
        return out
    if isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_assign(project, module, node)
        return _rest_value(project, hit[0], hit[1], depth + 1) if hit else None
    return None


def _mw_value(project, node: ast.AST, module: str, certain: bool, file: str, depth: int = 0) -> Optional[list]:
    if depth > 3:
        return None
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list = []
        for e in node.elts:
            s = _const_str(e)
            if s is not None:
                out.append(_MwItem(s, certain, e.lineno, file))
            elif isinstance(e, ast.Starred):
                sub = _mw_value(project, e.value, module, certain, file, depth + 1)
                if sub is None:
                    return None
                out.extend(sub)
            else:
                out.append(_MwItem(None, certain, getattr(e, "lineno", 0), file))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a = _mw_value(project, node.left, module, certain, file, depth + 1)
        b = _mw_value(project, node.right, module, certain, file, depth + 1)
        return None if a is None or b is None else a + b
    if isinstance(node, (ast.Name, ast.Attribute)):
        hit = _resolve_assign(project, module, node)
        return _mw_value(project, hit[0], hit[1], certain, file, depth + 1) if hit else None
    return None


# -- middleware ---------------------------------------------------------------

@dataclass
class Mw:
    kind: str                # "lrm" | "project" | "unknown"
    name: str
    file: str
    line: int
    exempt: guards.Exempt = field(default_factory=guards.Exempt)
    confident: bool = True
    lowered: bool = False  # see `guards.reading`
    switched: bool = False  # whether it denies depends on a setting that was not read

    @property
    def source(self) -> str:
        twice = pyauth.TWICE_SOURCE if self.exempt.twice else ""
        twice += pyauth.SWITCH_SOURCE if self.switched else ""
        return f"middleware '{self.name}' in {self.file}:{self.line}{twice}"


def _dj_path(path: str) -> str:
    """URLconf path ("a/<int:pk>/") as `request.path` sees it; regex routes are not comparable."""
    if path == "?" or any(c in path for c in "^$()[]*+\\|?"):
        return "?"
    return "/" + path


def _inner_middleware(fn: ast.AST) -> Optional[ast.AST]:
    """The `def middleware(request)` returned by a function-style middleware factory."""
    for st in getattr(fn, "body", []):
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = st.args.posonlyargs + st.args.args
            if args and args[0].arg == "request":
                return st
    return None


def build_middleware(project: PyProject, cfgs: list) -> list:
    out: list = []
    if not cfgs:
        return out
    keyed: dict = {}
    for cfg in cfgs:
        if cfg.mw.status == "unknown":
            out.append(Mw("unknown", "MIDDLEWARE", cfg.mw.file, cfg.mw.line, confident=False))
        elif cfg.mw.status == "known":
            for it in cfg.mw.value:
                keyed.setdefault(it.dotted, []).append((cfg, it))
    for dotted, hits in keyed.items():
        first = hits[0][1]
        certain = len(hits) == len(cfgs) and all(i.certain for _, i in hits)
        if dotted is None:
            out.append(Mw("unknown", "<non-literal middleware>", first.file, first.line, confident=False))
            continue
        out.extend(_middleware_entries(project, dotted, first, certain))
    if any(cfg.mw.shaky for cfg in cfgs):
        for m in out:
            m.exempt.unresolved = m.exempt.twice = True
            m.confident = False
    return out


def _middleware_entries(project, dotted: str, it: _MwItem, certain: bool) -> list:
    leaf = dotted.rpartition(".")[2]
    if dotted == _LRM:
        return [Mw("lrm", "LoginRequiredMiddleware", it.file, it.line, confident=certain)]
    mod_name, _, name = dotted.rpartition(".")
    settings = project.module_for_rel(it.file)
    sym, twice, every = project.resolve_string(settings.name, dotted) if settings is not None else (None, False, [])
    out: list = _read_middleware(project, dotted, sym, it, certain)
    denies = any(m.kind == "project" for m in out)
    if twice:
        for m in out:
            m.exempt.unresolved = m.exempt.twice = True
            m.confident = False
    if denies:
        return out
    # Another definition of it, or of what it calls, may deny.
    other = twice and any(pyauth.may_deny(project, o) for o in every)
    if not other and not out and sym is not None and sym.kind == "class":
        other = pyauth.may_deny(project, sym)
    if other:
        return [Mw("unknown", leaf, it.file, it.line, guards.Exempt(unresolved=True, twice=True), False,
                   any(m.lowered for m in out))]
    return out


def _read_middleware(project, dotted: str, sym: Optional[Symbol], it: _MwItem, certain: bool) -> list:
    leaf = dotted.rpartition(".")[2]
    mod_name = dotted.rpartition(".")[0]
    out: list = []
    if sym is None and project.is_unparsed(mod_name):
        return [Mw("unknown", leaf, it.file, it.line, confident=False)]
    if sym is not None and sym.kind == "class":
        for ext in _external_bases(project, sym):
            if ext.rpartition(".")[2] == "LoginRequiredMiddleware":
                return [Mw("unknown", leaf, it.file, it.line, confident=False)]
        lowered = switched = some = False
        for m in _ENTRY_METHODS:
            entry = find_method(project, sym, m)
            if entry is None:
                continue
            sure, loose, low, switch = guards.reading(project, entry, PROFILE)
            lowered, switched, some = lowered or low, switched or loose and switch, some or loose
            if sure:
                exempt = guards.scan_exempt(project, entry.module, entry, PROFILE)
                if pyauth.leans(project, sym):
                    exempt.unresolved = exempt.twice = True
                out.append(Mw("project", sym.qualname, it.file, it.line, exempt, certain, low))
        if not out and pyauth.rests_on_unparsed(project, sym):
            return [Mw("unknown", leaf, it.file, it.line, confident=False)]
        if not out and (some or lowered):
            return [Mw("unknown", leaf, it.file, it.line, confident=False, lowered=lowered, switched=switched)]
        return out
    if sym is not None and sym.kind == "function":
        inner = _inner_middleware(sym.node)
        if inner is not None:
            isym = Symbol(sym.module, f"{sym.qualname}.{inner.name}@{inner.lineno}", "function", inner)
            sure, loose, lowered, switched = guards.reading(project, isym, PROFILE)
            if sure:
                out.append(Mw("project", sym.qualname, it.file, it.line,
                              guards.scan_exempt(project, sym.module, isym, PROFILE), certain, lowered))
            elif loose or lowered:
                out.append(Mw("unknown", leaf, it.file, it.line, confident=False, lowered=lowered,
                              switched=switched))
        return out
    if sym is None and not dotted.startswith("django.") and leaf not in _BENIGN_MW and pyauth.is_auth_named(leaf):
        return [Mw("unknown", leaf, it.file, it.line, confident=False)]
    return out


def _external_bases(project, cls: Symbol) -> list:
    return [n[1] for n in _mro(project, cls) if n[0] == "e"]


def mw_effect(mw: Mw, route_path: str) -> str:
    """"yes": certainly guards the route; "no": certainly exempt; "maybe"."""
    ex = mw.exempt
    rp = _dj_path(route_path)
    results = [guards.path_match(rp, p) for p in ex.paths]
    results += [guards.prefix_match(rp, p) for p in ex.path_prefixes]
    if "yes" in results:
        return "no"
    if ex.unresolved or "maybe" in results or not mw.confident:
        return "maybe"
    return "yes"


# -- class hierarchy ----------------------------------------------------------

def _mro(project: PyProject, cls: Symbol) -> list:
    """C3 linearisation with external bases as ("e", qualified-name) leaves; project classes are
    ("p", Symbol). Falls back to depth-first order when the hierarchy is inconsistent."""
    def bases_of(c: Symbol) -> list:
        out = []
        for b in getattr(c.node, "bases", []):
            d = dotted_name(b)
            if not d:
                out.append(("e", "?"))
                continue
            r = project.resolve(c.module, d)
            out.append(("p", r) if r is not None and r.kind == "class" else ("e", project.qualify(c.module, d)))
        return out

    def lin(node: tuple, stack: tuple) -> list:
        if node[0] == "e" or node in stack:
            return [node]
        bases = bases_of(node[1])
        seqs = [lin(b, stack + (node,)) for b in bases] + [list(bases)]
        out = [node]
        while True:
            seqs = [s for s in seqs if s]
            if not seqs:
                return out
            for s in seqs:
                head = s[0]
                if not any(head in t[1:] for t in seqs):
                    break
            else:
                return out + [x for s in seqs for x in s]
            out.append(head)
            seqs = [s[1:] if s[0] == head else s for s in seqs]

    return lin(("p", cls), ())


def _own_method(project, c: Symbol, name: str) -> Optional[Symbol]:
    m = project.symbols(c.module).get(f"{c.qualname}.{name}")
    return m if m is not None and m.kind == "method" else None


def _calls_super(m: Symbol, name: str) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == name
               and isinstance(n.func.value, ast.Call) and dotted_name(n.func.value.func) == "super"
               for n in ast.walk(m.node))


def _can_deny(fn: ast.AST) -> bool:
    """A predicate can say no: it raises, or returns anything other than a literal True."""
    return any(isinstance(n, ast.Raise) or (isinstance(n, ast.Return) and not (
        isinstance(n.value, ast.Constant) and n.value.value is True)) for n in ast.walk(fn))


def _leaf(name: str) -> str:
    return name.rpartition(".")[2]


# A permission default, or a middleware named like auth (Django's own AuthenticationMiddleware only reads
# the user). Bounded repeats: linear.
_UNREAD_SETTINGS = re.compile(
    r"\bDEFAULT_PERMISSION_CLASSES\b|\bLoginRequiredMiddleware\b"
    r"|(?!\w*AuthenticationMiddleware)\b\w{0,60}(?:Auth|Login|Token|Jwt|JWT|Permission)\w{0,60}Middleware\b")


# -- route info + resolver ------------------------------------------------------

@dataclass
class RouteInfo:
    sym: Optional[Symbol]
    cls: Optional[Symbol] = None
    wrappers: list = field(default_factory=list)      # (dotted, factory Call | None, module)
    as_view: Optional[ast.Call] = None
    action_perm: Optional[tuple] = None               # (node, module) from @action(permission_classes=...)
    module: str = ""                                  # module of the urls.py entry (resolves `as_view(...)` kwargs)
    unread: str = ""                                  # the view's name, when it comes from an unparsed file
    twice: bool = False                               # the view's name stands for more than one view


@dataclass
class Resolution:
    guards: list
    public: bool = False
    login_not_required: bool = False
    drf: bool = False
    permit_all: bool = False
    unresolved_view: bool = False


class Resolver:
    def __init__(self, project: PyProject):
        self.project = project
        self.cfgs = _Settings(project).leaves()
        self.mws = build_middleware(project, self.cfgs)
        self._perm_cache: dict = {}

    # -- generic guard classification --

    def _classify(self, module: str, dotted: str, call: Optional[ast.Call]) -> tuple:
        """(Guard | None, public, login_not_required) for a decorator / wrapper by dotted name."""
        leaf = _leaf(dotted)
        if leaf in pyauth.PUBLIC_MARKERS:
            return None, True, leaf == "login_not_required"
        if dotted == "<expression>":
            return pyauth.Guard(dotted, "unknown"), False, False
        if leaf == "user_passes_test" and self.project.resolve(module, dotted, True) is None:
            return self._upt(module, call), False, False
        g = guards.gate(self.project, pyauth.classify_guard(self.project, module, dotted, _DECORATOR_KNOWN, call),
                        PROFILE)
        return g, False, False

    def _upt(self, module: str, call: Optional[ast.Call]) -> pyauth.Guard:
        arg = sym = None
        if call is not None:
            arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "test_func"), None)
        ok = False
        if isinstance(arg, ast.Lambda):
            ps = arg.args.posonlyargs + arg.args.args
            ok = bool(ps) and guards.predicate_sound(self.project, module, arg, PROFILE, None, {ps[0].arg})
        elif arg is not None:
            d = dotted_name(arg)
            sym = self.project.resolve(module, d) if d else None
            if sym is not None and sym.kind in ("function", "method"):
                ps = sym.node.args.posonlyargs + sym.node.args.args
                ok = bool(ps) and guards.predicate_sound(self.project, sym.module, sym.node, PROFILE, sym, {ps[0].arg})
        twice = arg is not None and (
            pyauth.shaky(self.project, Symbol(module, f"<lambda>@{arg.lineno}", "function", arg))
            if isinstance(arg, ast.Lambda) else
            bool(dotted_name(arg)) and self.project.ambiguous(module, dotted_name(arg))
            or sym is not None and sym.kind in ("function", "method") and pyauth.shaky(self.project, sym))
        return pyauth.Guard("user_passes_test", "protects" if ok and not twice else "unknown", twice=twice)

    def _expr_guards(self, module: str, expr: ast.AST) -> tuple:
        """Guards for a decorator expression that may be a list/tuple of decorators."""
        gs: list = []
        public = lnr = False
        elts = expr.elts if isinstance(expr, (ast.List, ast.Tuple)) else [expr]
        for e in elts:
            call = e if isinstance(e, ast.Call) else None
            d = dotted_name(call.func if call else e)
            g, p, l = self._classify(module, d or "<expression>", call)
            if g is not None:
                gs.append(g)
            public, lnr = public or p, lnr or l
        return gs, public, lnr

    # -- DRF permissions --

    def _perm_class(self, cls: Symbol) -> tuple:
        """("protects" | "never" | "unknown" | "unsafe_only" | "public", symbol) for a project permission class."""
        if cls in self._perm_cache:
            return self._perm_cache[cls]
        project = self.project
        m = find_method(project, cls, "has_permission")
        if m is None:
            res = ("never", cls)
            for ext in _external_bases(project, cls):
                v = self._builtin_perm(ext)
                if v is not None:
                    res = (v, cls)
                    break
        else:
            if not _can_deny(m.node):
                res = ("never", cls)
            elif guards.predicate_sound(project, m.module, m.node, PROFILE, m):
                res = ("protects", cls)
            else:
                res = ("unknown", cls)
        self._perm_cache[cls] = res
        return res

    def _builtin_perm(self, qualified: str) -> Optional[str]:
        leaf = _leaf(qualified)
        if "." in qualified and not qualified.startswith(_PERM_PKGS):
            return None
        if leaf in _PERM_PROTECT:
            return "protects"
        if leaf in _PERM_SAFE_ONLY:
            return "unsafe_only"
        if leaf in _PERM_PUBLIC:
            return "public"
        return None

    def _perm_entry(self, node: ast.AST, module: str, methods: set) -> tuple:
        """(guards, public) for one permission_classes entry."""
        project = self.project
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitAnd, ast.BitOr)):
            ga, pa = self._perm_entry(node.left, module, methods)
            gb, pb = self._perm_entry(node.right, module, methods)
            if isinstance(node.op, ast.BitAnd):
                return ga + gb, pa and pb
            verdicts = [g.verdict for g in ga + gb]
            twice = any(g.twice for g in ga + gb)
            if not ga or not gb or pa or pb:
                v = "not_guard"
            elif all(x == "protects" for x in verdicts):
                v = "protects"
            else:
                v = "unknown" if "unknown" in verdicts else "not_guard"
            return [pyauth.Guard("permission OR", v, twice=twice)], False
        if isinstance(node, ast.UnaryOp):
            return [pyauth.Guard("permission NOT", "unknown")], False
        if isinstance(node, ast.Call):
            node = node.func
        s = _const_str(node)
        if s is not None:
            sym, twice, every = project.resolve_string(module, s)
            gs, public = self._perm_for(sym, s, methods)
            if twice:
                got = pyauth.doubted(gs)
                if not any(g.verdict == "unknown" for g in got) \
                        and any(pyauth.may_deny(project, o) for o in every):
                    return [pyauth.Guard(_leaf(s), "unknown", twice=True)], False
                return got, public and got == gs
            return self._leaning(gs), public
        d = dotted_name(node)
        if not d:
            return [pyauth.Guard("<expression>", "unknown")], False
        sym = project.resolve(module, d, True)
        gs, public = self._perm_for(sym, project.qualify(module, d), methods)
        got = [pyauth.settle(project, module, d, g, _PERM_PROTECT) for g in self._leaning(gs)]
        return got, public and not any(g.twice for g in got)

    def _leaning(self, gs: list) -> list:
        """A permission class whose denial rests on something with more than one definition is for review."""
        return [pyauth.doubted([g])[0] if g.symbol is not None and pyauth.leans(self.project, g.symbol) else g
                for g in gs]

    def _perm_for(self, sym: Optional[Symbol], qualified: str, methods: set) -> tuple:
        leaf = _leaf(qualified)
        if sym is not None and sym.kind == "class":
            v, s = self._perm_class(sym)
            if v in ("never", "public") and pyauth.rests_on_unparsed(self.project, sym):
                return [pyauth.unread_guard(sym.qualname, sym)], False
            if v == "unsafe_only":
                v = "protects" if not (methods & _SAFE_METHODS) else "not_guard"
            elif v == "public":
                return [pyauth.Guard(sym.qualname, "not_guard", sym)], True
            return [pyauth.Guard(sym.qualname, v, sym)], False
        if sym is None:
            b = self._builtin_perm(qualified)
            if b == "protects":
                return [pyauth.Guard(leaf, "protects")], False
            if b == "unsafe_only":
                return [pyauth.Guard(leaf, "protects" if not (methods & _SAFE_METHODS) else "not_guard")], False
            if b == "public":
                return [pyauth.Guard(leaf, "not_guard")], True
        return [pyauth.Guard(leaf, "unknown")], False

    def _perm_node(self, node: ast.AST, module: str, methods: set, depth: int = 0) -> tuple:
        """(guards, all_public) for a `permission_classes` value."""
        if depth > 3:
            return [pyauth.Guard("permission_classes", "unknown")], False
        if isinstance(node, (ast.List, ast.Tuple)):
            gs: list = []
            pubs = []
            for e in node.elts:
                if isinstance(e, ast.Starred):
                    g, p = self._perm_node(e.value, module, methods, depth + 1)
                else:
                    g, p = self._perm_entry(e, module, methods)
                gs += g
                pubs.append(p)
            return gs, all(pubs)  # empty list: explicitly allows everyone
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            ga, pa = self._perm_node(node.left, module, methods, depth + 1)
            gb, pb = self._perm_node(node.right, module, methods, depth + 1)
            return ga + gb, pa and pb
        if isinstance(node, (ast.Name, ast.Attribute)):
            written = dotted_name(node)
            if written and self.project.ambiguous(module, written):
                return [pyauth.Guard(written, "unknown", twice=True, lowered=True)], False
            hit = _resolve_assign(self.project, module, node)
            if hit:
                return self._perm_node(hit[0], hit[1], methods, depth + 1)
        return [pyauth.Guard("permission_classes", "unknown")], False

    def _default_perms(self, methods: set) -> list:
        """Guards from REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] of the non-dev settings modules;
        a missing key is AllowAny, which is not a guard."""
        if not self.cfgs:
            return []
        per: list = []
        for cfg in self.cfgs:
            if cfg.rest.status == "unknown":
                per.append([pyauth.Guard("REST_FRAMEWORK", "unknown")])
            elif cfg.rest.status == "known" and "DEFAULT_PERMISSION_CLASSES" in cfg.rest.value:
                node, mod = cfg.rest.value["DEFAULT_PERMISSION_CLASSES"]
                per.append(self._perm_node(node, mod, methods)[0])
            else:
                per.append([])
            if cfg.rest.shaky:
                per[-1] = pyauth.doubted(per[-1])
        if len(per) == 1:
            return per[0]
        verdicts = [any(g.verdict == "protects" for g in gs) for gs in per]
        if all(verdicts):
            return [next(g for g in per[0] if g.verdict == "protects")]
        if not any(verdicts) and not any(g.verdict == "unknown" for gs in per for g in gs):
            return [g for gs in per for g in gs if g.verdict == "never"]
        return [pyauth.Guard("DEFAULT_PERMISSION_CLASSES (settings modules differ)", "unknown")]

    # -- views --

    def resolve(self, route, info: Optional[RouteInfo]) -> Resolution:
        methods = {m.upper() for m in route.methods}
        res = Resolution([])
        if info is None:
            return res
        for dotted, factory, module in info.wrappers:
            g, p, l = self._classify(module, dotted, factory)
            if g is not None:
                res.guards.append(g)
            res.public, res.login_not_required = res.public or p, res.login_not_required or l
        sym, cls = info.sym, info.cls
        if sym is None and cls is None:
            res.unresolved_view = True
            if info.unread:
                res.guards.append(pyauth.unread_guard(info.unread))
            return res
        if cls is None and sym is not None and sym.kind == "class":
            cls = sym
        if cls is not None:
            self._class_view(cls, info, methods, res)
            if sym is not None and sym.kind == "method":
                self._func_decorators(sym, methods, res)
        elif sym is not None:
            self._func_decorators(sym, methods, res)
        if info.twice:
            res.guards = pyauth.doubted(res.guards)
        return res

    def _func_decorators(self, sym: Symbol, methods: set, res: Resolution) -> None:
        module = sym.module
        api_idx = None
        perm_dec = None
        for i, deco in enumerate(sym.node.decorator_list):
            call = deco if isinstance(deco, ast.Call) else None
            d = dotted_name(call.func if call else deco)
            if d is None:
                res.guards.append(pyauth.Guard("<expression>", "unknown"))
                continue
            leaf = _leaf(d)
            if leaf == "api_view":
                res.drf, api_idx = True, i
            elif leaf == "permission_classes":
                perm_dec = (i, call.args[0] if call and call.args else None)
            elif leaf == "action":
                continue
            else:
                g, p, l = self._classify(self.project.at(module, deco, d), d, call)
                if g is not None:
                    res.guards.append(g)
                res.public, res.login_not_required = res.public or p, res.login_not_required or l
        if sym.kind == "method":
            return  # actions: permissions are resolved with the viewset
        if res.drf:
            if perm_dec is not None and api_idx is not None and perm_dec[0] > api_idx:
                node = perm_dec[1]
                gs, pub = self._perm_node(node, module, methods) if node is not None else (
                    [pyauth.Guard("permission_classes", "unknown")], False)
                res.guards += gs
                res.permit_all = pub
            else:
                res.guards += self._default_perms(methods)

    def _class_view(self, cls: Symbol, info: RouteInfo, methods: set, res: Resolution) -> None:
        project = self.project
        mro = _mro(project, cls)
        classes = [n[1] for n in mro if n[0] == "p"]
        res.drf = any(n[0] == "e" and (_leaf(n[1]).endswith(_DRF_ENDS) or n[1].startswith("rest_framework"))
                      for n in mro)
        self._method_decorators(classes, methods, res)
        self._dispatch_chain(mro, res)
        if pyauth.rests_on_unparsed(project, cls):
            res.guards.append(pyauth.unread_guard(cls.qualname))  # an unread base or mixin may deny
        if res.drf:
            self._drf_perms(mro, info, methods, res)
        if pyauth.doubtful_bases(project, cls):  # a mixin or base may be another class than the one read
            res.guards = pyauth.doubted(res.guards)
            if not any(g.verdict == "unknown" for g in res.guards) \
                    and pyauth.may_deny(project, cls, _AUTH_MIXINS):
                res.guards.append(pyauth.Guard(cls.qualname, "unknown", twice=True))

    def _method_decorators(self, classes: list, methods: set, res: Resolution) -> None:
        covered: set = set()
        protecting: Optional[pyauth.Guard] = None
        for c in classes:
            sites = [(d, None) for d in c.node.decorator_list]
            for st in c.node.body:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sites += [(d, st.name) for d in st.decorator_list]
            for deco, fn_name in sites:
                if not (isinstance(deco, ast.Call) and _leaf(dotted_name(deco.func) or "") == "method_decorator"
                        and deco.args):
                    continue
                name = fn_name
                if name is None:
                    kw = next((k.value for k in deco.keywords if k.arg == "name"), None)
                    name = _const_str(kw) if kw is not None else (_const_str(deco.args[1]) if len(deco.args) > 1 else None)
                gs, public, lnr = self._expr_guards(c.module, deco.args[0])
                res.public, res.login_not_required = res.public or public, res.login_not_required or lnr
                for g in gs:
                    if g.verdict != "protects":
                        res.guards.append(g)
                    elif name == "dispatch":
                        res.guards.append(g)
                    elif name:
                        covered.add(name.upper())
                        protecting = protecting or g
        if "GET" in covered:
            covered.add("HEAD")
        if protecting is not None:
            if methods and methods <= covered:
                res.guards.append(protecting)
            else:
                res.guards.append(pyauth.Guard(protecting.name, "not_guard"))

    def _dispatch_chain(self, mro: list, res: Resolution) -> None:
        project = self.project
        bypass = False
        test_func = has_perm = None
        for node in mro:
            if node[0] == "p":
                c = node[1]
                if test_func is None:
                    test_func = _own_method(project, c, "test_func")
                if has_perm is None:
                    has_perm = _own_method(project, c, "has_permission")
                m = _own_method(project, c, "dispatch")
                if m is None:
                    continue
                sure, loose, lowered, switched = guards.reading(project, m, PROFILE)
                g = guards.gate(project, pyauth.Guard(m.qualname, "protects" if sure else "unknown" if loose
                                                      else "not_guard", m, lowered=lowered and not sure,
                                                      switched=switched), PROFILE)
                if pyauth.leans(project, m):
                    g = pyauth.doubted([g])[0]
                if g.verdict != "not_guard":
                    if not bypass:
                        res.guards.append(g)
                    return
                if not _calls_super(m, "dispatch"):
                    bypass = True
                continue
            qualified = node[1]
            leaf = _leaf(qualified)
            if leaf in _AUTH_MIXINS:
                if bypass:
                    res.guards.append(pyauth.Guard(leaf, "unknown"))
                    continue
                if not qualified.startswith(_MIXIN_PKGS):
                    res.guards.append(pyauth.Guard(leaf, "unknown"))
                    return
                if leaf == "UserPassesTestMixin":
                    if test_func is None:
                        res.guards.append(pyauth.Guard(leaf, "unknown"))
                    else:
                        res.guards.append(self._pred_guard(leaf, test_func))
                    return
                if leaf == "PermissionRequiredMixin" and has_perm is not None:
                    res.guards.append(self._pred_guard(leaf, has_perm))  # an overridden has_permission decides
                    return
                res.guards.append(pyauth.Guard(leaf, "protects"))
                return
            if leaf.endswith("Mixin"):
                if pyauth.is_auth_named(leaf) and not qualified.startswith("django."):
                    res.guards.append(pyauth.Guard(leaf, "unknown"))
                continue
            if (pyauth.is_auth_named(leaf) and not qualified.startswith(("django.", "rest_framework"))
                    and "." in qualified):
                res.guards.append(pyauth.Guard(leaf, "unknown"))
            if leaf != "object":
                bypass = True  # View / APIView / an unknown base: it may define dispatch itself

    def _pred_guard(self, name: str, m: Symbol) -> pyauth.Guard:
        if not _can_deny(m.node):
            return pyauth.Guard(m.qualname, "never", m)
        if pyauth.leans(self.project, m):
            return pyauth.Guard(name, "unknown", m, twice=True)
        if guards.predicate_sound(self.project, m.module, m.node, PROFILE, m):
            return pyauth.Guard(name, "protects", m)
        return pyauth.Guard(name, "unknown", m)

    def _drf_perms(self, mro: list, info: RouteInfo, methods: set, res: Resolution) -> None:
        project = self.project
        classes = [n[1] for n in mro if n[0] == "p"]
        for c in classes:
            for override in ("get_permissions", "check_permissions"):
                if _own_method(project, c, override) is not None:
                    res.guards.append(pyauth.Guard(override, "unknown"))
                    return
        override_node = None
        if info.action_perm is not None:
            override_node = info.action_perm
        elif info.as_view is not None:
            kw = next((k.value for k in info.as_view.keywords if k.arg == "permission_classes"), None)
            if kw is not None:
                override_node = (kw, info.module or (info.cls.module if info.cls else classes[0].module))
        if override_node is not None:
            gs, pub = self._perm_node(override_node[0], override_node[1], methods)
            res.guards += gs
            res.permit_all = pub
            return
        for node in mro:
            if node[0] == "p":
                c = node[1]
                if project.unproven_binding(c, "permission_classes") \
                        or project.assigned_to_class(c, "permission_classes"):
                    res.guards.append(pyauth.Guard("permission_classes", "unknown", twice=True, lowered=True))
                    return
                for st in c.node.body:
                    if (isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "permission_classes"
                                                           for t in st.targets)) or (
                            isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
                            and st.target.id == "permission_classes" and st.value is not None):
                        gs, pub = self._perm_node(st.value, c.module, methods)
                        res.guards += gs
                        res.permit_all = pub
                        return
                continue
            leaf = _leaf(node[1])
            if leaf.endswith("Mixin") or leaf == "object":
                continue
            if leaf.endswith(_DRF_ENDS) or node[1].startswith(("rest_framework", "django.")):
                break
            res.guards.append(pyauth.Guard(leaf, "unknown"))
            return
        res.guards += self._default_perms(methods)

    # -- global guards --

    def lowered_for(self, route) -> bool:
        """A middleware that runs for the route would protect it without the gap rules."""
        return any(m.lowered and mw_effect(m, route.path) != "no" for m in self.mws)

    def globals_for(self, route, res: Resolution) -> list:
        out: list = []
        # Settings are loaded by name, never imported: any unparsed file with these may be them.
        for pf, _imports, _importers in pyauth.unread_wiring(self.project, _UNREAD_SETTINGS):
            hits = {m.group(0) for m in _UNREAD_SETTINGS.finditer(pf.text)}
            permissions = "DEFAULT_PERMISSION_CLASSES" in hits
            middleware = hits - {"DEFAULT_PERMISSION_CLASSES"}
            if res.drf:
                middleware -= {"LoginRequiredMiddleware"}  # DRF views are exempt from it
            if middleware or res.drf and permissions:
                out.append(("unknown", pf.rel + pyauth.UNREAD_SOURCE))
        for mw in self.mws:
            if mw.kind == "lrm":
                if res.login_not_required:
                    continue
                if res.unresolved_view:
                    out.append(("unknown", f"{mw.source}; the view could not be resolved"))
                elif not res.drf:
                    out.append(("protects" if mw.confident else "unknown", mw.source))
            elif mw.kind == "unknown":
                twice = pyauth.TWICE_SOURCE if mw.exempt.twice else ""
                twice += pyauth.SWITCH_SOURCE if mw.switched else ""
                out.append(("unknown", f"{mw.name} in {mw.file}:{mw.line}{twice}; not statically resolvable"))
            else:
                effect = mw_effect(mw, route.path)
                if effect == "yes":
                    out.append(("protects", mw.source))
                elif effect == "maybe":
                    out.append(("unknown", f"{mw.source}; scope or exemptions not statically resolvable"))
        return out
