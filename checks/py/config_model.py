"""Shared four-state view of Django settings, Flask config and FastAPI/Starlette apps.

A `Value` is `absent` (the name is set nowhere that can set it), `const`, `env` (read from
the environment with no default) or `unknown`. Everything the engine cannot read is `unknown`
or marks the view/app incomplete; it is never reported as absent or const.

How it works: every module is "run" once, statement by statement, over abstract values
(`_Walk`). Straight-line code is last-write-wins; a branch whose condition is not readable is
run on both sides and joined (a name the sides disagree on, or set on one side only, becomes
unknown). `if DEBUG:`-style tests assume production: the dev side is not run, unless the
condition is itself readable. Flask/ASGI apps are identified by their constructor call, so
config written from another module, a factory or a helper that receives the app is attached
to the right app; a write whose receiver cannot be linked marks every app it might affect
incomplete. Results are cached on the project.
"""
from __future__ import annotations

import ast
import datetime
import functools
import operator
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Optional

from checks.py import env as pyenv
from checks.py.callgraph import _dotted, enclosing_class, find_method
from checks.py.localpath import local_path, refuse, root_spellings
from checks.py.project import PyProject
from checks.py.rulebase import app_modules, call_sites
from core.fsutil import iter_files, iter_named_files, read_text_safe

_KEY = "_config_model_ctx"
_MUT = frozenset({"append", "insert", "remove", "extend", "update", "pop", "clear", "sort", "reverse",
                  "add", "discard", "setdefault", "popitem", "__setitem__", "__delitem__", "__iadd__"})
_LIST_CHANGES = frozenset({"append", "extend", "insert", "remove"})  # computed when straight-line
_NS_CALLS = ("globals", "locals", "vars")
_UNREADABLE_SOURCES = ("from_pyfile", "from_envvar", "from_prefixed_env", "from_json", "from_file")
# where a config source that cannot be read comes from: the deployment, not the project
_DEPLOYMENT_LOADERS = frozenset({
    "json.load", "json.loads", "yaml.safe_load", "yaml.load", "yaml.full_load", "yaml.unsafe_load", "tomllib.load",
    "tomllib.loads", "tomli.load", "tomli.loads", "toml.load", "toml.loads", "dotenv.dotenv_values",
    "dotenv.main.dotenv_values"})
_DEPLOYMENT_SOURCES = frozenset({
    "open", "io.open", "pathlib.Path", "pathlib.PurePath", "os.getenv", "os.environ.get", "os.environ.copy",
    "configparser.ConfigParser", "configparser.RawConfigParser"})
_DEPLOYMENT_METHODS = frozenset({"get", "items", "copy", "read", "read_text", "read_bytes", "keys", "values",
                                 "as_dict", "to_dict"})
_DICT_READS = frozenset({"get", "items", "keys", "values", "copy", "__contains__", "__getitem__", "__iter__", "__len__",
                         "read", "read_text", "read_bytes", "as_dict", "to_dict", "sections", "options", "has_section",
                         "has_option", "getboolean", "getint", "getfloat"})
_SAFE_CALLS = frozenset({"dict", "len", "list", "tuple", "set", "frozenset", "sorted", "str", "repr", "print", "bool",
                         "isinstance", "any", "all", "sum", "min", "max", "enumerate", "zip", "iter", "id", "type"})
_UPPER_WORD = re.compile(r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]*(?![A-Za-z0-9_])")
_SETTINGS_INJECTORS = ("split_settings.", "django_heroku.")
_CURRENT_APP = frozenset({"flask.current_app", "flask.globals.current_app"})
_FLASK_CTORS = frozenset({"flask.Flask", "flask.app.Flask", "apiflask.APIFlask"})
_ASGI_CTORS = {"fastapi.FastAPI": "fastapi", "fastapi.applications.FastAPI": "fastapi",
               "starlette.applications.Starlette": "starlette"}
_STARLETTE_POS = ("debug", "routes", "middleware", "exception_handlers", "on_startup", "on_shutdown", "lifespan")
_ENV_CLASSES = frozenset({"environ.Env", "environ.environ.Env"})
_ENV_TRUE = frozenset({"true", "on", "ok", "y", "yes", "1"})
_DEC_TRUE = frozenset({"1", "true", "t", "yes", "y", "on"})
_DEC_FALSE = frozenset({"0", "false", "f", "no", "n", "off"})
_STR_METHODS = frozenset({"lower", "upper", "strip", "lstrip", "rstrip", "split", "rsplit", "startswith",
                          "endswith", "replace", "join", "title", "removeprefix", "removesuffix"})
_GROUP = {"flask": "flask", "fastapi": "asgi", "starlette": "asgi"}
_APP_METHODS = frozenset({
    "route", "get", "post", "put", "delete", "patch", "options", "head", "trace", "websocket", "api_route",
    "add_api_route", "add_api_websocket_route", "add_route", "add_websocket_route", "include_router", "mount",
    "on_event", "exception_handler", "errorhandler", "register_error_handler", "register_blueprint", "add_url_rule",
    "before_request", "after_request", "teardown_request", "teardown_appcontext", "before_first_request",
    "context_processor", "template_filter", "template_global", "template_test", "url_defaults",
    "url_value_preprocessor", "shell_context_processor", "url_for", "url_path_for", "test_client", "test_cli_runner",
    "test_request_context", "app_context", "request_context", "run", "make_response", "open_resource", "openapi",
    "add_middleware", "middleware", "init_app", "wsgi_app", "handle_exception", "handle_user_exception",
    "add_exception_handler", "add_event_handler", "websocket_route", "host", "build_middleware_stack",
    "add_template_filter", "add_template_global", "add_template_test", "endpoint", "send_static_file",
    "iter_blueprints", "make_shell_context", "select_jinja_autoescape", "log_exception", "ensure_sync",
    "async_to_sync", "create_url_adapter", "create_jinja_environment", "create_global_jinja_loader",
    "dispatch_request", "do_teardown_appcontext", "do_teardown_request", "finalize_request",
    "full_dispatch_request", "get_send_file_max_age", "handle_http_exception", "handle_url_build_error",
    "inject_url_defaults", "make_default_options_response", "make_null_session", "open_instance_resource",
    "preprocess_request", "process_response", "raise_routing_exception", "redirect", "should_ignore_error",
    "trap_http_exception", "update_template_context", "after_this_request", "setup"})
_APP_STORES = frozenset({
    "wsgi_app", "json_encoder", "json_decoder", "json_provider_class", "session_interface", "request_class",
    "response_class", "jinja_options", "jinja_env", "url_map", "test_client_class", "static_folder", "template_folder",
    "static_url_path", "root_path", "title", "version", "description", "openapi_url", "docs_url", "redoc_url",
    "router", "state", "dependency_overrides", "exception_handlers", "extra", "openapi_schema", "cli",
    "app_ctx_globals_class", "jinja_loader", "config_class", "swagger_ui_oauth2_redirect_url"})
_APP_UNSAFE_READS = frozenset({"__dict__", "user_middleware", "middleware_stack"})
_CFG_READS = frozenset({"get", "items", "keys", "values", "copy", "get_namespace", "__contains__", "__getitem__"})
_FLASK_PROPS = {"secret_key": "SECRET_KEY", "debug": "DEBUG", "testing": "TESTING",
                "permanent_session_lifetime": "PERMANENT_SESSION_LIFETIME", "session_cookie_name": "SESSION_COOKIE_NAME"}
_ARITH = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
          ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow,
          ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
          ast.LShift: operator.lshift, ast.RShift: operator.rshift}
_CMP = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
        ast.Gt: operator.gt, ast.GtE: operator.ge}
_CALC_ERRORS = (ValueError, TypeError, ZeroDivisionError, OverflowError, RecursionError, MemoryError,
                KeyError, IndexError, AttributeError)
_COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef) + _COMPS
_SCOPE_TYPES = frozenset(_SCOPES)
_MAX_DEPTH = 4
_MAX_FUNC_NEST = 40  # functions being read for one another (helpers that call helpers)
_MAX_LEN = 10000  # longest str/list/tuple/dict/set a value may be
_MAX_NODES = 20000  # most elements (counting shared ones each time) a value may hold
_MAX_TREE_DEPTH = 30
_MAX_EV_DEPTH = 100  # nested expressions
_MAX_NEST = 60  # nested statements
_INLINE_BUDGET = 10000  # statements the calls inlined into one module or function may run
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_CHECKED = (ast.Call, ast.Subscript, ast.Attribute, ast.AugAssign)


# -- public values ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Value:
    state: str  # "absent" | "const" | "env" | "unknown"
    value: object = None
    file: str = ""
    line: int = 0
    node: Optional[ast.AST] = field(default=None, compare=False, repr=False)
    module: str = ""
    optional: bool = False  # env only: the variable may be unset (`os.getenv("X")`), not required
    # unknown only: a list, tuple or dict whose shape (positions or keys) is fully known and only some
    # element values could not be read. `full` has every element in place; an unreadable one is
    # UNREADABLE, an environment read is ENV_READ. `value` is unchanged (the readable elements only).
    full: object = field(default=None, compare=False, repr=False)
    partial: bool = False


class _Placeholder:
    """Stands for an element of a partly readable container. It is equal to nothing but itself and
    refuses truthiness, so code that meets one must handle it explicitly."""
    __slots__ = ("label",)

    def __init__(self, label: str):
        self.label = label

    def __repr__(self) -> str:
        return f"<{self.label}>"

    def __bool__(self) -> bool:
        raise TypeError(f"{self.label} placeholder has no truth value")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


UNREADABLE = _Placeholder("unreadable element")
ENV_READ = _Placeholder("environment read")


def is_placeholder(x) -> bool:
    return isinstance(x, _Placeholder)


@dataclass(frozen=True)
class EnvRef:
    """What an `env` value reads: the variable."""
    name: str


@dataclass(frozen=True)
class _Ref:
    """Marker base for the unknown values that stand for an object (app, class, function...)."""


@dataclass(frozen=True)
class _AppRef(_Ref):
    key: tuple


@dataclass(frozen=True)
class _CfgRef(_Ref):
    """`app.config` of the Flask app with this key (also through an alias or a helper's parameter)."""
    key: tuple


@dataclass(frozen=True)
class _CurrentApp(_Ref):
    """`flask.current_app`: the app of the request, which can be any of the project's apps."""


@dataclass(frozen=True)
class _CurrentCfg(_Ref):
    """`flask.current_app.config`, also through a name or a helper's parameter."""


@dataclass(frozen=True)
class _WrapRef(_Ref):
    """What an ASGI middleware class returns when it is called on an app or on another wrapper."""
    key: tuple


@dataclass(frozen=True)
class _ObjRef(_Ref):
    qualified: str
    scheme: Optional[tuple] = None  # environ.Env: (open, ((name, has_default, default), ...))


@dataclass(frozen=True)
class _ClassRef(_Ref):
    module: str
    name: str
    node: ast.AST = field(compare=False, repr=False)


@dataclass(frozen=True)
class _InstRef(_Ref):
    cls: _ClassRef


@dataclass(frozen=True)
class _FuncRef(_Ref):
    module: str
    name: str
    node: ast.AST = field(compare=False, repr=False)


@dataclass(frozen=True)
class _ParamRef(_Ref):
    name: str


def truthy(v: Value) -> Optional[bool]:
    """Python truthiness of a const value, else None. A string is truthy unless empty; the
    django-environ/decouple boolean casts have already parsed their text into a real bool."""
    return bool(v.value) if v.state == "const" else None


def _same(a: Value, b: Value) -> bool:
    return (a.state == b.state and a.optional == b.optional and a.partial == b.partial
            and _eq(a.value, b.value) and (not a.partial or _eq(a.full, b.full)))


def _eq(x, y) -> bool:
    if isinstance(x, (list, tuple)) and isinstance(y, (list, tuple)):
        return type(x) is type(y) and len(x) == len(y) and all(_eq(p, q) for p, q in zip(x, y))
    if isinstance(x, dict) and isinstance(y, dict):
        return x.keys() == y.keys() and all(_eq(x[k], y[k]) for k in x)
    if isinstance(x, _Placeholder) or isinstance(y, _Placeholder):
        return x is y
    try:
        return type(x) is type(y) and bool(x == y)
    except Exception:
        return False


def _too_big(x) -> bool:
    """True when a value is longer, wider or deeper than the caps (shared parts count each time)."""
    stack = [(x, 0)]
    n = 0
    while stack:
        v, d = stack.pop()
        n += 1
        if n > _MAX_NODES or d > _MAX_TREE_DEPTH:
            return True
        if isinstance(v, (str, bytes)):
            if len(v) > _MAX_LEN:
                return True
        elif isinstance(v, (list, tuple, set, frozenset)):
            if len(v) > _MAX_LEN:
                return True
            stack.extend((e, d + 1) for e in v)
        elif isinstance(v, dict):
            if len(v) > _MAX_LEN:
                return True
            for k, e in v.items():
                stack.append((k, d + 1))
                stack.append((e, d + 1))
    return False


def _has_placeholder(x) -> bool:
    if isinstance(x, (list, tuple)):
        return any(_has_placeholder(e) for e in x)
    if isinstance(x, dict):
        return any(_has_placeholder(e) for e in x.values())
    return is_placeholder(x)


def _has_unreadable(x) -> bool:
    if isinstance(x, (list, tuple)):
        return any(_has_unreadable(e) for e in x)
    if isinstance(x, dict):
        return any(_has_unreadable(e) for e in x.values())
    return x is UNREADABLE


def _soften(v: Value) -> Value:
    """Not certain any more, but the readable value stays in `value`."""
    return replace(v, state="unknown", optional=False) if v.state == "const" else _unk(v)


def _unk(v: Value) -> Value:
    return Value("unknown", None, v.file, v.line, v.node, v.module)


def _agree(values: list) -> Optional[Value]:
    first = values[0]
    return first if all(_same(first, v) for v in values[1:]) else _unk(first)


def _join_vals(dicts: list) -> dict:
    out: dict = {}
    for k in {k for d in dicts for k in d}:
        vs = [d.get(k) for d in dicts]
        present = [v for v in vs if v is not None]
        out[k] = present[0] if len(present) == len(vs) and _agree(present) is present[0] else _unk(present[0])
    return out


# -- project context ----------------------------------------------------------------------------


class _Mod:
    def __init__(self, module, ctx=None):
        self.ctx = ctx
        self.name = module.name
        self.module = module
        self.file = module.pf.rel.replace("\\", "/")
        self.tree = module.pf.tree
        self.done = False
        self.final: dict = {}
        self.hist: dict = {}
        self.incomplete = False
        self.tainted: set = set()
        self.dyn_fn = False
        self.funcs: list = []
        self.classes: list = []
        self.parent: dict = {}  # id(scope node) -> enclosing scope node
        self.node_scope: Optional[dict] = None  # id(node) -> scope it runs in

    def guard(self, name: str, v: Value) -> Value:
        written = self.ctx.module_taint(self.name) if self.ctx is not None else None
        if written and (name in written or "*" in written):
            return _unk(v)  # `module.NAME = ...` somewhere in the project
        if isinstance(v.value, _Ref):
            return v
        if self.dyn_fn or name in self.tainted or (
                self.ctx is not None and id(v.value) in self.ctx.mutated and isinstance(v.value, (list, dict, set))):
            return _unk(v)
        return v

    def val(self, name: str) -> Optional[Value]:
        v = self.final.get(name)
        return None if v is None else self.guard(name, v)

    def exported(self) -> dict:
        allv = self.final.get("__all__")
        names = None
        if allv is not None and allv.state == "const" and isinstance(allv.value, (list, tuple)) \
                and all(isinstance(x, str) for x in allv.value):
            names = set(allv.value)
        return {k: self.guard(k, v) for k, v in self.final.items()
                if (k in names if names is not None else not k.startswith("_"))}


class _App:
    def __init__(self, key: tuple, kind: str, mod: str, file: str, line: int):
        self.key, self.kind, self.mod, self.file, self.line = key, kind, mod, file, line
        self.name = ""
        self.vals: dict = {}
        self.complete = True
        self.ext: set = set()
        self.kwargs: dict = {}
        self.mws: list = []
        self.ctor_done = False
        self.cls: Optional[_ClassRef] = None  # the project class it was built from

    def snap(self) -> tuple:
        return (dict(self.vals), self.complete, frozenset(self.ext), tuple(self.mws), dict(self.kwargs))

    def restore(self, s: tuple) -> None:
        self.vals, self.complete, self.ext, self.mws, self.kwargs = dict(s[0]), s[1], set(s[2]), list(s[3]), dict(s[4])


def _join_snaps(snaps: list) -> tuple:
    if len(snaps) == 1:
        return snaps[0]
    exts = [s[2] for s in snaps]
    mws: list = []
    seen: set = set()
    for s in snaps:
        for m in s[3]:
            k = (m.qualified, m.file, m.line)
            if k not in seen:
                seen.add(k)
                mws.append(m)
    same_mws = all(tuple((m.qualified, m.file, m.line) for m in s[3]) == tuple(
        (m.qualified, m.file, m.line) for m in snaps[0][3]) for s in snaps)
    complete = all(s[1] for s in snaps) and all(e == exts[0] for e in exts) and same_mws
    return (_join_vals([s[0] for s in snaps]), complete, frozenset.intersection(*exts), tuple(mws),
            _join_vals([s[4] for s in snaps]))


class _FuncInfo:
    def __init__(self):
        self.param_writes: list = []
        self.self_store: dict = {}
        self.done = False
        self.hist: dict = {}
        self.returns: list = []
        self.param_events = False


class _Ctx:
    def __init__(self, project: PyProject):
        self.project = project
        self.mods: dict = {}
        self.apps: dict = {}
        self.funcs: dict = {}
        self.func_nest = 0
        self.classes: dict = {}
        self.kinds: dict = {}
        self.qcache: dict = {}
        self.mutated: set = set()  # ids of container values changed in place
        self.unresolved: set = set()  # app kinds some unlinkable write might affect
        self.sources: list = []  # (file, line, reader) of config readers that cannot be read
        self.error: Optional[BaseException] = None  # a failure is never cached as success
        self.in_class: set = set()
        self._taint_mod: dict = {}
        self._ridx: Optional[tuple] = None
        self._envw: Optional[tuple] = None
        self._parent_maps: dict = {}
        self._taint_cls: dict = {}
        self.attr_assign: dict = {}  # (id(class), attr) -> payloads assigned to self.attr
        self.unlinked: list = []  # (group, key or '*', Value or None, file) writes no app could be linked to
        self.self_writes: list = []  # (id(class) or None, group) of unlinked `self.config...` writes
        self._all_done = False

    # -- modules --

    def module(self, name: str) -> Optional[_Mod]:
        m = self.project.module(name)
        if m is None:
            return None
        mi = self.mods.get(m.name)
        if mi is None:
            mi = self.mods[m.name] = _Mod(m, self)
            self._prescan(mi)
            w = _Walk(self, mi, "module")
            w.block(mi.tree.body)
            mi.final, mi.hist, mi.incomplete, mi.done = w.vals, w.hist, mi.incomplete or w.incomplete, True
        return mi

    def _prescan(self, mi: _Mod) -> None:
        """One pass per module: functions and classes, enclosing scopes, names that functions may
        rebind or mutate, and dynamic namespace writes inside functions."""
        probe = _Ev(self, mi, lambda n: None)
        parent = mi.parent = {id(mi.tree): None}
        stack = [(mi.tree, False, mi.tree)]
        while stack:
            n, inf, scope = stack.pop()
            t = type(n)
            if t is ast.Global:
                mi.tainted.update(n.names)
            elif t in _FUNCS:
                mi.funcs.append(n)
            elif t is ast.ClassDef:
                mi.classes.append(n)
            if inf and t in _CHECKED:
                root = _mut_root(n)
                if root:
                    mi.tainted.add(root)
                if t is not ast.AugAssign and probe.dyn(n, fn_level=True):
                    mi.dyn_fn = mi.incomplete = True
            if t in _SCOPE_TYPES:
                parent[id(n)] = scope
                if t is ast.ClassDef:
                    outer = n.decorator_list + n.bases + [k.value for k in n.keywords]
                    inner_kids, inner = n.body, inf
                elif t is ast.Lambda:
                    outer, inner_kids, inner = [n.args], [n.body], True
                elif t in _FUNCS:
                    outer = n.decorator_list + [n.args] + ([n.returns] if n.returns is not None else [])
                    inner_kids, inner = n.body, True
                else:
                    outer, inner_kids, inner = [], list(ast.iter_child_nodes(n)), inf
                for c in outer:
                    stack.append((c, inf, scope))
                for c in inner_kids:
                    stack.append((c, inner, n))
            else:
                for c in ast.iter_child_nodes(n):
                    stack.append((c, inf, scope))

    def mod_static(self, mi: _Mod, name: str) -> Value:
        hs = mi.hist.get(name) if mi.done else None
        if not hs:
            return Value("unknown", None, mi.file, 0, None, mi.name)
        return mi.guard(name, _agree(hs))

    # -- scopes --

    def _scopes(self, mi: _Mod) -> None:
        """id(node) -> the scope it runs in (built once, only when a node is read directly)."""
        if mi.node_scope is not None:
            return
        node_scope: dict = {id(mi.tree): mi.tree}
        stack = [(mi.tree, mi.tree)]
        while stack:
            n, sc = stack.pop()
            is_scope = type(n) in _SCOPE_TYPES
            for fname, val in ast.iter_fields(n):
                kids = val if isinstance(val, list) else [val]
                for k in kids:
                    if not isinstance(k, ast.AST):
                        continue
                    inner = is_scope and (isinstance(n, _COMPS) or fname == "body")
                    ksc = n if inner else sc
                    node_scope[id(k)] = ksc
                    stack.append((k, k if type(k) in _SCOPE_TYPES else ksc))
        mi.node_scope = node_scope

    def scope_of(self, mi: _Mod, node) -> ast.AST:
        self._scopes(mi)
        return mi.node_scope.get(id(node), mi.tree)

    def static_value(self, mi: _Mod, scope: ast.AST, name: str) -> Value:
        """`name` as seen from `scope`: every binding in the nearest scope that binds it must
        agree, else unknown. Never absent."""
        first = True
        while scope is not None:
            if isinstance(scope, _COMPS):
                if any(isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, ast.Store)
                       for g in scope.generators for x in ast.walk(g.target)):
                    return Value("unknown", None, mi.file, 0, None, mi.name)
            elif isinstance(scope, ast.Lambda):
                a = scope.args
                if name in {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs} | {
                        p.arg for p in (a.vararg, a.kwarg) if p is not None}:
                    return Value("unknown", None, mi.file, 0, None, mi.name)
            elif isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                hs = self.func_info(_FuncRef(mi.name, scope.name, scope)).hist.get(name)
                if hs:
                    return _agree(hs)
            elif isinstance(scope, ast.ClassDef):
                if first:
                    hs = self.class_info(mi.name, scope).hist.get(name)
                    if hs:
                        return _agree(hs)
            else:
                return self.mod_static(mi, name)
            scope = mi.parent.get(id(scope))
            first = False
        return Value("unknown", None, mi.file, 0, None, mi.name)

    def binds(self, mi: _Mod, scope: ast.AST, name: str) -> bool:
        """Does the code bind `name` in `scope` or an enclosing scope?"""
        first = True
        while scope is not None:
            if isinstance(scope, _COMPS):
                if any(isinstance(x, ast.Name) and x.id == name and isinstance(x.ctx, ast.Store)
                       for g in scope.generators for x in ast.walk(g.target)):
                    return True
            elif isinstance(scope, ast.Lambda):
                a = scope.args
                if name in {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs} | {
                        p.arg for p in (a.vararg, a.kwarg) if p is not None}:
                    return True
            elif isinstance(scope, _FUNCS):
                if name in self.func_info(_FuncRef(mi.name, scope.name, scope)).hist:
                    return True
            elif isinstance(scope, ast.ClassDef):
                if first and name in self.class_info(mi.name, scope).hist:
                    return True
            else:
                return name in mi.hist
            scope = mi.parent.get(id(scope))
            first = False
        return False

    # -- functions and classes --

    def _outer_for(self, mi: _Mod, node: ast.AST) -> Callable:
        parent = mi.parent.get(id(node))
        return lambda name: self.static_value(mi, parent, name)

    def func_info(self, fref: _FuncRef) -> _FuncInfo:
        node = fref.node
        info = self.funcs.get(id(node))
        if info is not None:
            return info
        if self.func_nest >= _MAX_FUNC_NEST:
            # Too deep to read: it may write anything. Not cached, so a shallower reader can.
            info = _FuncInfo()
            info.param_events, info.param_writes = True, [("*", None)]
            return info
        info = self.funcs[id(node)] = _FuncInfo()
        mi = self.module(fref.module)
        if mi is None:
            info.done = True
            return info
        self.func_nest += 1
        try:
            return self._read_func(info, mi, node, fref)
        finally:
            self.func_nest -= 1

    def _read_func(self, info: _FuncInfo, mi, node, fref: _FuncRef) -> _FuncInfo:
        w = _Walk(self, mi, "function", standalone=True)
        w.func_node = node
        w.outer = self._outer_for(mi, node)
        owner = mi.parent.get(id(node))
        if isinstance(owner, ast.ClassDef):
            k = self.class_kind(mi.name, owner)
            w.cls_group = _GROUP.get(k)
            w.cls_node = owner
            args = node.args.posonlyargs + node.args.args
            w.self_name = args[0].arg if args else None
            if node.name == "__init__":
                w.self_store = {}
        w.bind_params(node, None, None)
        w.block(node.body)
        info.hist, info.returns, info.param_events, info.done = w.hist, w.returns, w.param_events, True
        info.param_writes = w.param_writes
        info.self_store = w.self_store or {}
        return info

    def inline(self, fref: _FuncRef, call: ast.Call, caller: "_Walk", self_value: Optional[Value] = None,
               cls_node: Optional[ast.ClassDef] = None) -> Optional["_Walk"]:
        node = fref.node
        if id(node) in caller.stack:
            return None  # recursion: the outer run already covers it
        if caller.depth >= _MAX_DEPTH or caller.budget[0] <= 0:
            self.skipped_call(fref, caller)
            return None
        mi = self.module(fref.module)
        if mi is None:
            return None
        w = _Walk(self, mi, "function", inline=True)
        w.budget = caller.budget
        w.func_node = node
        w.depth, w.stack = caller.depth + 1, caller.stack | {id(node)}
        w.outer = caller.mod_lookup if caller.mi is mi else (lambda n: self.mod_static(mi, n))
        if cls_node is not None:
            args = node.args.posonlyargs + node.args.args
            w.cls_node, w.self_name = cls_node, args[0].arg if args else None
        w.bind_params(node, call, caller, self_value)
        w.block(node.body)
        return w

    def skipped_call(self, fref: _FuncRef, caller: "_Walk") -> None:
        """A call that was not run (too deep, or its entry point used up its budget): the apps it
        could reach are the ones its module defines or holds in a module name."""
        mi = self.module(fref.module)
        for a in self.apps.values():
            if a.mod == fref.module:
                a.complete = False
        vals = list(mi.final.values()) if mi is not None and mi.done else []
        if caller.mi is mi:
            vals += list(caller.vals.values())
        for v in vals:
            if isinstance(v.value, (_AppRef, _CfgRef)):
                self.apps[v.value.key].complete = False

    def class_info(self, module: str, node: ast.ClassDef, outer: Optional[Callable] = None) -> "_ClassInfo":
        hit = self.classes.get(id(node))
        if hit is not None and hit.done:
            return hit
        info = _ClassInfo()
        mi = self.module(module)
        if mi is None or id(node) in self.in_class or len(self.in_class) >= _MAX_NEST:
            info.complete, info.done = False, mi is None  # a cycle of bases is not cached
            return info
        self.in_class.add(id(node))
        try:
            return self._class_info(module, node, outer, info, mi)
        finally:
            self.in_class.discard(id(node))

    def _class_info(self, module, node, outer, info, mi) -> "_ClassInfo":
        w = _Walk(self, mi, "class")
        w.outer = outer or (lambda n: self.mod_static(mi, n))
        w.block(node.body)
        info.hist = w.hist
        own = {k: v for k, v in w.vals.items() if k.isupper()}
        if node.keywords or any(
                not self.project.qualify(module, _dotted(d.func if isinstance(d, ast.Call) else d)).startswith(
                    "dataclasses.") for d in node.decorator_list):
            # a metaclass or decorator may rewrite the attributes
            info.complete = False
            own = {k: _soften(v) for k, v in own.items()}
        merged: dict = {}
        external = False
        for b in reversed(node.bases):
            d = _dotted(b)
            sym = self.project.resolve(module, d) if d else None
            if sym is not None and sym.kind == "class" and sym.node is not node:
                sub = self.class_info(sym.module, sym.node)
                merged.update(sub.attrs)
                info.complete = info.complete and sub.complete
            elif d and self.project.qualify(module, d) in ("object", "builtins.object"):
                continue
            else:
                info.complete = False
                external = True
        if external:
            # a base from outside the project (pydantic BaseSettings...) may set or read its names
            # from the environment or from itself
            merged = {k: _soften(v) for k, v in merged.items()}
            own = {k: _soften(v) for k, v in own.items()}
        merged.update(own)
        if any(isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == "__getattr__"
               for s in node.body):
            info.complete = False
        info.attrs, info.done = merged, mi.done
        if w.incomplete:
            info.complete = False
        if mi.done:
            self.classes[id(node)] = info
        return info

    def app_kind(self, q: str) -> Optional[str]:
        if q in _FLASK_CTORS:
            return "flask"
        return _ASGI_CTORS.get(q)

    def class_kind(self, module: str, node: ast.ClassDef, seen: Optional[set] = None) -> Optional[str]:
        hit = self.kinds.get(id(node), 0)
        if hit != 0:
            return hit
        seen = seen if seen is not None else set()
        if id(node) in seen or len(seen) >= _MAX_NEST:
            return None
        seen.add(id(node))
        kind = None
        for b in node.bases:
            d = _dotted(b)
            if not d:
                continue
            kind = self.app_kind(self.project.qualify(module, d))
            if kind is None:
                sym = self.project.resolve(module, d)
                if sym is not None and sym.kind == "class" and isinstance(sym.node, ast.ClassDef):
                    kind = self.class_kind(sym.module, sym.node, seen)
            if kind:
                break
        self.kinds[id(node)] = kind
        return kind

    # -- apps --

    def new_app(self, kind: str, call: ast.Call, mi: _Mod) -> _App:
        key = (mi.name, call.lineno, call.col_offset)
        app = self.apps.get(key)
        if app is None:
            app = self.apps[key] = _App(key, kind, mi.name, mi.file, call.lineno)
        return app

    def snap(self) -> dict:
        return {k: a.snap() for k, a in self.apps.items()}

    def restore(self, snaps: dict) -> None:
        for k, s in snaps.items():
            self.apps[k].restore(s)

    def join_snaps(self, outs: list) -> dict:
        res: dict = {}
        for k in {k for o in outs for k in o}:
            res[k] = _join_snaps([o[k] for o in outs if k in o])
        return res

    def ensure_all(self) -> None:
        if self._all_done:
            return
        self._all_done = True
        project = self.project
        if not any(t in m.pf.text for m in project.modules.values() for t in ("Flask", "FastAPI", "Starlette")):
            return
        mods = [self.module(m.name) for m in app_modules(project)]
        for mi in [m for m in mods if m is not None]:
            for fn in sorted(mi.funcs, key=lambda f: f.name != "__init__"):
                self.func_info(_FuncRef(mi.name, fn.name, fn))
            for cn in mi.classes:
                self.class_info(mi.name, cn)


    def env_writes(self) -> tuple:
        """(key -> ids of the statements writing it, whether some write has an unreadable key):
        `os.environ[k] = v`, `.setdefault/.update/.pop/.clear`, `os.putenv`, `del os.environ[k]`
        of the non-test code, and what a project function that is handed the environment (or an
        alias of it) does with it. Handing it to a library call, or reading it, is not a write."""
        if self._envw is None:
            keys: dict = {}
            wild = False
            for m in app_modules(self.project):
                if any(t in m.pf.text for t in ("environ", "putenv", "ENVIRON", "read_env")):
                    k, w = self._scan_environ(m)
                    wild = wild or w
                    for name, ids in k.items():
                        keys.setdefault(name, []).extend(ids)
            self._envw = (keys, wild)
        return self._envw

    def _parents(self, m) -> dict:
        hit = self._parent_maps.get(m.name)
        if hit is None:
            hit = self._parent_maps[m.name] = {id(c): n for n in ast.walk(m.pf.tree) for c in ast.iter_child_nodes(n)}
        return hit

    def _scan_environ(self, m) -> tuple:
        probe = _Ev(self, _Mod(m, None), lambda n: None)
        aliases: set = set()

        def base_env(e) -> bool:  # django-environ's `Env.ENVIRON` is `os.environ`
            return probe.is_environ(e) or (isinstance(e, ast.Attribute) and e.attr == "ENVIRON")

        for _ in range(3):  # `e = os.environ; f = e`
            for n in ast.walk(m.pf.tree):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and (
                        base_env(n.value) or (isinstance(n.value, ast.Name) and n.value.id in aliases)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if isinstance(t, ast.Name):
                            aliases.add(t.id)

        def is_env(e) -> bool:
            return base_env(e) or (isinstance(e, ast.Name) and e.id in aliases)

        keys: dict = {}
        wild = False
        parents = self._parents(m)
        for n in ast.walk(m.pf.tree):
            if isinstance(n, ast.Call) and probe.qual(n.func) in ("os.putenv", "os.unsetenv"):
                k = _str_const(n.args[0]) if n.args else None
                if k is None:
                    wild = True
                else:
                    keys.setdefault(k, []).append(id(n))
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "read_env":
                for kw in n.keywords:  # `Env.read_env(path, KEY=value)` sets the overrides
                    if kw.arg is None:
                        wild = True
                    elif kw.arg not in ("env_file", "overwrite", "parse_comments", "encoding"):
                        keys.setdefault(kw.arg, []).append(id(n))
            elif isinstance(n, (ast.Name, ast.Attribute)) and is_env(n) and isinstance(getattr(n, "ctx", ast.Load()), ast.Load):
                ks, w = self._environ_use(n, m, parents, is_env, probe, 0)
                wild = wild or w
                for k, i in ks:
                    keys.setdefault(k, []).append(i)
            elif isinstance(n, (ast.Name, ast.Attribute)) and is_env(n) and (
                    isinstance(n, ast.Attribute) or probe.is_environ(n)):
                wild = True  # the environment itself is rebound
        return keys, wild

    def _environ_use(self, n, m, parents: dict, is_env, probe, depth: int) -> tuple:
        """How the environment (the node `n`) is used: ([(key, id of the writing statement)], wild)."""
        p = parents.get(id(n))
        if isinstance(p, ast.Attribute) and p.value is n:
            gp = parents.get(id(p))
            call = gp if isinstance(gp, ast.Call) and gp.func is p else None
            if call is None:
                return [], True
            if p.attr in ("get", "items", "keys", "values", "copy", "__contains__", "__getitem__", "__iter__", "__len__"):
                return [], False
            if p.attr in ("setdefault", "pop", "__setitem__", "__delitem__"):
                k = _str_const(call.args[0]) if call.args else None
                return ([(k, id(call))], False) if k is not None else ([], True)
            if p.attr == "update":
                ks = _literal_keys(call)
                return ([(k, id(call)) for k in ks], False) if ks is not None else ([], True)
            return [], True
        if isinstance(p, ast.Subscript) and p.value is n:
            if isinstance(p.ctx, ast.Load):
                return [], False
            k = _str_const(p.slice)
            st = p
            while not isinstance(st, ast.stmt) and id(st) in parents:
                st = parents[id(st)]
            return ([(k, id(st))], False) if k is not None else ([], True)
        if isinstance(p, ast.Dict) and any(k is None and v is n for k, v in zip(p.keys, p.values)):
            return [], False  # `{**os.environ, ...}` copies it
        if isinstance(p, ast.Starred):
            p = parents.get(id(p))
            if isinstance(p, (ast.List, ast.Tuple, ast.Set)):
                return [], False  # `[*os.environ]` copies it
        if isinstance(p, ast.keyword):
            p = parents.get(id(p))
        if isinstance(p, ast.Call) and p.func is not n:
            return self._environ_callee(p, n, m, probe, depth)
        if isinstance(p, (ast.Compare, ast.Expr, ast.For, ast.comprehension, ast.Assert)) or (
                isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)) or (
                isinstance(p, (ast.If, ast.While)) and p.test is n):
            return [], False
        if isinstance(p, (ast.Assign, ast.AnnAssign)) and p.value is n:
            return ([], False) if all(isinstance(t, ast.Name) for t in (
                p.targets if isinstance(p, ast.Assign) else [p.target])) else ([], True)
        return [], True

    def _environ_callee(self, call: ast.Call, arg, m, probe, depth: int) -> tuple:
        d = _dotted(call.func)
        root = d.split(".", 1)[0] if d else ""
        project = self.project
        if not d:
            return [], True
        sym = project.resolve(m.name, d)
        if sym is not None and sym.kind in ("function", "method") and depth < 3 \
                and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self._environ_param(sym, call, arg, depth)
        if sym is not None:
            return [], True  # a project class or something else that is not followed
        bound = project.binding(m.name, root)
        if bound is not None and project.module_for_import(m.name, bound.split(".")[0]) is None \
                and project.module(bound.rsplit(".", 1)[0]) is None:
            return [], False  # a library function, class or method
        if bound is None and d in ("dict", "print", "list", "sorted", "len", "str", "repr", "isinstance",
                                   "set", "tuple", "bool", "iter", "next", "enumerate", "max", "min"):
            return [], False
        return [], True

    def _environ_param(self, sym, call: ast.Call, arg, depth: int) -> tuple:
        """What a project function does with the environment it is passed."""
        fn = sym.node
        a = fn.args
        pos = a.posonlyargs + a.args
        name = None
        for i, x in enumerate(call.args):
            if x is arg or (isinstance(x, ast.Starred) and x.value is arg):
                name = pos[i].arg if i < len(pos) and not isinstance(x, ast.Starred) else None
        for k in call.keywords:
            if k.value is arg:
                name = k.arg
        if name is None:
            return [], True
        mod = self.project.module(sym.module)
        if mod is None:
            return [], True
        inner = _Ev(self, _Mod(mod, None), lambda n: None)
        names = {name}
        for n in ast.walk(fn):  # `x = env`
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id in names:
                names.update(t.id for t in n.targets if isinstance(t, ast.Name))
        parents = self._parents(mod)
        is_env = lambda e: isinstance(e, ast.Name) and e.id in names  # noqa: E731
        keys: list = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and n.id in names and isinstance(n.ctx, ast.Load):
                ks, w = self._environ_use(n, mod, parents, is_env, inner, depth + 1)
                if w:
                    return [], True
                keys.extend(ks)
        return keys, False

    def ref_index(self) -> tuple:
        """(per module: Name loads, Attribute loads and import aliases by identifier; identifier ->
        modules that mention it). One pass over the project, used to find the uses of a target."""
        if self._ridx is None:
            idx: dict = {}
            by_ident: dict = {}
            dyn: list = []
            for m in app_modules(self.project):
                names: dict = {}
                attrs: dict = {}
                imports: dict = {}
                dyn_nodes: list = []
                for n in ast.walk(m.pf.tree):
                    t = type(n)
                    if t is ast.Name:
                        if isinstance(n.ctx, ast.Load):
                            names.setdefault(n.id, []).append(n)
                    elif t is ast.Attribute:
                        if isinstance(n.ctx, ast.Load):
                            attrs.setdefault(n.attr, []).append(n)
                    elif t is ast.Import or t is ast.ImportFrom:
                        for a in n.names:
                            if a.asname:
                                imports.setdefault(a.name.split(".")[-1], set()).add(a.asname)
                    elif (t is ast.Call and _dotted(n.func).rsplit(".", 1)[-1] in ("import_module", "__import__")) or (
                            t is ast.Subscript and _dotted(n.value).endswith("modules")):
                        dyn_nodes.append(n)  # a module reached by a name given as a string
                idx[m.name] = (names, attrs, imports, dyn_nodes)
                for k in list(names) + list(attrs) + list(imports):
                    by_ident.setdefault(k, []).append(m)
                if dyn_nodes:
                    dyn.append(m)
            self._ridx = (idx, by_ident, dyn)
        return self._ridx

    def module_taint(self, name: str) -> set:
        """Names of module `name` that the project may change from outside it (a use of the module
        that is not a known-safe one taints what that use could write; `*` is every name)."""
        hit = self._taint_mod.get(name)
        if hit is None:
            hit = self._taint_mod[name] = _UseScan(self, "module", name).run()
        return hit

    def inst_attrs(self, cref: _ClassRef) -> tuple:
        """What an instance of a project class has beyond the class: (names its `__init__` sets with
        a value that is certain, names some other method may set or `*`). Read for `from_object(inst)`."""
        chain: list = []
        todo = [(cref.module, cref.node)]
        while todo and len(chain) < _MAX_NEST:
            mod, node = todo.pop(0)
            if any(n is node for _m, n in chain):
                continue
            chain.append((mod, node))
            for b in node.bases:
                d = _dotted(b)
                sym = self.project.resolve(mod, d) if d else None
                if sym is not None and sym.kind == "class" and isinstance(sym.node, ast.ClassDef):
                    todo.append((sym.module, sym.node))
        init = next(((m, n, f) for m, n in chain for f in n.body
                     if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == "__init__"), None)
        taint: set = set()
        for mod, node in chain:
            for f in node.body:
                if not isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) or (init is not None and f is init[2]):
                    continue
                first = (f.args.posonlyargs + f.args.args)[:1]
                if not first:
                    continue
                me = first[0].arg
                for n in ast.walk(f):
                    if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) \
                            and isinstance(n.value, ast.Name) and n.value.id == me:
                        taint.add(n.attr)
                    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "setattr" \
                            and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id == me:
                        taint.add(_str_const(n.args[1]) or "*" if len(n.args) > 1 else "*")
        certain: dict = {}
        if init is not None:
            info = self.func_info(_FuncRef(init[0], "__init__", init[2]))
            certain = {k: v for k, v in info.self_store.items() if k not in taint}
            for n in ast.walk(init[2]):  # setattr(self, name, ...) in __init__
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "setattr":
                    taint.add(_str_const(n.args[1]) or "*" if len(n.args) > 1 else "*")
        return certain, taint

    def class_taint(self, module: str, node: ast.ClassDef, seen: Optional[set] = None) -> set:
        """Likewise for a class and its project bases."""
        seen = seen if seen is not None else set()
        if id(node) in seen:
            return set()
        if len(seen) >= _MAX_NEST:
            return {"*"}  # a chain of bases too long to follow
        seen.add(id(node))
        own = self._taint_cls.get(id(node))
        if own is None:
            own = self._taint_cls[id(node)] = _UseScan(self, "class", module, node).run()
        out = set(own)
        for b in node.bases:
            d = _dotted(b)
            sym = self.project.resolve(module, d) if d else None
            if sym is not None and sym.kind == "class" and isinstance(sym.node, ast.ClassDef):
                out |= self.class_taint(sym.module, sym.node, seen)
        return out

    def is_library_call(self, modname: str, f, shadowed=lambda name: False) -> bool:
        """Does a callee name an import from outside the project?"""
        d = _dotted(f)
        if not d or shadowed(d.split(".", 1)[0]) or self.project.resolve(modname, d) is not None:
            return False
        bound = self.project.binding(modname, d.split(".", 1)[0])
        return bound is not None and self.project.module_for_import(modname, bound.split(".")[0]) is None \
            and self.project.module(bound.rsplit(".", 1)[0]) is None

    def effective(self, group: str, apps: list) -> dict:
        """Each app's config values (Flask) or constructor arguments (ASGI) once opaque sources and
        writes that no app could be linked to are taken into account."""
        soften = _soften
        out = {a.key: dict(a.vals if group == "flask" else a.kwargs) for a in apps}
        for g, key, val, file in self.unlinked:
            if g != group or pyenv.is_test_file(file):
                continue
            if key == "*":
                for a in apps:
                    out[a.key] = {k: soften(v) for k, v in out[a.key].items()}
                continue
            if val is not None and val.state == "const" and apps and all(
                    out[a.key].get(key) is not None and out[a.key][key].state == "const"
                    and _same(out[a.key][key], val) for a in apps):
                continue  # every app already holds exactly what the write stores
            for a in apps:
                cur = out[a.key].get(key)
                out[a.key][key] = soften(cur) if cur is not None else Value(
                    "unknown", val.value if val is not None and val.state == "const" else None, "", 0, None, "")
        return out

    def finish(self) -> None:
        """After every function has run: a `self.config[...]` write in a class that holds an app
        may be that app's."""
        self.ensure_all()
        for cid, group in self.self_writes:
            for (c, _attr), payloads in self.attr_assign.items():
                for p in payloads:
                    if c == cid and isinstance(p, _AppRef) and group in ("any", _GROUP[self.apps[p.key].kind]):
                        self.unresolved.add(_GROUP[self.apps[p.key].kind])


class _ClassInfo:
    def __init__(self):
        self.done = False
        self.hist: dict = {}
        self.attrs: dict = {}
        self.complete = True


_BENIGN_REF_CALLS = frozenset({"isinstance", "issubclass", "print", "repr", "str", "id", "hasattr", "getattr",
                               "callable", "len", "bool", "hash"})


class _UseScan:
    """Every use, anywhere in the project, of a config class or config module. A known-safe use
    (read an attribute, inherit, pass it to `from_object`, import it, build an instance, keep it
    in a dict or list that is only indexed, hand it to a library) taints nothing. A store of an
    attribute taints that name. Any other use taints every name (`*`)."""

    def __init__(self, ctx: _Ctx, kind: str, mod: str, node: Optional[ast.ClassDef] = None):
        self.ctx, self.kind, self.mod, self.node = ctx, kind, mod, node
        self.project = ctx.project
        self.name = node.name if kind == "class" else mod.rsplit(".", 1)[-1]
        self.taint: set = set()
        self._res: dict = {}
        self.exports: dict = {}  # module -> module-level names that hold the target or an instance

    def run(self) -> set:
        idx, by_ident, dyn = self.ctx.ref_index()
        mods = {m.name: m for m in by_ident.get(self.name, [])}
        if self.kind == "module":
            mods.update((m.name, m) for m in dyn)
        for m in mods.values():
            self.scan(m, idx[m.name])
            if "*" in self.taint:
                break
        for owner, names in list(self.exports.items()):  # `from cfg import inst` in another module
            for m in app_modules(self.project):
                if m.name == owner or "*" in self.taint:
                    continue
                names_ix, attrs_ix, imports_ix, _dyn = idx[m.name]
                local = {i for n in names for i in {n} | imports_ix.get(n, set())
                         if self.project.binding(m.name, i) == f"{owner}.{n}"}
                via_module = [a for n in names for a in attrs_ix.get(n, ()) if self._attr_of_module(m, a, owner)]
                if local or via_module:
                    self.scan(m, idx[m.name], local, via_module)
        home = self.project.module(self.mod) if self.kind == "class" else None
        if home is not None and "*" not in self.taint:
            self.class_methods(home, self.ctx._parents(home))
        return self.taint

    def is_target(self, m, d: str) -> bool:
        key = (m.name, d)
        hit = self._res.get(key)
        if hit is None:
            if self.kind == "class":
                sym = self.project.resolve(m.name, d)
                hit = sym is not None and sym.kind == "class" and sym.node is self.node
            else:
                first, _, rest = d.partition(".")
                bound = self.project.binding(m.name, first)
                target = self.project.module_for_import(m.name, bound + ("." + rest if rest else "")) \
                    if bound is not None else None
                hit = target is not None and target.name == self.mod
            self._res[key] = hit
        return hit

    def _attr_of_module(self, m, n, owner: str) -> bool:
        d = _dotted(n.value)
        first, _, rest = d.partition(".") if d else ("", "", "")
        bound = self.project.binding(m.name, first) if first else None
        target = self.project.module_for_import(m.name, bound + ("." + rest if rest else "")) if bound else None
        return target is not None and target.name == owner

    def scan(self, m, index: tuple, aliases0: Optional[set] = None, extra: Optional[list] = None) -> None:
        names, attrs, imports, dyn_nodes = index
        parents = self.ctx._parents(m)
        probe = _Ev(self.ctx, _Mod(m, None), lambda n: None)
        imported = {self.name} | imports.get(self.name, set())
        aliases: set = set(aliases0 or ())
        seen: set = set()
        for _ in range(4):
            grew = False
            cands = [n for i in imported | aliases for n in names.get(i, ())] + list(attrs.get(self.name, ())) \
                + list(extra or ())
            if self.kind == "module":
                cands += dyn_nodes
            for n in cands:
                if id(n) in seen or not self.is_ref(m, n, imported, aliases, probe):
                    continue
                seen.add(id(n))
                taint, new = self.classify(n, parents, m, 0)
                self.taint |= taint
                if not new <= aliases:
                    aliases |= new
                    grew = True
            if not grew or "*" in self.taint:
                break

    def is_ref(self, m, n, imported: set, aliases: set, probe) -> bool:
        t = type(n)
        if t is ast.Name:
            return isinstance(n.ctx, ast.Load) and (n.id in aliases or (n.id in imported and self.is_target(m, n.id)))
        if t is ast.Attribute:
            if not isinstance(n.ctx, ast.Load):
                return False
            owner = next((o for o, ns in self.exports.items() if n.attr in ns and self._attr_of_module(m, n, o)), None)
            return owner is not None or (n.attr == self.name and self.is_target(m, _dotted(n) or "?"))
        if self.kind != "module":
            return False
        if t is ast.Call:
            q = probe.qual(n.func)
            if q in ("importlib.import_module", "__import__") and n.args:
                s = _str_const(n.args[0])
                tm = self.project.module(s) if s else None
                return tm is not None and tm.name == self.mod
        if t is ast.Subscript and probe.qual(n.value) == "sys.modules":
            s = _str_const(n.slice)
            tm = self.project.module(s) if s else None
            return tm is not None and tm.name == self.mod
        return False

    def classify(self, n, parents: dict, m, depth: int) -> tuple:
        """(names this use may write or '*', Names that now hold the target)."""
        none: set = set()
        p = parents.get(id(n))
        a = p
        while a is not None:
            if isinstance(a, ast.Lambda):
                return {"*"}, none
            a = parents.get(id(a))
        if p is None:
            return {"*"}, none
        if isinstance(p, ast.Attribute) and p.value is n:
            if p.attr == "__dict__":
                return {"*"}, none
            return ({p.attr} if isinstance(p.ctx, (ast.Store, ast.Del)) else none), none
        if isinstance(p, ast.Call):
            if p.func is n:  # `C()`: an instance; calling a module is nothing we know
                return self.classify(p, parents, m, depth) if self.kind == "class" else ({"*"}, none)
            return self.call_use(p, n, m, parents, depth)
        if isinstance(p, ast.keyword) or isinstance(p, ast.Starred):
            call = parents.get(id(p))
            if isinstance(call, ast.Starred):
                call = parents.get(id(call))
            return self.call_use(call, n, m, parents, depth) if isinstance(call, ast.Call) else ({"*"}, none)
        if isinstance(p, ast.arguments):  # a parameter's default: what the function does with it
            fn = parents.get(id(p))
            pos = p.posonlyargs + p.args
            name = next((x.arg for x, d in list(zip(reversed(pos), reversed(p.defaults)))
                         + list(zip(p.kwonlyargs, p.kw_defaults)) if d is n), None)
            mod = self.project.module(m.name)
            if name is None or mod is None or depth >= 3 or not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return {"*"}, none
            return self.body_use(fn, mod, name, depth)
        if isinstance(p, ast.ClassDef):
            return (none, none) if n in p.bases or any(k.value is n for k in p.keywords) else ({"*"}, none)
        if isinstance(p, (ast.Assign, ast.AnnAssign)) and p.value is n:
            ts = p.targets if isinstance(p, ast.Assign) else [p.target]
            if all(isinstance(t, ast.Name) for t in ts):
                if isinstance(parents.get(id(p)), ast.Module):
                    self.exports.setdefault(m.name, set()).update(t.id for t in ts)
                return none, {t.id for t in ts}
            return {"*"}, none
        if isinstance(p, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
            return self.container(p, m, parents, depth)
        if isinstance(p, ast.BoolOp) and isinstance(p.op, ast.Or):  # `param or Config`: the value goes where the `or` goes
            return self.classify(p, parents, m, depth)
        if isinstance(p, (ast.Expr, ast.Compare, ast.Assert, ast.FormattedValue)) or (
                isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)) or (
                isinstance(p, (ast.If, ast.While)) and p.test is n):
            return none, none
        return {"*"}, none

    def container(self, p, m, parents: dict, depth: int) -> tuple:
        """A dict or list holding the target: fine while it is only indexed."""
        none: set = set()
        gp = parents.get(id(p))
        if isinstance(gp, ast.Subscript) and gp.value is p:
            return self.classify(gp, parents, m, depth)
        if isinstance(gp, ast.Assign) and gp.value is p and all(isinstance(t, ast.Name) for t in gp.targets):
            names = {t.id for t in gp.targets}
            taint, new = set(), set()
            uses = self.ctx.ref_index()[0][m.name][0]
            for u in [x for i in names for x in uses.get(i, ())]:
                up = parents.get(id(u))
                if not (isinstance(up, ast.Subscript) and up.value is u and isinstance(up.ctx, ast.Load)):
                    return {"*"}, none
                t2, n2 = self.classify(up, parents, m, depth)
                taint |= t2
                new |= n2
            return taint, new
        return {"*"}, none

    def call_use(self, call: ast.Call, n, m, parents: dict, depth: int) -> tuple:
        none: set = set()
        f = call.func
        d = _dotted(f)
        if isinstance(f, ast.Attribute) and f.attr == "from_object":
            return none, none
        if d in ("setattr", "type.__setattr__", "object.__setattr__") and call.args and call.args[0] is n:
            nm = _str_const(call.args[1]) if len(call.args) > 1 else None
            return ({nm} if nm else {"*"}), none
        if d in _BENIGN_REF_CALLS and not self.project.binding(m.name, d):
            return none, none
        if self.ctx.is_library_call(m.name, f):
            return none, none
        sym = self.project.resolve(m.name, d) if d else None
        if sym is not None and sym.kind in ("function", "method") and depth < 3 \
                and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self.param_use(sym, call, n, depth)
        return {"*"}, none

    def param_use(self, sym, call: ast.Call, arg, depth: int) -> tuple:
        """What a project function does with the target it is handed."""
        fn = sym.node
        a = fn.args
        pos = a.posonlyargs + a.args
        name = None
        for i, x in enumerate(call.args):
            if x is arg and i < len(pos):
                name = pos[i].arg
        for k in call.keywords:
            if k.value is arg:
                name = k.arg
        mod = self.project.module(sym.module)
        if name is None or mod is None:
            return {"*"}, set()
        return self.body_use(fn, mod, name, depth)

    def body_use(self, fn, mod, name: str, depth: int) -> tuple:
        """What the body of `fn` does with the parameter `name` (and its plain aliases)."""
        parents = self.ctx._parents(mod)
        names = {name}
        for _ in range(2):
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id in names:
                    names.update(t.id for t in n.targets if isinstance(t, ast.Name))
        taint: set = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and n.id in names and isinstance(n.ctx, ast.Load):
                t, _new = self.classify(n, parents, mod, depth + 1)
                taint |= t
        return taint, set()

    def class_methods(self, m, parents: dict) -> None:
        """`cls.NAME = ...` in a classmethod writes the class, and so does `type(self).NAME = ...` or
        `self.__class__.NAME = ...` (or `setattr` on either) in any method."""
        for fn in self.node.body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.args.args:
                continue
            first = fn.args.args[0].arg
            is_cm = any(isinstance(d, ast.Name) and d.id == "classmethod" for d in fn.decorator_list)

            def own_class(x) -> bool:
                return (isinstance(x, ast.Attribute) and x.attr == "__class__" and isinstance(x.value, ast.Name)
                        and x.value.id == first) or (
                    isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "type"
                    and len(x.args) == 1 and isinstance(x.args[0], ast.Name) and x.args[0].id == first)
            for n in ast.walk(fn):
                if is_cm and isinstance(n, ast.Name) and n.id == first and isinstance(n.ctx, ast.Load):
                    t, _new = self.classify(n, parents, m, 1)
                    self.taint |= t
                elif own_class(n):
                    t = parents.get(id(n))
                    if isinstance(t, ast.Attribute) and t.value is n:
                        if t.attr == "__dict__":
                            self.taint.add("*")
                        elif isinstance(t.ctx, (ast.Store, ast.Del)):
                            self.taint.add(t.attr)
                    elif isinstance(t, ast.Call) and t.func is n:
                        continue  # `type(self)(...)`: a new instance
                    elif isinstance(t, ast.Call) and isinstance(t.func, ast.Name) and t.args and t.args[0] is n \
                            and t.func.id == "setattr":
                        self.taint.add(_str_const(t.args[1]) or "*" if len(t.args) > 1 else "*")
                    elif not (isinstance(t, (ast.Compare, ast.Expr)) or (
                            isinstance(t, ast.Call) and isinstance(t.func, ast.Name) and t.func.id in _BENIGN_REF_CALLS)):
                        self.taint.add("*")  # kept in a name, returned, passed on: it may write


def _ctx(project: PyProject) -> _Ctx:
    c = project.__dict__.get(_KEY)
    if c is None:
        c = project.__dict__[_KEY] = _Ctx(project)
    return c


# -- small ast helpers --------------------------------------------------------------------------


def _root_name(n: ast.AST) -> str:
    while isinstance(n, (ast.Subscript, ast.Attribute)):
        n = n.value
    return n.id if isinstance(n, ast.Name) else ""


def _mut_root(n: ast.AST) -> str:
    """Name whose value `n` may change in place (mutator call, item/attribute store, augmented store)."""
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUT:
        return _root_name(n.func.value)
    if isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, (ast.Store, ast.Del)):
        return _root_name(n.value)
    if isinstance(n, ast.AugAssign):
        return _root_name(n.target)
    return ""


def _is_ns_call(n: ast.AST, names=_NS_CALLS) -> bool:
    return isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in names


def _tokens(name: str) -> set:
    return {t.upper() for t in re.split(r"[^A-Za-z0-9]+|(?<=[a-z])(?=[A-Z])", name) if t}


def _literal_keys(call: ast.Call) -> Optional[list]:
    """The keys an `os.environ.update(...)` call sets, or None when they cannot be read."""
    keys = []
    for k in call.keywords:
        if k.arg is None:
            return None
        keys.append(k.arg)
    for a in call.args:
        if isinstance(a, ast.Dict) and all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in a.keys):
            keys.extend(k.value for k in a.keys)
        else:
            return None
    return keys


def _str_const(n) -> Optional[str]:
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


# -- expression evaluation ----------------------------------------------------------------------


class _Ev:
    def __init__(self, ctx: _Ctx, mi: _Mod, lookup: Callable, bound: Optional[Callable] = None):
        self.bound = bound  # name -> is it bound in the code being read (static reads only)
        self.ctx, self.mi, self.project = ctx, mi, ctx.project
        self.modname, self.file = mi.name, mi.file
        self.lookup = lookup
        self.unset = True  # an optional env read counts as unset (what ships) in total operations
        self.shadow: set = set()
        self._depth = 0
        self.envw: dict = {}  # key -> (id of the write, value) of certain environment writes
        self.cls_node: Optional[ast.ClassDef] = None  # the class whose method this is
        self.self_name: Optional[str] = None

    # value builders
    def mk(self, state: str, value, node) -> Value:
        return Value(state, value, self.file, getattr(node, "lineno", 0) or 0, node, self.modname)

    def const(self, v, node) -> Value:
        return self.mk("const", v, node)

    def unk(self, node, payload=None) -> Value:
        return self.mk("unknown", payload, node)

    def envv(self, name: str, optional: bool, node) -> Value:
        return Value("env", EnvRef(name), self.file, getattr(node, "lineno", 0) or 0, node, self.modname, optional)

    def is_environ(self, expr) -> bool:
        """`os.environ`, however imported. A bare `environ` is the environment only when nothing
        imports that name (django-environ's module is also called `environ`)."""
        q = self.qual(expr)
        return q == "os.environ" or (q == "environ" and self.project.binding(self.modname, "environ") is None)

    def shadowed(self, name: str) -> bool:
        """Is `name` something the code assigned or defined, not the import or builtin of that name?"""
        return name in self.shadow or (self.bound is not None and self.bound(name))

    def qual(self, expr: ast.AST) -> str:
        d = _dotted(expr)
        if not d or self.shadowed(d.split(".", 1)[0]):
            return ""
        c = self.ctx.qcache
        q = c.get((self.modname, d))
        if q is None:
            q = c[(self.modname, d)] = self.project.qualify(self.modname, d)
        return q

    def ev(self, n: ast.AST) -> Value:
        f = getattr(self, "_ev_" + type(n).__name__, None)
        if f is None or self._depth >= _MAX_EV_DEPTH:
            return self.unk(n)
        self._depth += 1
        try:
            return f(n)
        except _CALC_ERRORS:
            return self.unk(n)
        finally:
            self._depth -= 1

    # -- dynamic namespace writes --

    def _module_dict(self, x) -> bool:
        """`sys.modules[...].__dict__`: the namespace of a module (this one unless the name is another
        project module). The `__dict__` of an app, class or other module is a use of that object."""
        sub = x.value if isinstance(x, ast.Attribute) and x.attr == "__dict__" else None
        if not isinstance(sub, ast.Subscript) or self.qual(sub.value) != "sys.modules":
            return False
        other = self.project.module(_str_const(sub.slice) or "")
        return other is None or other.name == self.modname

    def _other_target(self, expr) -> bool:
        """A project class, or a project module other than this one: `setattr` on it is recorded
        project-wide (see `_UseScan`) and does not touch this module's own names."""
        d = _dotted(expr)
        if not d:
            return False
        if isinstance(expr, ast.Name):  # an instance, app or library object is not this module
            v = self.lookup(expr.id)
            if v is not None and isinstance(v.value, (_InstRef, _ClassRef, _AppRef, _CfgRef, _ObjRef)):
                return True
        sym = self.project.resolve(self.modname, d)
        if sym is not None and sym.kind == "class":
            return True
        first, _, rest = d.partition(".")
        bound = self.project.binding(self.modname, first)
        if bound is None:
            return False
        m = self.project.module_for_import(self.modname, bound + ("." + rest if rest else ""))
        return m is not None and m.name != self.modname

    def dyn(self, n: ast.AST, fn_level: bool = False) -> str:
        names = ("globals",) if fn_level else _NS_CALLS
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id == "exec":
                return "exec"
            if not fn_level and isinstance(f, ast.Name) and f.id == "setattr" and not (
                    n.args and (self._other_target(n.args[0]) or (
                        isinstance(n.args[0], ast.Name) and n.args[0].id in ("self", "cls")))):
                return "setattr"
            if isinstance(f, ast.Attribute) and f.attr in _MUT:
                if _is_ns_call(f.value, names) or self._module_dict(f.value):
                    return "namespace update"
            if not fn_level:
                for a in list(n.args) + [k.value for k in n.keywords]:
                    if _is_ns_call(a.value if isinstance(a, ast.Starred) else a, names):
                        return "namespace passed to a call"
                if self.qual(f).startswith(_SETTINGS_INJECTORS):
                    return "settings generator"
        elif isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, (ast.Store, ast.Del)):
            if isinstance(n, ast.Subscript) and _is_ns_call(n.value, names):
                return "namespace store"
            if self._module_dict(n.value):
                return "namespace store"
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Subscript) \
                    and self.qual(n.value.value) == "sys.modules":
                other = self.project.module(_str_const(n.value.slice) or "")
                if other is None or other.name == self.modname:  # another project module: see `_UseScan`
                    return "module attribute store"
        return ""

    # -- literals and names --

    def _ev_Constant(self, n):
        return self.const(n.value, n)

    def _ev_Name(self, n):
        v = self.lookup(n.id)
        if (v is None or (v.state == "unknown" and v.value is None and v.node is None)) \
                and self.qual(n) in _CURRENT_APP:
            return self.unk(n, _CurrentApp())
        return v if v is not None else self.unk(n)

    def _module_attr(self, n: ast.Attribute) -> Optional[Value]:
        d = _dotted(n)
        if not d:
            return None
        first, _, rest = d.partition(".")
        target = None if self.shadowed(first) else self.project.binding(self.modname, first)
        if target is None or not rest:
            return None
        parts = rest.split(".")
        full = target + ("." + ".".join(parts[:-1]) if len(parts) > 1 else "")
        m = self.project.module_for_import(self.modname, full)
        if m is None:
            return None
        mi = self.ctx.module(m.name)
        v = mi.val(parts[-1]) if mi is not None and mi.done else None
        return v if v is not None else self.unk(n)

    def _ev_Attribute(self, n):
        if n.attr == "current_app" and self.qual(n) in _CURRENT_APP:
            return self.unk(n, _CurrentApp())
        v = self._module_attr(n)
        if v is not None:
            return v
        if isinstance(n.value, ast.Name) and n.value.id == self.self_name and self.cls_node is not None:
            ps = self.ctx.attr_assign.get((id(self.cls_node), n.attr))
            if ps and isinstance(ps[0], _Ref) and all(p == ps[0] for p in ps[1:]):
                return self.unk(n, ps[0])
        return self._attr_of(n.value, n.attr, n)

    def _attr_of(self, base, attr: str, n):
        """`base.attr` of an app: its config, or one of the properties Flask maps onto config."""
        if attr == "config":
            p = self.ev(base).value
            if isinstance(p, _AppRef) and self.ctx.apps[p.key].kind == "flask":
                return self.unk(n, _CfgRef(p.key))
            if isinstance(p, _CurrentApp):
                return self.unk(n, _CurrentCfg())
        key = _FLASK_PROPS.get(attr)
        if key:
            p = self.ev(base).value
            if isinstance(p, _AppRef):
                app = self.ctx.apps[p.key]
                if app.kind == "flask":
                    return app.vals.get(key) or self.unk(n)
        return self.unk(n)

    def _slot(self, v: Value):
        """What an element that is not const is, in the `full` form of its container."""
        if v.state == "env":
            return ENV_READ
        if v.state == "unknown" and v.partial:
            return v.full
        return UNREADABLE

    def _seq(self, elts, node, ctor):
        out, full, ok, shape = [], [], True, True
        for e in elts:
            if isinstance(e, ast.Starred):
                v = self.ev(e.value)
                if v.state == "const" and isinstance(v.value, (list, tuple, set, frozenset, str)):
                    if len(out) + len(v.value) > _MAX_LEN:
                        return self.unk(node)
                    out.extend(v.value)
                    full.extend(v.value)
                else:
                    ok = shape = False
                continue
            v = self.ev(e)
            if v.state == "const":
                out.append(v.value)
                full.append(v.value)
            else:
                ok = False
                full.append(self._slot(v))
            if len(out) > _MAX_LEN or len(full) > _MAX_LEN:
                return self.unk(node)
        if ctor is set:
            try:
                out = set(out)
            except TypeError:
                return self.unk(node, None)
            shape = False
        else:
            out = ctor(out)
        if _too_big(out) or (not ok and shape and _too_big(full)):
            return self.unk(node)
        v = self.mk("const" if ok else "unknown", out, node)
        if not ok and shape:
            v = replace(v, partial=True, full=ctor(full))
        return v

    def _ev_List(self, n):
        return self._seq(n.elts, n, list)

    def _ev_Tuple(self, n):
        return self._seq(n.elts, n, tuple)

    def _ev_Set(self, n):
        return self._seq(n.elts, n, set)

    def _ev_Dict(self, n):
        out, full, ok, shape = {}, {}, True, True
        for k, vn in zip(n.keys, n.values):
            if k is None:
                v = self.ev(vn)
                if v.state == "const" and isinstance(v.value, dict):
                    if len(out) + len(v.value) > _MAX_LEN:
                        return self.unk(n)
                    out.update(v.value)
                    full.update(v.value)
                else:
                    ok = shape = False
                continue
            kv, vv = self.ev(k), self.ev(vn)
            if kv.state != "const":
                ok = shape = False
                continue
            try:
                if vv.state == "const":
                    out[kv.value] = vv.value
                    full[kv.value] = vv.value
                else:
                    ok = False
                    full[kv.value] = self._slot(vv)
                    out.pop(kv.value, None)
            except TypeError:
                ok = shape = False
        if _too_big(out) or (not ok and shape and _too_big(full)):
            return self.unk(n)
        v = self.mk("const" if ok else "unknown", out, n)
        if not ok and shape:
            v = replace(v, partial=True, full=full)
        return v

    def _ev_JoinedStr(self, n):
        parts = []
        for p in n.values:
            if isinstance(p, ast.Constant):
                parts.append(str(p.value))
                continue
            v = self.ev(p.value)
            if v.state != "const" or p.format_spec is not None:
                return self.unk(n)
            parts.append(repr(v.value) if p.conversion == 114 else str(v.value))
            if sum(map(len, parts)) > _MAX_LEN:
                return self.unk(n)
        return self.const("".join(parts), n)

    def _ev_Subscript(self, n):
        if self.is_environ(n.value):
            k = self._const_str(n.slice)
            w = self._env_written(k, n)
            return w if w is not None else self.envv(k or "?", False, n)
        base = n.value
        b = self.ev(base)
        if isinstance(b.value, _CfgRef):
            k = _str_const(n.slice)
            return (self.ctx.apps[b.value.key].vals.get(k) if k is not None else None) or self.unk(n)
        i = self.ev_slice(n.slice)
        if b.state == "const" and i.state == "const":
            return self.const(b.value[i.value], n)
        return self.unk(n)

    def _const_str(self, node) -> Optional[str]:
        v = self.ev(node)
        return v.value if v.state == "const" and isinstance(v.value, str) else None

    def _env_written(self, key: Optional[str], node) -> Optional[Value]:
        """What the code itself wrote into the environment: the written value where that is certain
        (an unconditional module-level write, earlier in this module, that is the only write of the
        key anywhere), unknown where something may have written it, None where nothing did."""
        keys, wild = self.ctx.env_writes()
        if wild or (keys and key is None):
            return self.unk(node)
        ids = keys.get(key) if key is not None else None
        if not ids:
            return None
        rec = self.envw.get(key)
        if rec is not None and rec[1] is not None and ids == [rec[0]]:
            return self.const(rec[1], node)
        return self.unk(node)

    def ev_slice(self, s) -> Value:
        if isinstance(s, ast.Slice):
            parts = [self.ev(x) if x is not None else None for x in (s.lower, s.upper, s.step)]
            if all(p is None or p.state == "const" for p in parts):
                return self.const(slice(*[None if p is None else p.value for p in parts]), s)
            return self.unk(s)
        return self.ev(s)

    # -- operators --

    def _unset(self, v: Value) -> Value:
        if self.unset and v.state == "env" and v.optional:
            return Value("const", None, v.file, v.line, v.node, v.module)
        return v

    def _combine(self, node, vals: list, fn, total=()) -> Value:
        """Apply `fn` to const operands. An env operand makes the result env when it is the only
        non-const one (the result then depends on that variable alone). An operation that is
        total over None (`total[i]`) treats an optional env operand as unset."""
        ops, envs = [], []
        if sum(1 for v in vals if v.state == "env") > 1:
            return self.unk(node)  # depends on more than one variable
        for i, v in enumerate(vals):
            if i < len(total) and total[i]:
                v = self._unset(v)
            if v.state == "const":
                ops.append(v.value)
            elif v.state == "env":
                envs.append(v)
                ops.append(None)
            else:
                return self.unk(node)
        if envs:
            return self.envv(envs[0].value.name, False, node) if len(envs) == 1 else self.unk(node)
        r = fn(*ops)
        return self.unk(node) if _too_big(r) else self.const(r, node)

    def _arith(self, node, op, a: Value, b: Value) -> Value:
        fn = _ARITH.get(type(op))
        if fn is None:
            return self.unk(node)

        def run(x, y):
            if isinstance(op, ast.Mult):
                for s, k in ((x, y), (y, x)):
                    if isinstance(s, (str, list, tuple)) and isinstance(k, int) and not isinstance(k, bool) \
                            and len(s) * max(k, 0) > _MAX_LEN:
                        raise OverflowError
            if isinstance(op, (ast.Add, ast.BitOr)) and hasattr(x, "__len__") and hasattr(y, "__len__") \
                    and len(x) + len(y) > _MAX_LEN:
                raise OverflowError
            if isinstance(op, ast.Pow) and (not isinstance(y, (int, float)) or abs(y) > 64 or (
                    isinstance(x, (int, float)) and abs(x) > 10 ** 6)):
                raise OverflowError
            if isinstance(op, ast.LShift) and (not isinstance(y, int) or y > 64):
                raise OverflowError
            if isinstance(op, ast.Mod) and isinstance(x, (str, bytes)):
                raise TypeError
            return fn(x, y)

        return self._combine(node, [a, b], run)

    def _ev_BinOp(self, n):
        return self._arith(n, n.op, self.ev(n.left), self.ev(n.right))

    def _not(self, v: Value, node) -> Value:
        return self._combine(node, [v], operator.not_, (True,))

    def _ev_UnaryOp(self, n):
        v = self.ev(n.operand)
        if isinstance(n.op, ast.Not):
            return self._not(v, n)
        fn = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}.get(type(n.op))
        return self._combine(n, [v], fn) if fn else self.unk(n)

    def _ev_BoolOp(self, n):
        is_or = isinstance(n.op, ast.Or)
        for i, e in enumerate(n.values):
            v = self.ev(e)
            if i == len(n.values) - 1:
                return v
            u = self._unset(v)
            if u.state == "const":
                if bool(u.value) == is_or:
                    return v if v.state == "const" else u
                continue
            if u.state == "env":
                rest = [self.ev(x) for x in n.values[i + 1:]]
                return self.envv(u.value.name, False, n) if all(r.state == "const" for r in rest) else self.unk(n)
            return self.unk(n)
        return self.unk(n)

    def _ev_Compare(self, n):
        if len(n.ops) != 1:
            return self.unk(n)
        op, a, b = n.ops[0], self.ev(n.left), self.ev(n.comparators[0])
        t = type(op)
        if t in _CMP:
            return self._combine(n, [a, b], _CMP[t], (True, True))
        if t in (ast.In, ast.NotIn):
            neg = t is ast.NotIn
            return self._combine(n, [a, b], lambda x, y: (x not in y) if neg else (x in y), (True, False))
        if t in (ast.Is, ast.IsNot):
            c = n.comparators[0]
            if not (isinstance(c, ast.Constant) and (c.value is None or isinstance(c.value, bool))):
                return self.unk(n)
            return self._combine(n, [a, b], (lambda x, y: x is not y) if t is ast.IsNot else (lambda x, y: x is y),
                                 (True, True))
        return self.unk(n)

    def truth(self, v: Value) -> Optional[bool]:
        u = self._unset(v)
        return bool(u.value) if u.state == "const" else None

    def _ev_IfExp(self, n):
        t = self.truth(self.ev(n.test))
        if t is None:
            return self.unk(n)
        return self.ev(n.body if t else n.orelse)

    # -- calls --

    def _ev_Call(self, n):
        f = n.func
        if isinstance(f, ast.Attribute) and f.attr == "_get_current_object" \
                and isinstance(self.ev(f.value).value, _CurrentApp):
            return self.unk(n, _CurrentApp())
        q = self.qual(f)
        if q in ("os.environ.get", "os.getenv") or (
                q == "environ.get" and self.project.binding(self.modname, "environ") is None):
            return self._env_get(n)
        if q == "decouple.config":
            return self._decouple(n)
        if (isinstance(f, ast.Attribute) and f.attr in _ENV_METHODS) or isinstance(f, ast.Name):
            r = self._environ_obj(n)
            if r is not None:
                return r
        if isinstance(f, ast.Name) and f.id == "getattr" and q == "getattr" and 2 <= len(n.args) <= 3 \
                and not self.shadowed("getattr"):
            a = _str_const(n.args[1])
            return self._attr_of(n.args[0], a, n) if a is not None else self.unk(n)
        if isinstance(f, ast.Name) and q == f.id and f.id in _BUILTINS and not self.shadowed(f.id):
            return self._builtin(n, f.id)
        if q in ("datetime.timedelta", "datetime.datetime.timedelta"):
            return self._timedelta(n)
        if isinstance(f, ast.Attribute):
            r = self._method(n, f)
            if r is not None:
                return r
        p = self.ev(f).value if isinstance(f, (ast.Name, ast.Attribute)) else None
        if isinstance(p, _FuncRef):
            return self._func_result(n, p)
        if isinstance(p, _ClassRef):
            kind = self.ctx.class_kind(p.module, p.node)
            if kind:
                return self.unk(n, self._new_app(kind, n, p))
            return self.unk(n, self._wrapped(n, p.name) or _InstRef(p))
        kind = self.ctx.app_kind(q) if q else None
        if kind:
            return self.unk(n, self._new_app(kind, n))
        if q in _ENV_CLASSES:
            return self.unk(n, _ObjRef(q, self._env_scheme(n)))
        return self.unk(n, self._wrapped(n, q) or (_ObjRef(q) if q else None))

    def _new_app(self, kind: str, n: ast.Call, cref=None):  # overridden by the walker
        return None

    def _wrapped(self, n: ast.Call, q: str):  # overridden by the walker
        return None

    def _func_result(self, n, fref: _FuncRef) -> Value:
        return self.unk(n)

    def _env_get(self, n):
        key = self._const_str(n.args[0]) if n.args else None
        w = self._env_written(key, n)
        if w is not None:
            return w
        nm = key or "?"
        dflt = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "default"), None)
        if dflt is None or (isinstance(dflt, ast.Constant) and dflt.value is None):
            return self.envv(nm, True, n)
        d = self.ev(dflt)
        return self.const(d.value, n) if d.state == "const" else self.unk(n)

    @staticmethod
    def _kw(n: ast.Call, name: str, pos: Optional[int] = None):
        for k in n.keywords:
            if k.arg == name:
                return k.value
        if pos is not None and len(n.args) > pos and not any(isinstance(a, ast.Starred) for a in n.args[:pos + 1]):
            return n.args[pos]
        return None

    def _parse_default(self, kind: str, v):
        if kind == "bool":
            return v.lower() in _ENV_TRUE if isinstance(v, str) else bool(v)
        if kind == "int":
            return int(v)
        if kind == "float":
            return float(v)
        if kind == "list":
            return [x.strip() for x in v.split(",")] if isinstance(v, str) else list(v)
        return v

    def _env_scheme(self, n: ast.Call) -> tuple:
        """`environ.Env(NAME=(cast, default), ...)`: (open, ((name, has_default, default), ...))."""
        entries = []
        for k in n.keywords:
            if k.arg is None:
                return (True, ())
            v = k.value
            if isinstance(v, (ast.Tuple, ast.List)) and len(v.elts) == 2:
                entries.append((k.arg, True, self.ev(v.elts[1])))
            elif isinstance(v, ast.Name) and v.id in ("bool", "int", "float", "str", "list", "tuple", "dict"):
                entries.append((k.arg, False, None))  # a bare cast: no default
            else:
                entries.append((k.arg, True, self.unk(v)))  # not readable: it may carry a default
        return (bool(n.args), tuple(entries))

    def _environ_obj(self, n):
        f = n.func
        recv = p = None
        if isinstance(f, ast.Attribute):
            p = self.ev(f.value).value
            if isinstance(p, _ObjRef) and p.qualified in _ENV_CLASSES:
                recv = f.attr
        elif isinstance(f, ast.Name):
            v = self.lookup(f.id)
            p = v.value if v is not None else None
            if isinstance(p, _ObjRef) and p.qualified in _ENV_CLASSES:
                recv = "__call__"
        if recv is None:
            return None
        known = ("__call__", "bool", "int", "float", "str", "list", "tuple", "json", "dict", "get_value")
        if recv not in known:
            return self.unk(n)
        var = self._kw(n, "var", 0)
        nm = self._const_str(var) if var is not None else None
        if self._env_written(nm, n) is not None:
            return self.unk(n)  # the code wrote this variable (or may have): what is read is not the default
        is_open, entries = p.scheme if p.scheme is not None else (False, ())
        entry = next((e for e in entries if e[0] == nm), None) if nm is not None else None
        if nm is None and (is_open or entries):
            return self.unk(n)
        dpos = None if recv in ("__call__", "list", "get_value", "dict", "tuple") else 1
        dflt = self._kw(n, "default", dpos)
        if dflt is None and entry is not None and entry[1]:
            d = entry[2]
            return self.const(d.value, n) if d.state == "const" else self.unk(n)
        if dflt is None:
            return self.unk(n) if is_open and entry is None else self.envv(nm or "?", False, n)
        if isinstance(dflt, ast.Constant) and dflt.value is None:
            return self.envv(nm or "?", True, n)  # unset reads as None
        d = self.ev(dflt)
        if d.state != "const":
            return self.unk(n)
        pd = self._kw(n, "parse_default")
        if isinstance(pd, ast.Constant) and pd.value is True and recv in ("bool", "int", "float", "list"):
            return self.const(self._parse_default(recv, d.value), n)
        return self.const(d.value, n)  # django-environ returns an unparsed default as given

    def _decouple(self, n):
        opt = self._kw(n, "option", 0)
        key = self._const_str(opt) if opt is not None else None
        if self._env_written(key, n) is not None:
            return self.unk(n)
        nm = key or "?"
        dflt = self._kw(n, "default", 1)
        if dflt is None:
            return self.envv(nm, False, n)
        if isinstance(dflt, ast.Constant) and dflt.value is None:
            return self.envv(nm, True, n) if self._kw(n, "cast", 2) is None else self.unk(n)
        d = self.ev(dflt)
        if d.state != "const":
            return self.unk(n)
        cast = self._kw(n, "cast", 2)
        if cast is None:
            return self.const(d.value, n)
        cq = self.qual(cast.func if isinstance(cast, ast.Call) else cast)
        v = d.value
        if cq == "bool" and not isinstance(cast, ast.Call):
            s = str(v).lower()
            return self.const(True, n) if s in _DEC_TRUE else self.const(False, n) if s in _DEC_FALSE else self.unk(n)
        if cq in ("int", "float", "str") and not isinstance(cast, ast.Call):
            return self.const({"int": int, "float": float, "str": str}[cq](v), n)
        if cq == "decouple.Csv" and isinstance(cast, ast.Call) and not cast.args and not cast.keywords \
                and isinstance(v, str):
            return self.const([x.strip(" ") for x in v.split(",")], n)
        return self.unk(n)

    def _builtin(self, n, name):
        if any(isinstance(a, ast.Starred) for a in n.args):
            return self.unk(n)
        if name == "dict":
            if n.keywords:
                if n.args:
                    return self.unk(n)
                kv = [(k.arg, self.ev(k.value)) for k in n.keywords]
                ok = all(k is not None and v.state == "const" for k, v in kv)
                return self.mk("const" if ok else "unknown",
                               {k: v.value for k, v in kv if k and v.state == "const"}, n)
            args = [self.ev(a) for a in n.args]
            return self.const({}, n) if not args else self._combine(n, args, dict) if len(args) == 1 else self.unk(n)
        if n.keywords:
            return self.unk(n)
        ctor = {"bool": bool, "int": int, "float": float, "str": str, "list": list, "tuple": tuple, "set": set,
                "frozenset": frozenset, "len": len}[name]
        if not n.args:
            return self.unk(n) if name == "len" else self.const(ctor(), n)
        if len(n.args) != 1 and not (name == "int" and len(n.args) == 2):
            return self.unk(n)
        return self._combine(n, [self.ev(a) for a in n.args], ctor, (name == "bool",))

    def _timedelta(self, n):
        if any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
            return self.unk(n)
        pos = [self.ev(a) for a in n.args]
        kws = {k.arg: self.ev(k.value) for k in n.keywords}
        if any(v.state != "const" or isinstance(v.value, bool) or not isinstance(v.value, (int, float))
               for v in list(pos) + list(kws.values())):
            return self.unk(n)
        td = datetime.timedelta(*[v.value for v in pos], **{k: v.value for k, v in kws.items()})
        s = td.total_seconds()
        return self.const(int(s) if s == int(s) else s, n)

    def _method(self, n, f: ast.Attribute):
        name = f.attr
        if name == "total_seconds" and not n.args:
            b = self.ev(f.value)
            return b if b.state == "const" and isinstance(b.value, (int, float)) else None
        if name == "get" and not isinstance(f.value, ast.Attribute):
            b = self.ev(f.value)
            if b.state == "const" and isinstance(b.value, dict) and 1 <= len(n.args) <= 2 and not n.keywords:
                a = [self.ev(x) for x in n.args]
                if all(x.state == "const" for x in a):
                    return self.const(b.value.get(*[x.value for x in a]), n)
            return None
        if name not in _STR_METHODS or n.keywords or any(isinstance(a, ast.Starred) for a in n.args):
            return None
        b = self.ev(f.value)
        if b.state == "const" and not isinstance(b.value, str):
            return None
        if b.state not in ("const", "env"):
            return None
        args = [self.ev(a) for a in n.args]

        def run(s, *a):
            if name == "join":
                it = list(a[0])
                if sum(map(len, it)) + len(s) * len(it) > _MAX_LEN:
                    raise OverflowError
                return s.join(it)
            if name == "replace" and len(a) >= 2:
                if len(s) + s.count(a[0]) * max(0, len(a[1]) - len(a[0])) > _MAX_LEN:
                    raise OverflowError
            return getattr(s, name)(*a)
        return self._combine(n, [b] + args, run)


_ENV_METHODS = frozenset({"bool", "int", "float", "str", "list", "tuple", "json", "dict", "get_value"})
_BUILTINS = frozenset({"bool", "int", "float", "str", "list", "tuple", "set", "frozenset", "len", "dict"})


# -- the walker: runs one scope statement by statement --------------------------------------------

_CFG_METHODS = frozenset({"update", "from_mapping", "setdefault", "from_object", "pop", "clear", "popitem",
                          "__setitem__", "__delitem__"}) | frozenset(_UNREADABLE_SOURCES)
_BENIGN_CALLS = frozenset({"print", "isinstance", "len", "id", "repr", "type", "str", "hasattr", "getattr",
                           "bool", "list", "tuple", "dict", "set", "sorted", "iter", "next"})


class _Fx:
    """What the code does to the dicts a deployment source goes through before it is applied."""

    def __init__(self, line: int):
        self.line = line  # where it is applied
        self.changes: list = []  # (key, Value)
        self.wild = False  # something that cannot be read
        self.removed = False  # a key may have been taken out again
        self.paths: list = []  # path nodes of the files the loaders read


class _Walk(_Ev):
    def __init__(self, ctx: _Ctx, mi: _Mod, kind: str, standalone: bool = False, inline: bool = False):
        super().__init__(ctx, mi, self._look)
        self.kind = kind  # "module" | "function" | "class"
        self.standalone, self.inline = standalone, inline
        self.vals: dict = {}
        self.hist: dict = {}
        self.returns: list = []
        self.outer: Optional[Callable] = None
        self.incomplete = False
        self.param_events = False
        self.param_writes: list = []
        self.self_store: Optional[dict] = None  # `self.X = v` stores of an __init__
        self.local_apps: set = set()
        self.func_node: Optional[ast.AST] = None  # the function being run
        self.cls_group: Optional[str] = None  # "flask" / "asgi" when this is a method of an app subclass
        self.nest = 0
        self.budget = [_INLINE_BUDGET]  # shared with the calls inlined from here
        self._inl: dict = {}
        self.cond = 0  # > 0 inside a branch, loop or try that may not run
        self.depth = 0
        self.stack: frozenset = frozenset()
        self.entry_params: dict = {}  # a parameter's value when the function was entered
        self._seen: set = set()  # names whose bindings are being read
        self.starred: dict = {}  # name -> the value a `from x import *` gave it
        self._computed: Optional[ast.Call] = None  # a list change whose result `s_expr` binds itself

    # -- state --

    def _look(self, name: str) -> Optional[Value]:
        v = self.vals.get(name)
        if v is not None:
            # a module-level name a function rebinds or mutates, or another module writes to, is
            # not what the straight-line code last set
            return self.mi.guard(name, v) if self.kind == "module" else v
        return self.outer(name) if self.outer is not None else None

    def mod_lookup(self, name: str) -> Value:
        if self.kind == "module":
            v = self.vals.get(name)
            return self.mi.guard(name, v) if v is not None else Value("unknown", None, self.file, 0, None, self.modname)
        return self.ctx.mod_static(self.mi, name)

    def set(self, name: str, v: Value) -> None:
        self.vals[name] = v
        self.hist.setdefault(name, []).append(v)

    def stamp(self, v: Value, vnode, st) -> Value:
        return replace(v, file=self.file, line=getattr(st, "lineno", 0) or 0, node=vnode, module=self.modname)

    def bind(self, name: str, v: Value, vnode, st) -> None:
        v = self.stamp(v, vnode, st)
        self.shadow.add(name)
        self.set(name, v)
        if isinstance(v.value, _AppRef):
            app = self.ctx.apps[v.value.key]
            if not app.name:
                app.name = name

    def unknown_name(self, name: str, node) -> None:
        if name in self.vals or name.isupper():
            self.set(name, self.unk(node))

    def havoc(self, node) -> None:
        for k in list(self.vals):
            self.set(k, self.unk(node))
        if self.kind == "module":
            self.incomplete = True

    def bind_params(self, node, call, caller, self_value: Optional[Value] = None) -> None:
        a = node.args
        pos = a.posonlyargs + a.args
        given: dict = {}
        shifted = pos[1:] if self_value is not None and pos else pos
        if self_value is not None and pos:
            given[pos[0].arg] = self_value
        if call is not None:
            for i, arg in enumerate(call.args):
                if isinstance(arg, ast.Starred):
                    break
                if i < len(shifted):
                    given[shifted[i].arg] = caller.ev(arg)
            for kw in call.keywords:
                if kw.arg is not None:
                    given[kw.arg] = caller.ev(kw.value)
        defaults = {p.arg: d for p, d in zip(reversed(pos), reversed(a.defaults))}
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        for p in pos + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x is not None]:
            self.shadow.add(p.arg)
            if p.arg in given:
                v = given[p.arg]
            elif call is not None and p.arg in defaults:
                v = self.ev(defaults[p.arg])
            else:
                v = self.unk(p, _ParamRef(p.arg))
            self.entry_params[p.arg] = v
            self.set(p.arg, v)

    # -- branching --

    def alts(self, runs: list) -> None:
        pre, apps0 = dict(self.vals), self.ctx.snap()
        outs = []
        self.cond += 1
        for run in runs:
            self.vals = dict(pre)
            self.ctx.restore(apps0)
            run()
            outs.append((self.vals, self.ctx.snap()))
        self.cond -= 1
        self.vals = _join_vals([o[0] for o in outs])
        self.ctx.restore(self.ctx.join_snaps([o[1] for o in outs]))

    def block(self, stmts: list) -> None:
        if self.nest >= _MAX_NEST:  # too deep to follow: nothing in here is trusted
            self.havoc(stmts[0] if stmts else None)
            self.ctx.unresolved.update(("flask", "asgi"))
            return
        self.nest += 1
        try:
            for s in stmts:
                if self.inline:
                    self.budget[0] -= 1
                h = _HANDLERS.get(type(s))
                if h is not None:
                    h(self, s)
        finally:
            self.nest -= 1

    # -- production-only conditions --

    def prod_value(self, n) -> Optional[bool]:
        """What a branch condition is in production, for the few guards that only mean development
        or testing: `DEBUG`, `settings.DEBUG`, `app.debug`, `app.config["ENV"] == "development"`
        and `"test" in sys.argv`. Everything else is an ordinary condition (None)."""
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            r = self.prod_value(n.operand)
            return None if r is None else not r
        if isinstance(n, ast.BoolOp):
            rs = [self.prod_value(x) for x in n.values]
            hit = isinstance(n.op, ast.Or)
            if any(r is hit for r in rs):
                return hit
            return (not hit) if all(r is (not hit) for r in rs) else None
        if isinstance(n, ast.Name):
            return False if n.id == "DEBUG" else None
        if isinstance(n, ast.Attribute):
            if n.attr == "DEBUG" and self.qual(n.value).rsplit(".", 1)[-1] == "settings":
                return False
            return False if n.attr == "debug" and self._appish(n.value) else None
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            op, a, b = n.ops[0], n.left, n.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)):
                if _str_const(a) == "test" and self.qual(b) == "sys.argv":
                    return isinstance(op, ast.NotIn)
            elif isinstance(op, (ast.Eq, ast.NotEq)):
                for x, y in ((a, b), (b, a)):
                    if _str_const(y) == "development" and isinstance(x, ast.Subscript) \
                            and isinstance(x.value, ast.Attribute) and x.value.attr == "config" \
                            and _str_const(x.slice) == "ENV":
                        return isinstance(op, ast.NotEq)
        return None

    def _cond(self, test) -> Optional[bool]:
        """Truth of a branch condition for control flow: an environment read is not assumed to
        be unset here (the value operators do that), so only real constants decide."""
        self.unset = False
        try:
            return self.truth(self.ev(test))
        finally:
            self.unset = True

    # -- effects of calls and walrus/dynamic writes in expressions --

    def inline_call(self, fref: _FuncRef, c: ast.Call, self_value: Optional[Value] = None, cls_node=None):
        """Run a project function with this call's arguments once per statement."""
        key = (id(c), id(fref.node))
        if key not in self._inl:
            self._inl[key] = self.ctx.inline(fref, c, self, self_value, cls_node)
        return self._inl[key]

    def effects(self, roots: list, owner=None) -> None:
        self._inl.clear()
        calls = []
        fn = self.kind != "module"
        for r in roots:
            for n in ast.walk(r):
                t = type(n)
                if t is ast.Call:
                    calls.append(n)
                elif t is ast.NamedExpr:
                    if isinstance(n.target, ast.Name):
                        self.unknown_name(n.target.id, n)
                    continue
                elif t is not ast.Subscript and t is not ast.Attribute:
                    continue
                if self.dyn(n, fn_level=fn):
                    self.havoc(n)
        if len(calls) > 1:
            calls.sort(key=lambda c: (c.end_lineno or 0, c.end_col_offset or 0))
        for c in calls:
            self._call_effect(c)
        self._escapes(roots, owner)

    def mutated(self, root: str, node) -> None:
        if not root:
            return
        cur = self.vals.get(root)
        if cur is not None and isinstance(cur.value, _Ref):
            return
        if cur is not None and isinstance(cur.value, (list, dict, set)):
            # every name that holds the same object (`B = A`, an imported copy) changes with it
            self.ctx.mutated.add(id(cur.value))
            for k, v in list(self.vals.items()):
                if v.value is cur.value:
                    self.set(k, self.unk(node))
            return
        self.unknown_name(root, node)

    def _constructs_app(self, c: ast.Call) -> None:
        """An app constructor anywhere in an expression (`Mount("/x", app=FastAPI())`, a bare call,
        an argument) is an app even when its value is never assigned."""
        f = c.func
        if not isinstance(f, (ast.Name, ast.Attribute)):
            return
        q = self.qual(f)
        kind = self.ctx.app_kind(q) if q else None
        if kind is None:
            p = self._callee_payload(f)
            if isinstance(p, _ClassRef):
                kind = self.ctx.class_kind(p.module, p.node)
        if kind:
            self._new_app(kind, c)

    def _callee_payload(self, f):
        """What a Name or `module.name` callee is bound to, without evaluating anything else."""
        if isinstance(f, ast.Name):
            v = self.lookup(f.id)
        else:
            v = self._module_attr(f)
            if v is None and self.cls_node is not None and isinstance(f.value, ast.Name)                     and f.value.id == self.self_name:
                v = self.ev(f)  # `self.app`
        return v.value if v is not None else None

    def _env_flow(self, c: ast.Call) -> None:
        """An unconditional module-level `os.environ.setdefault(k, v)` / `.update(k=v)`: from here
        on, in this module, that key holds `v` (when nothing else writes it)."""
        if self.kind != "module" or self.cond:
            return
        q = self.qual(c.func)
        if q == "os.environ.setdefault" and len(c.args) == 2:
            k, v = self._const_str(c.args[0]), self.ev(c.args[1])
            if k is not None and k not in self.envw:
                self.envw[k] = (id(c), v.value if v.state == "const" else None)
        elif q == "os.environ.update":
            for kw in c.keywords:
                if kw.arg is not None:
                    v = self.ev(kw.value)
                    self.envw[kw.arg] = (id(c), v.value if v.state == "const" else None)

    def _call_effect(self, c: ast.Call) -> None:
        self._env_flow(c)
        self._constructs_app(c)
        f = c.func
        if isinstance(f, ast.Name) and f.id == "setattr" and len(c.args) == 3 and self.qual(f) == "setattr" \
                and self._setattr_app(c):
            return
        if isinstance(f, ast.Attribute):
            attr, recv = f.attr, f.value
            if attr in _CFG_METHODS and self._is_config(recv):
                self._config_call(recv, attr, c)
                return
            if attr == "add_middleware":
                self._asgi_add(recv, c)
                return
            if attr == "init_app":
                self._init_app(c)
                return
            base = self._callee_payload(recv) if isinstance(recv, (ast.Name, ast.Attribute)) else None
            if isinstance(base, _AppRef) and attr not in _APP_METHODS and self._follow_method(base, attr, c):
                return
            if attr in _MUT and c is not self._computed:
                self.mutated(_root_name(recv), c)
        self._app_args(c)

    def _setattr_app(self, c: ast.Call) -> bool:
        """`setattr(app, "debug", v)` on a Flask app or `current_app` is `app.debug = v`; a name that is not
        read may be any property. False when the target is not such an app."""
        p = self.ev(c.args[0]).value
        if not (isinstance(p, _CurrentApp) or (isinstance(p, _AppRef) and self.ctx.apps[p.key].kind == "flask")):
            return False
        name = _str_const(c.args[1])
        if name is not None and name not in _FLASK_PROPS and name != "config":
            return True  # not a property that maps onto config
        if name is None:
            if isinstance(p, _CurrentApp):
                self.ctx.unresolved.add("flask")
                self.note_write("flask", lambda: [("*", None)])
            else:
                app = self.ctx.apps[p.key]
                app.complete = False
                app.vals = {k: _soften(v) for k, v in app.vals.items()}
            return True
        t = ast.copy_location(ast.Attribute(value=c.args[0], attr=name, ctx=ast.Store()), c)
        self._attr_store(t, c.args[2], self.ev(c.args[2]), c)
        return True

    # -- apps: receiver linking --

    def _new_app(self, kind: str, n: ast.Call, cref=None):
        app = self.ctx.new_app(kind, n, self.mi)
        app.cls = cref or app.cls
        self.local_apps.add(app.key)
        if kind != "flask" and not app.ctor_done:
            app.ctor_done = True
            self._asgi_ctor(app, n)
        return _AppRef(app.key)

    def _func_result(self, n, fref: _FuncRef) -> Value:
        mi2 = self.ctx.module(fref.module)
        rets: list = []
        apps, cfgs = self._app_values(n)[:2]
        if (apps or cfgs) and mi2 is not None:
            w = self.inline_call(fref, n)
            rets = w.returns if w is not None else []
        elif mi2 is not None and mi2.done:
            info = self.ctx.func_info(fref)
            rets = info.returns if info.done else []
        elif mi2 is not None:
            w = self.inline_call(fref, n)
            rets = w.returns if w is not None else []
        if rets and isinstance(rets[0].value, _Ref) and all(_same(rets[0], r) for r in rets[1:]):
            return self.unk(n, rets[0].value)
        return self.unk(n)

    def note_write(self, group: str, writes) -> None:
        """A write no app could be linked to: what it writes, for every app of the group."""
        if writes is None or pyenv.is_test_file(self.file):
            return
        for key, val in writes():
            if group in ("flask", "any"):
                self.ctx.unlinked.append(("flask", key, val, self.file))
            if group in ("asgi", "any"):
                self.ctx.unlinked.append(("asgi", key if key == "*" else key.lower(), val, self.file))

    def _link(self, expr, group: str, named: bool = False, writes=None) -> Optional[_App]:
        """The app of `group` that `expr` is. When it cannot be linked, record what it might affect:
        a parameter is covered by the calls that pass the app; anything else that could be an app
        marks every app of the group incomplete and, for a write, makes what it writes unknown."""
        v = self.ev(expr)
        p = v.value
        if isinstance(p, (_AppRef, _CfgRef)):
            app = self.ctx.apps[p.key]
            return app if group in ("any", _GROUP[app.kind]) else None
        if isinstance(p, (_CurrentApp, _CurrentCfg)):  # an app of the project, which one is not known
            self.ctx.unresolved.add("flask")
            self.note_write("flask", writes)
        elif isinstance(p, _ParamRef) and self.standalone and p.name not in ("self", "cls"):
            self.param_events = True
            if writes is not None:
                self.param_writes.extend(writes())
        elif v.state == "unknown" and (not isinstance(p, _Ref) or isinstance(p, _ParamRef) or (
                isinstance(p, _ObjRef) and not p.qualified.rsplit(".", 1)[-1][:1].isupper())):
            # an unresolved call's result (a function, not a constructor) may be an app
            if self._may_be_app(expr, group, named):
                self.ctx.unresolved.update(("flask", "asgi") if group == "any" else (group,))
                self.note_write(group, writes)
        return None

    def _is_config(self, expr) -> bool:
        """`x.config`, or a name bound to some app's config."""
        if isinstance(expr, ast.Attribute):
            if expr.attr == "config":
                return True
            return self.cls_node is not None and isinstance(self.ev(expr).value, _CfgRef)
        if isinstance(expr, ast.Name):
            v = self.lookup(expr.id)
            return v is not None and isinstance(v.value, (_CfgRef, _CurrentCfg))
        if isinstance(expr, ast.Call):  # getattr(app, "config"), a helper that returns it
            return isinstance(self.ev(expr).value, _CfgRef)
        return False

    def _config_app(self, expr, writes=None) -> Optional[_App]:
        if isinstance(expr, ast.Attribute) and expr.attr == "config":
            return self._link(expr.value, "flask", writes=writes)
        return self._link(expr, "flask", writes=writes)

    def _may_be_app(self, expr, group: str, named: bool = False) -> bool:
        """Could an unlinkable receiver be an app of `group`? `self` is one only in a method of an
        app subclass, or (checked at the end) of a class that holds an app; a bare attribute store
        (`x.debug = ...`) only when the name says app."""
        if isinstance(expr, ast.Name) and expr.id in ("self", "cls") and self.cls_node is not None:
            if self.cls_group is not None and group in ("any", self.cls_group):
                return True
            self.ctx.self_writes.append((id(self.cls_node), group))
            return False
        return self._appish(expr) if named else True

    @staticmethod
    def _appish(expr) -> bool:
        last = expr.id if isinstance(expr, ast.Name) else expr.attr if isinstance(expr, ast.Attribute) else ""
        toks = _tokens(last)
        return bool(toks & {"APP", "APPLICATION"}) and not toks & {"WSGI", "ASGI", "FACTORY", "CONTEXT", "NAME", "PATH"}

    def _maybe(self, app: _App) -> bool:
        return not (self.inline or app.key in self.local_apps)

    def _cfg_set(self, app: _App, key: str, v: Value) -> None:
        if self._maybe(app):
            cur = app.vals.get(key)
            if cur is None or not _same(cur, v):
                v = _unk(v)
        app.vals[key] = v

    # -- Flask config --

    def _pairs_of(self, node, st) -> Optional[list]:
        if isinstance(node, ast.Dict):
            out = []
            for k, vn in zip(node.keys, node.values):
                if k is None:
                    sub = self._pairs_of(vn, st)
                    if sub is None:
                        return None
                    out.extend(sub)
                    continue
                ks = _str_const(k)
                if ks is None:
                    return None
                out.append((ks, self.stamp(self.ev(vn), vn, st)))
            return out
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict" \
                and not self.shadowed("dict"):
            out = []
            for a in node.args:
                sub = self._pairs_of(a, st)
                if sub is None:
                    return None
                out.extend(sub)
            for kw in node.keywords:
                if kw.arg is None:
                    sub = self._pairs_of(kw.value, st)
                    if sub is None:
                        return None
                    out.extend(sub)
                else:
                    out.append((kw.arg, self.stamp(self.ev(kw.value), kw.value, st)))
            return out
        v = self.ev(node)
        if v.state == "const" and isinstance(v.value, dict) and all(isinstance(k, str) for k in v.value):
            return [(k, Value("const", x, self.file, getattr(st, "lineno", 0), node, self.modname))
                    for k, x in v.value.items()]
        return None

    def _update_pairs(self, attr: str, c: ast.Call) -> tuple:
        """The (key, Value) pairs `update`/`from_mapping` set, and the arguments that could not be read."""
        pairs: list = []
        bad: list = [] if len(c.args) <= 1 and not any(isinstance(a, ast.Starred) for a in c.args) else [c]
        for a in c.args[:1] + [k.value for k in c.keywords if k.arg is None]:
            sub = self._pairs_of(a, c)
            if sub is None:
                bad.append(a)
            else:
                pairs.extend(sub)
        for kw in c.keywords:
            if kw.arg is not None:
                pairs.append((kw.arg, self.stamp(self.ev(kw.value), kw.value, c)))
        return [(k, v) for k, v in pairs if attr != "from_mapping" or k.isupper()], bad

    def _config_writes(self, attr: str, c: ast.Call) -> list:
        """What a config method writes, as (key or '*', Value or None)."""
        if attr in ("update", "from_mapping"):
            pairs, bad = self._update_pairs(attr, c)
            return pairs + ([("*", None)] if bad else [])
        if attr == "setdefault" and len(c.args) >= 2 and _str_const(c.args[0]) is not None:
            return [(_str_const(c.args[0]), self.stamp(self.ev(c.args[1]), c.args[1], c))]
        return [("*", None)]

    def _config_call(self, base, attr: str, c: ast.Call) -> None:
        app = self._config_app(base, lambda: self._config_writes(attr, c))
        if app is None:
            return
        if attr in _UNREADABLE_SOURCES:
            app.complete = False
            self.ctx.sources.append((self.file, c.lineno, attr))
            path = c.args[0] if c.args else next((k.value for k in c.keywords if k.arg == "filename"), None)
            keys = self._repo_keys(path, app) if path is not None and attr in ("from_pyfile", "from_file", "from_json") else None
            if keys:  # the file is in the project: it ships
                self._file_keys(app, keys, path)
        elif attr in ("update", "from_mapping"):
            pairs, bad = self._update_pairs(attr, c)
            for k, v in pairs:
                self._cfg_set(app, k, v)
            rest = [a for a in bad if not self._param_update(app, attr, a)]
            if rest:
                self._opaque(app, *rest)
        elif attr == "setdefault":
            k = _str_const(c.args[0]) if c.args else None
            if k is None or len(c.args) < 2:
                self._opaque(app, c)
            elif k not in app.vals:
                self._cfg_set(app, k, self.stamp(self.ev(c.args[1]), c.args[1], c))
        elif attr == "from_object":
            self._from_object(app, c)
        else:
            self._opaque(app, c)

    def _module_of(self, expr):
        d = _dotted(expr)
        if not d:
            return None
        if d == "__name__":
            return self.mi.module
        first, _, rest = d.partition(".")
        target = None if self.shadowed(first) else self.project.binding(self.modname, first)
        if target is None:
            return None
        return self.project.module_for_import(self.modname, target + ("." + rest if rest else ""))

    def _class_values(self, cref: _ClassRef, inst: bool = False) -> tuple:
        """(the config names a class gives, whether they are all there is)."""
        outer = self.mod_lookup if cref.module == self.modname and not self.mi.done else None
        info = self.ctx.class_info(cref.module, cref.node, outer)
        complete = info.complete
        written = self.ctx.class_taint(cref.module, cref.node)
        attrs = dict(info.attrs)
        if "*" in written:
            complete = False
            attrs = {k: _soften(v) for k, v in attrs.items()}
        if inst:  # an instance: what its methods set on `self` counts too
            certain, by_methods = self.ctx.inst_attrs(cref)
            attrs.update({k: v for k, v in certain.items() if k.isupper()})
            written = written | by_methods
            if "*" in by_methods:
                complete = False
                attrs = {k: _soften(v) for k, v in attrs.items()}
        for k in written - {"*"}:
            if k.isupper():
                attrs[k] = _soften(attrs[k]) if k in attrs else Value("unknown", None, self.file, 0, None, cref.module)
        return attrs, complete

    def _apply_class(self, app: _App, cref: _ClassRef, inst: bool = False, force: bool = False) -> None:
        if pyenv.is_dev_class(cref.name) and not force:
            return
        attrs, complete = self._class_values(cref, inst)
        app.complete = app.complete and complete
        for k, v in attrs.items():
            self._cfg_set(app, k, v)

    def _dict_classes(self, expr) -> Optional[dict]:
        """`config` in `config[key]`: a dict literal of project classes under string keys."""
        if not isinstance(expr, (ast.Name, ast.Attribute)):
            return None
        v = self.ev(expr)
        node = v.node
        mi = self.ctx.mods.get(v.module)
        if not isinstance(node, ast.Dict) or (mi is not None and isinstance(expr, ast.Name) and expr.id in mi.tainted):
            return None
        out: dict = {}
        for k, val in zip(node.keys, node.values):
            d = _dotted(val)
            sym = self.project.resolve(v.module, d) if d else None
            if _str_const(k) is None or sym is None or sym.kind != "class" or not isinstance(sym.node, ast.ClassDef):
                return None
            out[_str_const(k)] = _ClassRef(sym.module, sym.node.name, sym.node)
        return out

    def _param_sources(self, v: Value) -> Optional[tuple]:
        """What a parameter of the function being run can be: ((module, node, is_default) of its default
        and of the argument at each call site outside the test modules, whether some call could not be read).
        None when `v` is not a plain parameter of that function."""
        fn, p = self.func_node, v.value
        if not isinstance(p, _ParamRef) or fn is None:
            return None
        a = fn.args
        pos = a.posonlyargs + a.args
        names = [x.arg for x in pos]
        if p.name not in names and p.name not in [x.arg for x in a.kwonlyargs]:
            return None
        defaults = dict(zip(reversed(names), reversed(a.defaults)))
        defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        out: list = [(self.modname, defaults[p.name], True)] if p.name in defaults else []
        callers = _callers(self.project)
        unseen = self.cls_node is not None or id(fn) in callers[None]  # a method is called on objects, a function may be passed on: its callers are not all listed
        for site in callers.get(id(fn), ()):
            if _test_caller(self.project, site.module):
                continue
            arg = next((k.value for k in site.call.keywords if k.arg == p.name), None)
            if arg is None and p.name in names and names.index(p.name) < len(site.call.args):
                arg = site.call.args[names.index(p.name)]
            if arg is not None and not isinstance(arg, ast.Starred):
                out.append((site.module, arg, False))
            elif arg is None and not any(isinstance(x, ast.Starred) for x in site.call.args)                     and not any(k.arg is None for k in site.call.keywords):
                continue  # not passed: the default
            else:
                unseen = True
        return out, unseen

    def _default_keys(self, v: Value) -> set:
        """The names a parameter gets by default or at the call sites of its function that can be read."""
        keys: set = set()
        for mod, node, _d in (self._param_sources(v) or ((), False))[0]:
            av = read_value(self.project, mod, node)
            if av.state == "const" and isinstance(av.value, str):
                keys.add(av.value)
        return keys

    def _dict_pick(self, sub: ast.Subscript) -> Optional[list]:
        """The classes `config[key]` can be, as (class, forced): None when `config` is not a dict
        of classes. A literal key is one class; an unreadable key is every class that is not a
        development or test class, plus the ones a readable default key selects."""
        table = self._dict_classes(sub.value)
        if table is None:
            return None
        kv = self.ev(sub.slice)
        if kv.state == "const" and isinstance(kv.value, str):
            c = table.get(kv.value)
            return [(c, kv.value == "default")] if c is not None else []
        picks = [(c, False) for c in table.values() if not pyenv.is_dev_class(c.name)]
        picks += [(table[k], True) for k in self._default_keys(kv) if k in table and pyenv.is_dev_class(table[k].name)]
        seen: set = set()
        return [(c, f) for c, f in picks if not (id(c.node) in seen or seen.add(id(c.node)))]

    def _apply_picks(self, app: _App, picks: list) -> None:
        if len(picks) == 1:
            self._apply_class(app, picks[0][0], force=picks[0][1])
            return
        runs = [self._class_values(c) for c, _f in picks]
        if not runs:
            return
        app.complete = app.complete and all(ok for _a, ok in runs)
        for k in {k for a, _ok in runs for k in a}:
            vs = [a.get(k) for a, _ok in runs]
            first = next(v for v in vs if v is not None)
            same = all(v is not None and _same(v, first) for v in vs)
            self._cfg_set(app, k, first if same else _soften(first))

    def _apply_module(self, app: _App, m, force: bool = False) -> None:
        if pyenv.is_dev_module(m.pf.rel) and not force:
            return
        tmi = self.ctx.module(m.name)
        if tmi is self.mi and self.kind == "module" and not tmi.done:
            for k, v in self.vals.items():
                if k.isupper():
                    self._cfg_set(app, k, v)
            return
        if tmi is None or not tmi.done:
            app.complete = False
            return
        written = self.ctx.module_taint(tmi.name)
        if tmi.incomplete or "*" in written:
            app.complete = False
        names = dict(tmi.exported())
        for k in written:
            if k.isupper() and k not in names:
                names[k] = Value("unknown", None, tmi.file, 0, None, tmi.name)
        for k, v in names.items():
            if k.isupper():
                self._cfg_set(app, k, v)

    def _opaque(self, app: _App, *srcs) -> None:
        """A config source that cannot be read was applied. When it comes only from the deployment
        (environment, a library file or loader, a parameter nobody gave a value) the values read so
        far stay, and so do the keys the code sets on the loaded dict before applying it (`c["K"] = v`);
        anything else done to it, or any other source, may have set or replaced any key, so every one
        of them is unknown. Keys written after it are exact again."""
        app.complete = False
        fx = _Fx(max([getattr(a, "lineno", 0) or 0 for a in srcs] or [0]))
        ok = bool(srcs) and all(self._deployment(a, 0, fx) for a in srcs) and not fx.wild
        if not ok:
            app.vals = {k: _soften(v) for k, v in app.vals.items()}
        for p in fx.paths:  # a config file that is in the project ships
            keys = self._repo_keys(p, app)
            if keys:
                self._file_keys(app, keys, p)
        for _o, k, v in sorted(fx.changes, key=lambda c: c[0]) if srcs else ():
            self._cfg_set(app, k, v if ok and not fx.removed else _soften(v))

    def _param_of(self, n) -> Optional[Value]:
        """`cfg` or `cfg or {}` where `cfg` is a parameter that has no value in this run."""
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            names = [x for x in n.values if not self._empty(x)]
            n = names[0] if len(names) == 1 else None
        v = self.lookup(n.id) if isinstance(n, ast.Name) else None
        return v if v is not None and isinstance(v.value, _ParamRef) else None

    def _param_fallbacks(self, name: str) -> Optional[tuple]:
        """The other values a parameter is given inside its function (`name = name or X`, `if name is
        None: name = X`, any other plain assignment) and whether all of them only replace a None.
        None when `name` is not a parameter or is bound in some other way."""
        fn = self.func_node
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        a = fn.args
        if name not in [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]:
            return None
        assigns, none_only = [], set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                    and n.targets[0].id == name:
                assigns.append(n)
            elif isinstance(n, ast.If) and len(n.body) == 1 and all(isinstance(x, ast.Pass) for x in n.orelse) \
                    and self._none_test(n.test, name):
                none_only.add(id(n.body[0]))
        targets = {id(x.targets[0]) for x in assigns}
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)) \
                    and id(n) not in targets:
                return None
        out, none = [], True
        for x in assigns:
            v = x.value
            if isinstance(v, ast.BoolOp) and isinstance(v.op, ast.Or) and isinstance(v.values[0], ast.Name) \
                    and v.values[0].id == name:
                out.extend(v.values[1:])
            else:
                out.append(v)
                none = none and id(x) in none_only
        return out, none

    @staticmethod
    def _none_test(t, name: str) -> bool:
        """`name is None` or `not name`."""
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return isinstance(t.operand, ast.Name) and t.operand.id == name
        return isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.Is) \
            and isinstance(t.left, ast.Name) and t.left.id == name and isinstance(t.comparators[0], ast.Constant) \
            and t.comparators[0].value is None

    def _param_alts(self, app: _App, v: Optional[Value], read: Callable, fallbacks=(), none_only: bool = False) -> bool:
        """A parameter used as a config source: its default and the argument at each call outside the
        tests are alternatives, joined. `read(module, node, is_default)` returns what applies one of
        them, False for one that is not part of what ships, or None when it cannot be read. If any cannot be read,
        or a call was not listed, every value is unknown (the readable ones stay in `value`) and the
        app is incomplete. False when the parameter has nothing to read."""
        srcs = self._param_sources(v) if v is not None else None
        if srcs is None or not (srcs[0] or srcs[1] or fallbacks):
            return False
        ours = srcs[0]
        if fallbacks and none_only:  # the fallback replaces a None: that source is not one of the ways it can go
            ours = [x for x in ours if not (lambda r: r.state == "const" and r.value is None)(
                read_value(self.project, x[0], x[1]))]
        got = [read(*x) for x in ours] + [read(self.modname, f, True) for f in fallbacks]
        runs = [r for r in got if r]
        if len(runs) > 1:
            self.alts(runs)
        elif runs:
            runs[0]()
        if srcs[1] or any(r is None for r in got):
            self._opaque(app)
        elif not srcs[0]:  # nothing says what the parameter is: only the fallback is known
            app.complete = False
        return True

    def _param_update(self, app: _App, attr: str, a) -> bool:
        """`update(cfg)` / `from_mapping(cfg)` with a parameter."""
        def read(mod, node, _dflt):
            v = read_value(self.project, mod, node)
            mi = self.ctx.module(mod)
            if v.state == "const" and v.value is None:
                return lambda: None  # nothing to apply, but still one of the ways it can go
            if v.state != "const" or not isinstance(v.value, dict) or mi is None                     or not all(isinstance(k, str) for k in v.value):
                return None

            def run():
                for k, x in v.value.items():
                    if attr != "from_mapping" or k.isupper():
                        self._cfg_set(app, k, Value("const", x, mi.file, getattr(node, "lineno", 0), node, mod))
            return run
        return self._param_alts(app, self._param_of(a), read)

    def _param_object(self, app: _App, arg) -> bool:
        """`from_object(config_class)` with a parameter: a project class or a dotted name. The default
        and a class a caller outside the tests passes are what ships, a development class included."""
        def read(mod, node, dflt):
            v = read_value(self.project, mod, node)
            if v.state == "const" and v.value is None:
                return lambda: None  # nothing to apply, but still one of the ways it can go
            if v.state == "const" and isinstance(v.value, str):
                return lambda: self._object_by_name(app, v.value, True) or self._opaque(app)
            d = _dotted(node)
            sym = self.project.resolve(mod, d) if d else None
            if sym is None or sym.kind != "class" or not isinstance(sym.node, ast.ClassDef):
                return None
            return lambda: self._apply_class(app, _ClassRef(sym.module, sym.node.name, sym.node), force=True)
        v, fb, none_only = None, (), False
        if isinstance(arg, ast.BoolOp) and isinstance(arg.op, ast.Or) and isinstance(arg.values[0], ast.Name):
            v, fb, none_only = self._param_of(arg.values[0]), arg.values[1:], True
        elif isinstance(arg, ast.Name):
            v = self._param_of(arg)
            cur = self.lookup(arg.id)
            if v is None and (cur is None or cur.state == "unknown"):
                got = self._param_fallbacks(arg.id)
                if got is not None:
                    v, (fb, none_only) = Value("unknown", _ParamRef(arg.id)), got
        return self._param_alts(app, v, read, fb, none_only)

    def _scope(self):
        fn = self.func_node
        return fn if isinstance(fn, _FUNCS) else self.mi.tree

    def _bindings(self, scope, name: str, parents: dict) -> list:
        """Every way `name` gets bound in `scope` (nested scopes included, which can only add ways):
        ("val", value node, statement), ("aug", statement), ("param",) or ("other",) for a binding that has
        no value to read (loop variable, `with`, import, def, unpacking)."""
        out: list = []
        for n in ast.walk(scope):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store):
                p = parents.get(id(n))
                if isinstance(p, ast.Assign) and n in p.targets:
                    out.append(("val", p.value, p))
                elif isinstance(p, ast.AnnAssign) and p.target is n:
                    if p.value is not None:
                        out.append(("val", p.value, p))
                elif isinstance(p, ast.withitem) and p.optional_vars is n:
                    out.append(("val", p.context_expr, parents.get(id(p))))
                elif isinstance(p, ast.NamedExpr) and p.target is n:
                    out.append(("val", p.value, parents.get(id(p))))
                elif isinstance(p, ast.AugAssign) and p.target is n:
                    out.append(("aug", p))
                else:
                    out.append(("other",))
            elif isinstance(n, ast.ExceptHandler) and n.name == name:
                out.append(("other",))
            elif isinstance(n, (ast.Import, ast.ImportFrom)) and any(
                    (a.asname or a.name.split(".")[0]) == name for a in n.names):
                out.append(("other",))
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name:
                out.append(("other",))
            elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name == name:
                out.append(("other",))
            elif isinstance(n, ast.MatchMapping) and n.rest == name:
                out.append(("other",))
        if isinstance(scope, _FUNCS):
            a = scope.args
            if name in [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [y for y in (a.vararg, a.kwarg) if y]]:
                out.append(("param",))
        return out

    def _name_source(self, n: ast.Name, depth: int, fx) -> bool:
        """Is a name a deployment source? Every way it is bound has to be one."""
        name = n.id
        if name in self._seen:  # its own binding refers to it: the other bindings decide
            return True
        mod = self.project.module(self.modname)
        if mod is None:
            return False
        parents = self.ctx._parents(mod)
        scope = self._scope()
        binds = self._bindings(scope, name, parents)
        if not binds and scope is not self.mi.tree:
            scope = self.mi.tree
            binds = self._bindings(scope, name, parents)
        if not binds:
            return False
        self._seen.add(name)
        try:
            for b in binds:
                if b[0] == "param":
                    p = self.entry_params.get(name)
                    ok = p is not None and isinstance(p.value, _ParamRef) and name not in ("self", "cls")
                elif b[0] == "val":
                    ok = self._deployment(b[1], depth + 1, fx)
                else:
                    ok = b[0] == "aug"
                if not ok:
                    return False
            if fx is not None:
                self._changes(name, scope, binds, parents, fx)
            return True
        finally:
            self._seen.discard(name)

    def _changes(self, name: str, scope, binds: list, parents: dict, fx) -> None:
        """What the code does to the dict `name` holds, besides reading it: keys it sets, keys it may set,
        or anything it cannot read (`fx.wild`)."""
        vals = [b for b in binds if b[0] == "val"]
        home = vals[0][2] if len(vals) == 1 and all(b[0] in ("val", "aug") for b in binds) else None
        for nd in ast.walk(scope):
            if isinstance(nd, ast.Name) and nd.id == name and not isinstance(nd.ctx, ast.Del):
                self._change(nd, parents, fx, home)

    def _change(self, node, parents: dict, fx, home) -> None:
        p = parents.get(id(node))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            if isinstance(p, ast.AugAssign) and p.target is node:
                if isinstance(p.op, ast.BitOr):
                    self._set_pairs(self._pairs_of(p.value, p), p, parents, fx, home, False)
                else:
                    fx.wild = True
            return
        if isinstance(p, ast.Attribute) and p.value is node:
            call = parents.get(id(p))
            call = call if isinstance(call, ast.Call) and call.func is p else None
            if p.attr in _DICT_READS:
                return
            if p.attr in ("pop", "popitem", "clear", "__delitem__"):
                fx.removed = True
                return
            if call is not None and p.attr == "update":
                pairs, bad = self._update_pairs("update", call)
                if any(not self._deployment(b, 1, fx) for b in bad):
                    fx.wild = True
                self._set_pairs(pairs, call, parents, fx, home, False)
            elif call is not None and p.attr == "setdefault" and call.args and _str_const(call.args[0]) is not None:
                v = self.stamp(self.ev(call.args[1]) if len(call.args) > 1 else Value("const", None), call, call)
                self._set_pairs([(_str_const(call.args[0]), v)], call, parents, fx, home, True)
            else:
                fx.wild = True
            return
        if isinstance(p, ast.Subscript) and p.value is node:
            if isinstance(p.ctx, ast.Load):
                return
            a = parents.get(id(p))
            key = _str_const(p.slice)
            if isinstance(p.ctx, ast.Store) and isinstance(a, ast.Assign) and a.targets == [p] and key is not None:
                self._set_pairs([(key, self.stamp(self.ev(a.value), a.value, a))], a, parents, fx, home, False)
            elif isinstance(p.ctx, ast.Del):
                fx.removed = True
            else:
                fx.wild = True
            return
        if isinstance(p, (ast.Starred, ast.keyword)):
            p = parents.get(id(p))
        if isinstance(p, ast.Call) and p.func is not node:
            f = p.func
            if (isinstance(f, ast.Attribute) and f.attr in ("update", "from_mapping")) or (
                    isinstance(f, ast.Name) and f.id in _SAFE_CALLS and not self.shadowed(f.id)) or \
                    self.ctx.is_library_call(self.modname, f, self.shadowed):
                return
            fx.wild = True
            return
        if isinstance(p, ast.Dict) and node in p.values and p.keys[p.values.index(node)] is None:
            return
        if isinstance(p, (ast.BoolOp, ast.IfExp)) and not (isinstance(p, ast.IfExp) and p.test is node):
            self._change(p, parents, fx, home)
            return
        if isinstance(p, (ast.Compare, ast.Return, ast.UnaryOp, ast.FormattedValue, ast.Expr, ast.Assert, ast.JoinedStr)) \
                or (isinstance(p, (ast.If, ast.While, ast.IfExp)) and p.test is node) \
                or (isinstance(p, (ast.For, ast.AsyncFor, ast.comprehension)) and p.iter is node):
            return
        if isinstance(p, (ast.Assign, ast.AnnAssign)) and p.value is node and all(
                isinstance(t, ast.Name) and t.id == getattr(node, "id", None) for t in (
                    p.targets if isinstance(p, ast.Assign) else [p.target])):
            return  # `c = c or x`: that binding is read with the others
        fx.wild = True  # an alias, a container, a project call: it may be changed through that

    def _set_pairs(self, pairs, st, parents: dict, fx, home, soft: bool) -> None:
        """Record keys set by the statement around `st`: exact only when it runs unconditionally after the
        one binding of the dict and before the call that applies it."""
        if pairs is None:
            fx.wild = True
            return
        stmt, nested = st, False
        while stmt is not None and not isinstance(stmt, ast.stmt):
            nested = nested or isinstance(stmt, (ast.Lambda,) + _COMPS)
            stmt = parents.get(id(stmt))
        anc = home  # the binding may sit inside `with` blocks, which always run
        while isinstance(parents.get(id(anc)), (ast.With, ast.AsyncWith)):
            anc = parents.get(id(anc))
        par = parents.get(id(stmt)) if stmt is not None else None
        sure = (not soft and not nested and home is not None and par is not None and par is parents.get(id(anc))
                and getattr(home, "lineno", 0) < getattr(stmt, "lineno", 0) <= fx.line
                and any(isinstance(lst := getattr(par, f, None), list) and stmt in lst and anc in lst
                        for f in ("body", "orelse", "finalbody")))
        order = (getattr(stmt, "lineno", 0), getattr(stmt, "col_offset", 0))
        for k, v in pairs:
            fx.changes.append((order, k, v if sure else _soften(v)))

    def _loader_paths(self, n: ast.Call, q: str, parents: dict) -> list:
        """The path arguments of the files a loader call reads: `open(...)` given to it (or bound to a
        name it is given, as `with open(p) as f`), and the path of `dotenv_values(path)`."""
        out: list = []
        if q.startswith("dotenv") and n.args:
            out.append(n.args[0])
        for a in list(n.args) + [k.value for k in n.keywords]:
            a = a.value if isinstance(a, ast.Starred) else a
            while isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr in ("read", "read_text"):
                a = a.func.value
            nodes = [a]
            if isinstance(a, ast.Name):
                nodes = [b[1] for b in self._bindings(self._scope(), a.id, parents) if b[0] == "val"]
            for x in nodes:
                if isinstance(x, ast.Call) and self.qual(x.func) in ("open", "io.open"):
                    p = x.args[0] if x.args else next((k.value for k in x.keywords if k.arg == "file"), None)
                    if p is not None:
                        out.append(p)
        return out

    def _repo_keys(self, node, app: _App) -> Optional[set]:
        """The upper-case words of a config file that is in the project, found by its path: the project
        root, the folder of this module, the folder of the app, and an `instance` folder in each. None when
        the path cannot be read, leads outside the project or names no file. The file is not parsed or run.
        The path is scanned text: one that could reach outside the project is refused before any call."""
        v = self.ev(node)
        if v.state != "const" or not isinstance(v.value, str) or not v.value:
            return None
        root = Path(self.project.root).resolve()
        dirs = [root]
        for f in (self.file, app.file):
            dirs.append(root.joinpath(*[x for x in f.split("/")[:-1] if x]))
        written = root_spellings(self.project)
        paths = [local_path(root, d, v.value, written) for d in dirs + [d / "instance" for d in dirs]]
        if all(p is None for p in paths):
            refuse(self.project, self.file, getattr(node, "lineno", 0) or 0, v.value)
        found = None
        for path in filter(None, paths):
            try:
                cand = path.resolve()
                cand.relative_to(root)
                if not cand.is_file() or cand.stat().st_size > 2_000_000:
                    continue
                text = cand.read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                continue
            found = (found or set()) | set(_UPPER_WORD.findall(text))
        return found

    def _file_keys(self, app: _App, keys: set, node) -> None:
        """A config file that ships: every key it names may be set by it."""
        for k in sorted(keys):
            cur = app.vals.get(k)
            self._cfg_set(app, k, _soften(cur) if cur is not None else Value(
                "unknown", None, self.file, getattr(node, "lineno", 0) or 0, node, self.modname))

    def _deployment(self, n, depth: int = 0, fx=None) -> bool:
        """Does a config source that cannot be read come only from the deployment: the environment,
        a library file or config loader, or a parameter that nothing gave a value? An empty dict or
        None beside it adds nothing; any readable or project-made part makes it something else."""
        if depth > 5:
            return False
        if isinstance(n, (ast.Starred, ast.keyword)):
            n = n.value
        if isinstance(n, ast.Constant):
            return n.value is None
        if isinstance(n, ast.Dict):
            return all(k is None and self._deployment(v, depth + 1, fx) for k, v in zip(n.keys, n.values))
        if isinstance(n, ast.BoolOp):
            return all(self._deployment(v, depth + 1, fx) or self._empty(v) for v in n.values)
        if isinstance(n, ast.IfExp):
            return all(self._deployment(v, depth + 1, fx) or self._empty(v) for v in (n.body, n.orelse))
        if isinstance(n, ast.DictComp):
            return all(self._deployment(g.iter, depth + 1, fx) for g in n.generators) and not any(
                isinstance(x, ast.Constant) and x.value is not None for x in ast.walk(n.key)) and not any(
                isinstance(x, ast.Constant) and x.value is not None for x in ast.walk(n.value))
        if isinstance(n, (ast.Subscript, ast.Attribute)):
            return self.qual(n) == "os.environ" or self._deployment(n.value, depth + 1, fx)
        if isinstance(n, ast.Name):
            if self.qual(n) == "os.environ":
                return True
            v = self.lookup(n.id)
            if v is None:
                return False
            if v.state == "env":
                return True
            return v.state == "unknown" and self._name_source(n, depth, fx)
        if isinstance(n, ast.Call):
            q = self.qual(n.func)
            if q in _DEPLOYMENT_LOADERS:
                if fx is not None and (mod := self.project.module(self.modname)) is not None:
                    fx.paths.extend(self._loader_paths(n, q, self.ctx._parents(mod)))
                inline = q.endswith("loads") or q.startswith("yaml.")  # these take the text itself
                return not (inline and n.args and isinstance(n.args[0], ast.Constant)
                            and isinstance(n.args[0].value, str))
            if q in _DEPLOYMENT_SOURCES:
                return True
            if q in ("dict", "copy.copy", "copy.deepcopy"):
                return not any(k.arg is not None for k in n.keywords) and all(
                    self._deployment(a, depth + 1, fx) for a in list(n.args) + [k for k in n.keywords]) and bool(n.args)
            f = n.func
            return isinstance(f, ast.Attribute) and f.attr in _DEPLOYMENT_METHODS and self._deployment(f.value, depth + 1, fx)
        return False

    @staticmethod
    def _empty(n) -> bool:
        return (isinstance(n, ast.Dict) and not n.keys) or (isinstance(n, ast.Constant) and n.value is None) or (
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "dict" and not n.args
            and not n.keywords)

    def _env_default(self, arg) -> Optional[str]:
        """The default of `os.environ.get("X", "pkg.Config")`, `os.getenv("X", ...)` and `os.getenv("X") or
        "pkg.Config"`, when it is readable."""
        first = arg.values[0] if isinstance(arg, ast.BoolOp) and isinstance(arg.op, ast.Or) else arg
        if not isinstance(first, ast.Call) or self.qual(first.func) not in (
                "os.environ.get", "os.getenv", "environ.get", "decouple.config"):
            return None
        v = self.ev(arg)
        return v.value if v.state == "const" and isinstance(v.value, str) else None

    def _object_by_name(self, app: _App, s: str, force: bool = False) -> bool:
        """`from_object("pkg.module")` or `from_object("pkg.module.Class")`; False when it cannot be read."""
        m = self.project.module(s)
        if m is not None:
            self._apply_module(app, m, force)
            return True
        mod, _, attr = s.rpartition(".")
        m = self.project.module(mod) if mod else None
        tmi = self.ctx.module(m.name) if m is not None else None
        if tmi is None:
            return False
        if not force and (pyenv.is_dev_module(m.pf.rel) or pyenv.is_dev_class(attr)):
            return True
        v = self.vals.get(attr) if tmi is self.mi and not tmi.done else tmi.val(attr) if tmi.done else None
        if v is not None and isinstance(v.value, _ClassRef):
            self._apply_class(app, v.value, force=force)
            return True
        return False

    def _from_object(self, app: _App, c: ast.Call) -> None:
        arg = c.args[0] if len(c.args) == 1 and not c.keywords and not isinstance(c.args[0], ast.Starred) else None
        if arg is None:
            self._opaque(app)
            return
        s = _str_const(arg)
        if s is not None:
            if not self._object_by_name(app, s):
                self._opaque(app)
            return
        if isinstance(arg, (ast.Name, ast.BoolOp)) and self._param_object(app, arg):
            return
        d = self._env_default(arg)
        if d is not None:  # what ships when the variable is not set; the deployment may select another
            if not self._object_by_name(app, d, True):
                self._opaque(app)
            app.complete = False
            return
        picks = self._dict_pick(arg) if isinstance(arg, ast.Subscript) else None
        if picks is not None:
            if picks:
                self._apply_picks(app, picks)
            else:
                self._opaque(app)  # a literal key that is not in the dict
            return
        m = self._module_of(arg) if isinstance(arg, (ast.Name, ast.Attribute)) else None
        v = self.ev(arg)
        p = v.value
        inst = isinstance(p, _InstRef)
        if inst:
            p = p.cls
        if isinstance(p, _ClassRef):
            self._apply_class(app, p, inst)
        elif m is not None and not isinstance(p, _Ref):
            self._apply_module(app, m)
        else:
            self._opaque(app, arg)

    # -- extensions and calls that receive an app --

    def _app_values(self, c: ast.Call) -> tuple:
        """The apps passed as arguments, the apps whose config is passed, and whether an
        argument that looks like an app could not be linked."""
        apps, cfgs, other, current = [], [], False, False
        for a in list(c.args) + [k.value for k in c.keywords]:
            if isinstance(a, ast.Starred):
                a = a.value
            if not isinstance(a, (ast.Name, ast.Attribute, ast.Call)):
                continue
            p = self.ev(a).value
            if isinstance(p, (_AppRef, _WrapRef)):
                apps.append(self.ctx.apps[p.key])
            elif isinstance(p, _CfgRef):
                cfgs.append(self.ctx.apps[p.key])
            elif isinstance(p, _ParamRef) and self.standalone:
                self.param_events = True
            elif isinstance(p, (_CurrentApp, _CurrentCfg)):
                current = True
            elif not isinstance(p, _Ref) and isinstance(a, (ast.Name, ast.Attribute)) and self._appish(a):
                other = True
        return apps, cfgs, other, current

    def _has_current(self, c: ast.Call) -> bool:
        return any(isinstance(self.ev(a.value if isinstance(a, ast.Starred) else a).value, (_CurrentApp, _CurrentCfg))
                   for a in list(c.args) + [k.value for k in c.keywords])

    def _obj_name(self, v: Value) -> str:
        p = v.value
        if isinstance(p, _ObjRef):
            return p.qualified
        if isinstance(p, _ClassRef):
            return f"{p.module}.{p.name}"
        if isinstance(p, _InstRef):
            return f"{p.cls.module}.{p.cls.name}"
        return ""

    def _wrapped(self, n: ast.Call, q: str):
        if not q.rsplit(".", 1)[-1].endswith("Middleware"):
            return None
        apps = [a for a in self._app_values(n)[0] if a.kind != "flask"]
        return _WrapRef(apps[0].key) if apps else None

    def _class_symbol(self, cref: _ClassRef):
        sym = self.project.symbols(cref.module).get(cref.name)
        return sym if sym is not None and sym.kind == "class" else None

    def _follow_method(self, payload, attr: str, c: ast.Call) -> Optional[bool]:
        """Run the project method `attr` of an instance (or of an app built from a project class)
        with this call's arguments. None when there is no such method; False when it cannot be run."""
        if isinstance(payload, _InstRef):
            cref = payload.cls
        elif isinstance(payload, _AppRef):
            cref = self.ctx.apps[payload.key].cls
        else:
            return None
        sym = self._class_symbol(cref) if cref is not None else None
        m = find_method(self.project, sym, attr) if sym is not None else None
        if m is None:
            return None
        owner = enclosing_class(self.project, m)
        w = self.inline_call(_FuncRef(m.module, attr, m.node), c, Value("unknown", payload, self.file, c.lineno, c,
                                                                       self.modname),
                             owner.node if owner is not None else None)
        return w is not None

    def _follow_class_method(self, cref: _ClassRef, attr: str, c: ast.Call) -> Optional[bool]:
        """`Cls.attr(args)` for a static or class method of a project class."""
        sym = self._class_symbol(cref)
        m = find_method(self.project, sym, attr) if sym is not None else None
        if m is None:
            return None
        deco = {d.id for d in m.node.decorator_list if isinstance(d, ast.Name)}
        owner = enclosing_class(self.project, m)
        selfv = Value("unknown", cref, self.file, c.lineno, c, self.modname) if "classmethod" in deco else None
        if "staticmethod" not in deco and selfv is None:
            return None  # an instance method called on the class
        w = self.inline_call(_FuncRef(m.module, attr, m.node), c, selfv,
                             owner.node if owner is not None and selfv is not None else None)
        return w is not None

    def _follow_init(self, cref: _ClassRef, c: ast.Call) -> bool:
        """`Cls(app)`: run the project `__init__` with the app, so what it stores on `self` is known."""
        return bool(self._follow_method(_InstRef(cref), "__init__", c))

    def _is_library(self, f) -> bool:
        return self.ctx.is_library_call(self.modname, f, self.shadowed)

    def _library_callee(self, f) -> bool:
        """A call to a builtin that only reads its arguments, or to something imported from outside the project."""
        if isinstance(f, ast.Name):
            return (f.id in _BENIGN_CALLS and not self.shadowed(f.id) and self.qual(f) == f.id) or self._is_library(f)
        if isinstance(f, ast.Attribute):
            return isinstance(self.ev(f.value).value, _ObjRef) or self._is_library_chain(f.value) or self._is_library(f)
        return False

    def _is_library_chain(self, expr) -> bool:
        """`celery.conf`, `Instrumentator().instrument(app)`: a chain that starts at a library object."""
        while isinstance(expr, (ast.Attribute, ast.Call, ast.Subscript)):
            expr = expr.func if isinstance(expr, ast.Call) else expr.value
        if not isinstance(expr, ast.Name):
            return False
        v = self.lookup(expr.id)
        return (v is not None and isinstance(v.value, _ObjRef)) or self._is_library(expr)

    def _init_app(self, c: ast.Call) -> None:
        apps, _cfgs, other, current = self._app_values(c)
        if other or current:
            self.ctx.unresolved.add("flask")
        if isinstance(c.func.value, ast.Subscript):
            picks = self._dict_pick(c.func.value)
            if picks is not None:  # `config[name].init_app(app)`: run it for every class that can be picked
                ok = [True]

                def run(cref=None):
                    self._inl.clear()  # each alternative runs the call afresh
                    ok[0] = ok[0] and bool(self._follow_class_method(cref, "init_app", c))
                if len(picks) > 1:
                    self.alts([(lambda cr=cr: run(cr)) for cr, _f in picks])
                elif picks:
                    run(picks[0][0])
                if not ok[0]:
                    for app in apps:
                        app.complete = False
                return
        base = self.ev(c.func.value)
        name = self._obj_name(base)
        followed = self._follow_method(base.value, "init_app", c) if isinstance(base.value, _InstRef) else None
        for app in apps:
            if app.kind != "flask":
                continue
            if name:
                app.ext.add(name)
            if not name or followed is False or (isinstance(base.value, _InstRef) and followed is None):
                app.complete = False

    def _app_args(self, c: ast.Call) -> None:
        apps, cfgs, other, current = self._app_values(c)
        holders = apps + [a for a in cfgs if a not in apps]
        f = c.func
        p = self._callee_payload(f) if isinstance(f, (ast.Name, ast.Attribute)) else None
        if current and not self._library_callee(f):
            other = True  # `current_app` handed to anything but a library call may be written through
        if not holders:
            if other:
                self.ctx.unresolved.update(("flask", "asgi"))
            if isinstance(p, _FuncRef):
                mi2 = self.ctx.module(p.module)
                if mi2 is not None and mi2.done:
                    info = self.ctx.func_info(p)
                    if info.param_events:
                        self.ctx.unresolved.update(("flask", "asgi"))
                        for key, val in info.param_writes:
                            self.ctx.unlinked.append(("flask", key, val, mi2.file))
                            self.ctx.unlinked.append(("asgi", key if key == "*" else key.lower(), val, mi2.file))
                    if self._has_current(c):
                        self.inline_call(p, c)  # what it writes through `current_app`
                elif mi2 is not None:
                    self.inline_call(p, c)  # same module, still running: run it with these arguments
            return
        if isinstance(p, _FuncRef):
            if self.inline_call(p, c) is None:
                for a in holders:
                    a.complete = False
            return
        q = self.qual(f)
        if q == "getattr" and len(c.args) >= 2 and _str_const(c.args[1]) is None:
            for a in holders:
                a.complete = False  # an attribute chosen at run time: may be the config
            return
        if isinstance(p, _ClassRef):
            q = f"{p.module}.{p.name}"
            if not self._follow_init(p, c):
                for a in holders:
                    a.complete = False
        elif isinstance(f, ast.Attribute):
            base = self.ev(f.value).value
            if isinstance(base, (_AppRef, _CfgRef)):
                return  # a method of the app (mount, register_blueprint...) or of a project subclass
            if isinstance(base, _InstRef):
                if not self._follow_method(base, f.attr, c):
                    for a in holders:
                        a.complete = False
                return
            if isinstance(base, _ObjRef) or self._is_library_chain(f.value):
                return  # a method of a library object
        elif q in _BENIGN_CALLS:
            return
        if isinstance(p, _ClassRef) or self._is_library(f):
            if q.rsplit(".", 1)[-1][:1].isupper():
                for a in apps:
                    if a.kind == "flask":
                        a.ext.add(q)
                    elif q.rsplit(".", 1)[-1].endswith("Middleware"):
                        self._wrap_mw(a, c)
        elif not isinstance(f, ast.Attribute) or not isinstance(self.ev(f.value).value, (_InstRef, _ObjRef)):
            for a in holders:
                a.complete = False
        if other:
            self.ctx.unresolved.add("flask")

    # -- uses of a tracked app or config that are not calls --

    def _escapes(self, roots: list, owner=None) -> None:
        """A tracked app or config stays trusted only while every use is a known-safe one (a call
        that receives it is followed by `_app_args`). Any other use makes its app incomplete."""
        for r in roots:
            parents = None
            for n in ast.walk(r):
                t = type(n)
                if t is ast.Name:
                    v = self.lookup(n.id) if isinstance(n.ctx, ast.Load) else None
                elif t is ast.Attribute and self.cls_node is not None and isinstance(n.value, ast.Name) \
                        and n.value.id == self.self_name and isinstance(n.ctx, ast.Load):
                    v = self.ev(n)
                elif t is ast.Call and isinstance(n.func, ast.Name) and (
                        n.func.id == "getattr" or isinstance(self._callee_payload(n.func), _FuncRef)):
                    v = self.ev(n)
                else:
                    continue
                pl = v.value if v is not None else None
                if not isinstance(pl, (_AppRef, _CfgRef, _WrapRef)):
                    continue
                if parents is None:
                    parents = {id(c): x for x in ast.walk(r) for c in ast.iter_child_nodes(x)}
                    if owner is not None:
                        parents[id(r)] = owner
                if self._unsafe_use(n, isinstance(pl, _CfgRef), parents, r, isinstance(pl, _WrapRef)):
                    self.ctx.apps[pl.key].complete = False

    def _unsafe_use(self, n, cfg: bool, parents: dict, root, wrapper: bool = False) -> bool:
        in_lambda, a = False, parents.get(id(n))
        while a is not None and a is not root:
            in_lambda = in_lambda or isinstance(a, ast.Lambda)
            a = parents.get(id(a))
        p = parents.get(id(n))
        if isinstance(p, ast.Attribute) and p.value is n:
            gp = parents.get(id(p))
            called = isinstance(gp, ast.Call) and gp.func is p
            if wrapper:
                return False  # a method of the wrapper is not a method of the app
            if cfg:
                bad = not (called and (p.attr in _CFG_READS or p.attr in _CFG_METHODS))
            elif p.attr == "config":
                return self._unsafe_use(p, True, parents, root)
            elif isinstance(p.ctx, (ast.Store, ast.Del)):
                bad = p.attr not in _APP_STORES and p.attr not in _FLASK_PROPS and p.attr != "config"
            elif p.attr in _APP_UNSAFE_READS:
                bad = True
            elif called:
                bad = p.attr not in _APP_METHODS and not self._has_project_method(n, p.attr)
            else:
                bad = False
            return bad or (in_lambda and not (cfg and called and p.attr in _CFG_READS))
        if isinstance(p, ast.Subscript) and p.value is n:
            return not cfg or (in_lambda and not isinstance(p.ctx, ast.Load))
        if cfg and isinstance(p, ast.AugAssign) and p.target is n and isinstance(p.op, ast.BitOr):
            return False  # `app.config |= {...}`, read by `_attr_store`
        if in_lambda:
            return True
        if isinstance(p, ast.keyword):
            return False  # a call argument: followed by `_app_args`
        if isinstance(p, ast.Starred):
            return not isinstance(parents.get(id(p)), ast.Call)
        if isinstance(p, ast.Call):
            return False
        if isinstance(p, (ast.Return, ast.Yield, ast.YieldFrom, ast.Expr, ast.Await, ast.Compare, ast.FormattedValue,
                          ast.Assert, ast.NamedExpr, ast.withitem)) or (
                isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)) or (
                isinstance(p, (ast.If, ast.While)) and p.test is n):
            return False
        if isinstance(p, (ast.For, ast.comprehension)) and p.iter is n:
            return not cfg
        if isinstance(p, (ast.Assign, ast.AnnAssign)) and p.value is n:
            return not all(isinstance(t, ast.Name) or (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                                                       and t.value.id == self.self_name)
                           for t in (p.targets if isinstance(p, ast.Assign) else [p.target]))
        if isinstance(p, (ast.Tuple, ast.List)):  # `a, b = app, x`
            gp = parents.get(id(p))
            return not (isinstance(gp, ast.Assign) and gp.value is p and len(gp.targets) == 1
                        and isinstance(gp.targets[0], (ast.Tuple, ast.List))
                        and len(gp.targets[0].elts) == len(p.elts)
                        and all(isinstance(t, ast.Name) for t in gp.targets[0].elts))
        return True

    def _has_project_method(self, n, attr: str) -> bool:
        v = self.lookup(n.id) if isinstance(n, ast.Name) else self.ev(n)
        pl = v.value if v is not None else None
        if not isinstance(pl, _AppRef):
            return False
        cref = self.ctx.apps[pl.key].cls
        sym = self._class_symbol(cref) if cref is not None else None
        return sym is not None and find_method(self.project, sym, attr) is not None

    # -- ASGI --

    def _cls_name(self, expr) -> str:
        if not _dotted(expr):
            return ""
        return self._obj_name(self.ev(expr)) or self.qual(expr) or _dotted(expr)

    def _mw(self, app: _App, cls_expr, keywords: list, extra_pos: bool, line: int, st) -> None:
        name = self._cls_name(cls_expr) if cls_expr is not None else ""
        kws = {}
        for k in keywords:
            if k.arg is None:
                app.complete = False
            else:
                kws[k.arg] = self.stamp(self.ev(k.value), k.value, k.value)
        if not name or extra_pos:
            app.complete = False
        if name:
            site = (name, self.file, line)
            if not any((m.qualified, m.file, m.line) == site for m in app.mws):
                app.mws.append(AsgiMiddleware(name, kws, self.file, line))

    def _is_app_value(self, node, app: _App) -> bool:
        if not isinstance(node, (ast.Name, ast.Attribute, ast.Call)):
            return False
        p = self.ev(node).value
        return isinstance(p, (_AppRef, _WrapRef)) and p.key == app.key

    def _wrap_mw(self, app: _App, c: ast.Call) -> None:
        """`Middleware(app, **options)` called directly: the app is wrapped by that middleware."""
        kws = [k for k in c.keywords if not self._is_app_value(k.value, app)]
        extra = any(isinstance(a, ast.Starred) or not self._is_app_value(a, app) for a in c.args)
        self._mw(app, c.func, kws, extra, c.lineno, c)

    def _asgi_add(self, recv, c: ast.Call) -> None:
        app = self._link(recv, "asgi")
        if app is not None:
            cls = c.args[0] if c.args and not isinstance(c.args[0], ast.Starred) else next(
                (k.value for k in c.keywords if k.arg == "middleware_class"), None)
            self._mw(app, cls, [k for k in c.keywords if k.arg != "middleware_class"], len(c.args) > 1,
                     c.lineno, c)

    def _asgi_decorator(self, d: ast.Call, fn) -> None:
        app = self._link(d.func.value, "asgi")
        if app is not None:
            t = self.ev(d.args[0]) if d.args else self.unk(d)
            kws = {"type": self.stamp(t, d, fn)}
            name = f"{self.modname}.{fn.name}"
            if not any((m.qualified, m.file, m.line) == (name, self.file, fn.lineno) for m in app.mws):
                app.mws.append(AsgiMiddleware(name, kws, self.file, fn.lineno))

    def _asgi_ctor(self, app: _App, n: ast.Call) -> None:
        nodes: dict = {}
        if app.kind == "starlette":
            for i, a in enumerate(n.args):
                if isinstance(a, ast.Starred) or i >= len(_STARLETTE_POS):
                    app.complete = False
                    break
                nodes[_STARLETTE_POS[i]] = a
        elif n.args:
            app.complete = False
        for k in n.keywords:
            if k.arg is None:
                app.complete = False
            else:
                nodes[k.arg] = k.value
        for name, node in nodes.items():
            app.kwargs[name] = self.stamp(self.ev(node), node, node)
        mw = nodes.get("middleware")
        if mw is None:
            return
        if not isinstance(mw, (ast.List, ast.Tuple)):
            if not (isinstance(mw, ast.Constant) and mw.value is None):
                app.complete = False
            return
        for e in mw.elts:
            q = self.qual(e.func) if isinstance(e, ast.Call) else ""
            if not (q.rsplit(".", 1)[-1] == "Middleware" and q.startswith(("starlette", "fastapi"))) or not e.args \
                    or isinstance(e.args[0], ast.Starred):
                app.complete = False
                continue
            self._mw(app, e.args[0], e.keywords, len(e.args) > 1, e.lineno, e)

    # -- statements --

    def _list_change(self, c) -> Optional[tuple]:
        """(name, value before, value after) for `NAME.append/extend/insert/remove(...)` as a
        top-level module statement on a readable list this module owns (built here or brought in by
        a star import, held under no other name); None where the result is not certain."""
        if self.kind != "module" or self.inline or self.nest != 1 or self.cond or not isinstance(c, ast.Call):
            return None
        f = c.func
        if not (isinstance(f, ast.Attribute) and f.attr in _LIST_CHANGES and isinstance(f.value, ast.Name)):
            return None
        name, args = f.value.id, c.args
        cur = self.vals.get(name)
        if cur is None or self._look(name) is not cur or c.keywords or len(args) != (2 if f.attr == "insert" else 1) \
                or any(isinstance(a, ast.Starred) for a in args):
            return None
        # a partial list is computed only when what is missing are environment reads
        old = cur.value if cur.state == "const" else \
            cur.full if cur.partial and not _has_unreadable(cur.full) else None
        if not isinstance(old, list) or (cur.module != self.modname and self.starred.get(name) is not cur) \
                or any(k != name and v.value is cur.value for k, v in self.vals.items()):
            return None
        new = list(old)
        if f.attr == "extend":
            if not isinstance(args[0], (ast.List, ast.Tuple)):
                return None
            v = self.ev(args[0])
            items = v.value if v.state == "const" else v.full if v.partial else None
            if items is None:
                return None
            new.extend(items)
        elif f.attr == "remove":
            v = self.ev(args[0])
            if v.state != "const" or v.value not in new:
                return None
            new.remove(v.value)
        else:
            v = self.ev(args[-1])
            item = v.value if v.state == "const" else self._slot(v)
            if f.attr == "append":
                new.append(item)
            else:
                i = self.ev(args[0])
                literal = isinstance(args[0], (ast.Constant, ast.UnaryOp))
                if not literal or i.state != "const" or type(i.value) is not int:
                    return None
                new.insert(i.value, item)
        ok = not _has_placeholder(new)
        out = new if ok else [x for x in new if not _has_placeholder(x)]
        if len(new) > _MAX_LEN or _too_big(new):
            return None
        after = Value("const" if ok else "unknown", out, full=None if ok else new, partial=not ok)
        return name, cur, after

    def _skipped_changes(self, stmts: list) -> None:
        """Lists a branch changes in place when it is skipped only on the production assumption
        (its condition could not be read): the list is not known."""
        for s in stmts:
            for n in ast.walk(s):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _MUT \
                        and isinstance(n.func.value, ast.Name):
                    cur = self.vals.get(n.func.value.id)
                    if cur is not None and (cur.partial or isinstance(cur.value, list)):
                        self.set(n.func.value.id, self.unk(n))

    def s_expr(self, s) -> None:
        change = self._list_change(s.value)
        self._computed = s.value if change else None
        self.effects([s.value], s)
        self._computed = None
        if change:
            name, before, after = change
            if self.vals.get(name) is before:  # nothing else in the statement touched it
                self.bind(name, after, s.value, s)

    def target(self, t, vnode, v: Optional[Value], st) -> None:
        if isinstance(t, ast.Name):
            self.bind(t.id, v if v is not None else self.unk(st), vnode, st)
        elif isinstance(t, ast.Starred):
            self.target(t.value, vnode, None, st)
        elif isinstance(t, (ast.Tuple, ast.List)):
            vals = nodes = None
            plain = not any(isinstance(e, ast.Starred) for e in t.elts)
            if plain and isinstance(vnode, (ast.Tuple, ast.List)) and len(vnode.elts) == len(t.elts) \
                    and not any(isinstance(e, ast.Starred) for e in vnode.elts):
                nodes = vnode.elts
                vals = [self.ev(e) for e in nodes]
            elif plain and v is not None and v.state == "const" and isinstance(v.value, (list, tuple)) \
                    and len(v.value) == len(t.elts):
                nodes = [vnode] * len(t.elts)
                vals = [self.const(x, vnode) for x in v.value]
            for i, e in enumerate(t.elts):
                self.target(e, nodes[i] if nodes else vnode, vals[i] if vals else None, st)
        elif isinstance(t, ast.Attribute):
            self._attr_store(t, vnode, v, st)
        elif isinstance(t, ast.Subscript):
            if self.kind == "module" and not self.cond and self.is_environ(t.value) \
                    and v is not None:
                k = self._const_str(t.slice)
                if k is not None:
                    self.envw[k] = (id(st), v.value if v.state == "const" else None)
            self._subscript_store(t, vnode, v, st, False)

    def _subscript_store(self, t: ast.Subscript, vnode, v: Optional[Value], st, aug: bool) -> None:
        if self._is_config(t.value):
            k = _str_const(t.slice)
            val = None if v is None or aug else self.stamp(v, vnode, st)
            app = self._config_app(t.value, lambda: [(k or "*", val)])
            if app is None:
                return
            if k is None:
                self._opaque(app)
            elif aug and v is None and vnode is not None:
                cur = app.vals.get(k)
                r = self._arith(st, st.op, cur, self.ev(vnode)) if cur is not None else self.unk(st)
                self._cfg_set(app, k, self.stamp(r, vnode, st))
            elif v is None or aug:
                self._cfg_set(app, k, self.unk(st))
            else:
                self._cfg_set(app, k, self.stamp(v, vnode, st))
            return
        self.mutated(_root_name(t), st)

    def _attr_store(self, t: ast.Attribute, vnode, v: Optional[Value], st) -> None:
        attr = t.attr
        if self.cls_node is not None and isinstance(t.value, ast.Name) and t.value.id == self.self_name:
            if self.self_store is not None:
                val = self.stamp(v, vnode, st) if v is not None and not self.cond else self.unk(st)
                self.self_store[attr] = val if attr not in self.self_store or _same(self.self_store[attr], val) \
                    else _unk(val)
            if not isinstance(v.value if v is not None else None, _ParamRef):
                self.ctx.attr_assign.setdefault((id(self.cls_node), attr), []).append(
                    v.value if v is not None else None)
        if attr not in _FLASK_PROPS and attr != "config":
            return
        val = self.stamp(v if v is not None else self.unk(st), vnode, st)
        app = self._link(t.value, "any" if attr == "debug" else "flask", named=True,
                         writes=lambda: [(_FLASK_PROPS.get(attr, "*"), val if attr != "config" else None)])
        if app is None:
            return
        if app.kind != "flask":
            app.kwargs["debug"] = val  # the only property an ASGI app maps onto a constructor argument
        elif attr == "config" and isinstance(st, ast.AugAssign) and isinstance(st.op, ast.BitOr):
            pairs = self._pairs_of(st.value, st)  # `app.config |= {...}` is an update
            if pairs is None:
                self._opaque(app, st.value)
            else:
                for k, x in pairs:
                    self._cfg_set(app, k, x)
        elif attr == "config":
            app.complete = False
        else:
            self._cfg_set(app, _FLASK_PROPS[attr], val)

    def s_assign(self, s) -> None:
        self.effects([s])
        if isinstance(s, ast.AnnAssign):
            if s.value is None:
                return
            targets = [s.target]
        else:
            targets = s.targets
        v = self.ev(s.value)
        for t in targets:
            self.target(t, s.value, v, s)

    def s_augassign(self, s) -> None:
        self.effects([s])
        t = s.target
        if isinstance(t, ast.Name):
            cur = self.lookup(t.id)
            rhs = self.ev(s.value)
            self.bind(t.id, self._arith(s, s.op, cur, rhs) if cur is not None else self.unk(s), s.value, s)
        elif isinstance(t, ast.Subscript):
            self._subscript_store(t, s.value, None, s, True)
        elif isinstance(t, ast.Attribute):
            self._attr_store(t, s.value, None, s)

    def s_delete(self, s) -> None:
        self.effects([s])
        for t in s.targets:
            if isinstance(t, ast.Name):
                self.unknown_name(t.id, s)
            elif isinstance(t, ast.Subscript):
                self._subscript_store(t, None, None, s, False)

    def s_return(self, s) -> None:
        if s.value is not None:
            self.effects([s.value], s)
            self.returns.append(self.ev(s.value))
        else:
            self.returns.append(self.const(None, s))

    def s_simple(self, s) -> None:
        exprs = [x for x in (getattr(s, "exc", None), getattr(s, "test", None), getattr(s, "msg", None)) if x is not None]
        self.effects(exprs, s)

    def s_import(self, s) -> None:
        for a in s.names:
            bound = a.asname or a.name.split(".")[0]
            if bound in self.vals:
                self.set(bound, self.unk(s))

    def s_importfrom(self, s) -> None:
        if s.module == "__future__":
            return
        absn = pyenv.abs_import(self.mi.module, s)
        target = self.project.module_for_import(self.modname, absn) if absn else None
        dev = target is not None and pyenv.is_dev_settings(target.pf.rel)
        if dev and self.kind == "module" and self.cond:
            # a dev module imported in a try or a condition: its values are not applied (they do not
            # ship), but the import may add or replace names
            self.incomplete = True
            return
        if any(a.name == "*" for a in s.names):
            tmi = self.ctx.module(target.name) if target is not None else None
            if target is None and absn and pyenv.is_dev_settings(absn.replace(".", "/") + ".py"):
                self.incomplete = True  # a local settings module that is not part of the project
                return
            if tmi is None or tmi is self.mi or not tmi.done:
                self.havoc(s)  # external, unresolved or cyclic: may redefine anything
                return
            for k, v in tmi.exported().items():
                self.set(k, v)
                self.starred[k] = v
            if tmi.incomplete or self.cond or "*" in self.ctx.module_taint(tmi.name):
                self.incomplete = True  # a conditional star import may add or replace names
            return
        tmi = self.ctx.module(target.name) if target is not None else None
        for a in s.names:
            bound = a.asname or a.name
            if tmi is not None and tmi is not self.mi:
                v = tmi.val(a.name) if tmi.done else None
                self.set(bound, v if v is not None else self.unk(s))
            elif bound in self.vals:
                self.set(bound, self.unk(s))

    def s_funcdef(self, s) -> None:
        for d in s.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "middleware":
                self._asgi_decorator(d, s)
        self.effects(s.decorator_list)
        self.shadow.add(s.name)
        self.set(s.name, Value("unknown", _FuncRef(self.modname, s.name, s), self.file, s.lineno, s, self.modname))

    def s_classdef(self, s) -> None:
        self.effects(s.decorator_list)
        if self.kind == "module" and any(self.qual(b).startswith("configurations.") for b in s.bases):
            self.incomplete = True  # django-configurations: the settings live in class attributes
        self.shadow.add(s.name)
        self.set(s.name, Value("unknown", _ClassRef(self.modname, s.name, s), self.file, s.lineno, s, self.modname))

    def s_if(self, s) -> None:
        self.effects([s.test], s)
        t = self._cond(s.test)
        if t is None:
            t = self.prod_value(s.test)
            if t is not None and self.kind == "module":
                self._skipped_changes(s.orelse if t else s.body)
        if t is True:
            self.block(s.body)
        elif t is False:
            self.block(s.orelse)
        else:
            self.alts([lambda: self.block(s.body), lambda: self.block(s.orelse)])

    def _loop_targets(self, t) -> None:
        for x in ast.walk(t):
            if isinstance(x, ast.Name):
                self.shadow.add(x.id)
                self.set(x.id, self.unk(x))

    def s_for(self, s) -> None:
        self.effects([s.iter], s)
        self._loop_targets(s.target)
        self.alts([lambda: self.block(s.body), lambda: None])
        self.alts([lambda: self.block(s.orelse), lambda: None])

    def s_while(self, s) -> None:
        self.effects([s.test], s)
        self.alts([lambda: self.block(s.body), lambda: None])
        self.alts([lambda: self.block(s.orelse), lambda: None])

    def s_with(self, s) -> None:
        for i in s.items:
            self.effects([i.context_expr], i)
        for i in s.items:
            if i.optional_vars is not None:
                self._loop_targets(i.optional_vars)
        self.alts([lambda: self.block(s.body), lambda: None])

    def s_try(self, s) -> None:
        pre, apps0 = dict(self.vals), self.ctx.snap()
        self.cond += 1
        self.block(s.body)
        body, body_apps = self.vals, self.ctx.snap()
        self.block(s.orelse)
        outs = [(self.vals, self.ctx.snap())]
        for h in s.handlers:
            self.vals = _join_vals([pre, body])  # the body may have stopped anywhere
            self.ctx.restore(self.ctx.join_snaps([apps0, body_apps]))
            if h.name:
                self.set(h.name, self.unk(h))
            self.block(h.body)
            outs.append((self.vals, self.ctx.snap()))
        self.cond -= 1
        self.vals = _join_vals([o[0] for o in outs])
        self.ctx.restore(self.ctx.join_snaps([o[1] for o in outs]))
        self.block(s.finalbody)

    def s_match(self, s) -> None:
        self.effects([s.subject])
        self.alts([(lambda b=c.body: self.block(b)) for c in s.cases] + [lambda: None])


_HANDLERS = {
    ast.Expr: _Walk.s_expr, ast.Assign: _Walk.s_assign, ast.AnnAssign: _Walk.s_assign,
    ast.AugAssign: _Walk.s_augassign, ast.Delete: _Walk.s_delete, ast.Return: _Walk.s_return,
    ast.Raise: _Walk.s_simple, ast.Assert: _Walk.s_simple, ast.Import: _Walk.s_import,
    ast.ImportFrom: _Walk.s_importfrom, ast.FunctionDef: _Walk.s_funcdef, ast.AsyncFunctionDef: _Walk.s_funcdef,
    ast.ClassDef: _Walk.s_classdef, ast.If: _Walk.s_if, ast.For: _Walk.s_for, ast.AsyncFor: _Walk.s_for,
    ast.While: _Walk.s_while, ast.With: _Walk.s_with, ast.AsyncWith: _Walk.s_with, ast.Try: _Walk.s_try,
    ast.Match: _Walk.s_match,
}
if hasattr(ast, "TryStar"):
    _HANDLERS[ast.TryStar] = _Walk.s_try


# -- public API -----------------------------------------------------------------------------------


def _test_caller(project: PyProject, module: str) -> bool:
    """A module whose calls do not ship: a test file, or the `tests.py` some layouts keep beside the code."""
    m = project.module(module)
    rel = str(m.pf.rel if m is not None else module).replace("\\", "/")
    return pyenv.is_test_file(rel) or rel.rsplit("/", 1)[-1] == "tests.py"


def _caller_aliases(tree) -> tuple:
    """`name = a.b.c` assignments of one module whose name is bound nowhere else: (name -> dotted value,
    ids of the value nodes)."""
    stores: dict = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            stores[n.id] = stores.get(n.id, 0) + 1
    out: dict = {}
    values: set = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            d = _dotted(n.value)
            if d and stores.get(n.targets[0].id) == 1:
                out[n.targets[0].id] = d
                values.add(id(n.value))
    return out, values


def _callers(project: PyProject) -> dict:
    """The call sites of every project function, keyed by the function node and built once per project:
    a call is matched by what its name resolves to (an import alias, a module attribute or a name assigned
    once from one of those), not by its spelling. `refs` (key None) holds the functions that are also
    used as a value (`partial(f, ...)`, `{"k": f}`, `go(f)`): their calls cannot all be listed."""
    hit = project.__dict__.get("_config_callers")
    if hit is not None:
        return hit
    hit = project.__dict__["_config_callers"] = {None: set()}
    aliases: dict = {}
    resolved: dict = {}

    def alias_of(module: str) -> tuple:
        al = aliases.get(module)
        if al is None:
            m = project.module(module)
            al = aliases[module] = _caller_aliases(m.pf.tree) if m is not None else ({}, set())
        return al

    def target(module: str, d: str):
        key = (module, d)
        if key not in resolved:
            sym = project.resolve(module, d)
            if sym is None or sym.kind == "assign":
                al = alias_of(module)
                first, _, rest = d.partition(".")
                for _hop in range(4):
                    if first not in al[0]:
                        break
                    d2 = al[0][first] + ("." + rest if rest else "")
                    sym = project.resolve(module, d2)
                    if sym is not None and sym.kind != "assign":
                        break
                    first, _, rest = d2.partition(".")
            resolved[key] = sym.node if sym is not None and sym.kind in ("function", "method") else None
        return resolved[key]

    for site in call_sites(project):
        d = _dotted(site.call.func)
        node = target(site.module, d) if d else None
        if node is not None:
            hit.setdefault(id(node), []).append(site)
    for mod in app_modules(project):
        tree = mod.pf.tree
        called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        skip = called | alias_of(mod.name)[1]
        for n in ast.walk(tree):
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) and id(n) not in skip:
                d = _dotted(n)
                node = target(mod.name, d) if d else None
                if node is not None:
                    hit[None].add(id(node))
    return hit


def _api(fn):
    """A public entry point: once anything has failed, every later call fails the same way
    instead of returning whatever half-built state the failure left behind."""
    @functools.wraps(fn)
    def wrapper(project, *args, **kw):
        ctx = _ctx(project)
        if ctx.error is not None:
            raise ctx.error
        try:
            return fn(project, *args, **kw)
        except Exception as e:
            ctx.error = e
            raise
    return wrapper


@_api
def read_value(project: PyProject, module: str, node) -> Value:
    """The value of expression `node` of module `module`. Names resolve in the right scope; a
    name with several bindings is unknown unless they all agree."""
    ctx = _ctx(project)
    mi = ctx.module(module)
    if mi is None or node is None:
        return Value("unknown", None, "", 0, node, module)
    scope = ctx.scope_of(mi, node)
    return _Ev(ctx, mi, lambda name: ctx.static_value(mi, scope, name),
               lambda name: ctx.binds(mi, scope, name)).ev(node)


@dataclass
class SettingsView:
    module: str
    file: str
    complete: bool
    values: dict

    def get(self, name: str) -> Value:
        v = self.values.get(name)
        return v if v is not None else Value("absent", None, self.file, 1, None, self.module)


@dataclass
class FlaskApp:
    name: str
    module: str
    file: str
    line: int
    complete: bool
    values: dict
    extensions: frozenset


@dataclass
class AsgiMiddleware:
    qualified: str
    kwargs: dict
    file: str
    line: int


@dataclass
class AsgiApp:
    name: str
    module: str
    file: str
    line: int
    kind: str
    kwargs: dict
    middleware: list
    complete: bool


_DJANGO_ENTRY = ("manage.py", "wsgi.py", "asgi.py")


def _named_settings(project: PyProject) -> list:
    ctx = _ctx(project)
    out: list = []
    for m in project.iter_modules(include_tests=True):
        if m.pf.rel.replace("\\", "/").rsplit("/", 1)[-1] not in _DJANGO_ENTRY:
            continue
        probe = _Ev(ctx, _Mod(m, ctx), lambda n: None)
        for n in ast.walk(m.pf.tree):
            val = None
            if isinstance(n, ast.Call) and probe.qual(n.func) in ("os.environ.setdefault", "os.putenv") \
                    and len(n.args) >= 2 and _str_const(n.args[0]) == "DJANGO_SETTINGS_MODULE":
                val = _str_const(n.args[1])
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Subscript) \
                    and probe.is_environ(n.targets[0].value) \
                    and _str_const(n.targets[0].slice) == "DJANGO_SETTINGS_MODULE":
                val = _str_const(n.value)
            target = project.module_for_import(m.name, val) if val else None
            if target is not None and not pyenv.is_dev_settings(target.pf.rel) and target not in out:
                out.append(target)
    return out


def _trivial_init(m) -> bool:
    """A package `__init__` that only has docstrings and plain imports sets no settings."""
    return m.is_package and all(
        isinstance(s, (ast.Expr, ast.Pass, ast.Import)) or (
            isinstance(s, ast.ImportFrom) and not any(a.name == "*" for a in s.names))
        for s in m.pf.tree.body)


def _settings_candidates(project: PyProject) -> list:
    return [m for m in project.iter_modules() if pyenv.is_settings_module(m) and not _trivial_init(m)]


# -- which candidates Django is shown to load ------------------------------------------------------

_DJANGO_MARKERS = frozenset({"INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF", "SECRET_KEY", "DATABASES",
                             "AUTH_PASSWORD_VALIDATORS"})
_SETTINGS_ENV = "DJANGO_SETTINGS_MODULE"
_INI_FILES = ("pytest.ini", "setup.cfg", "pyproject.toml", "tox.ini")
_INI_SETTINGS = re.compile(r"""(?m)^[ \t]*DJANGO_SETTINGS_MODULE[ \t]*[=:][ \t]*["']?([\w.]+)""")
_DYNAMIC_LOADS = frozenset({"exec", "__import__", "import_module", "include"})


def _runs_on_import(tree):
    """Every node of a module outside function bodies: what importing it may run."""
    todo = [tree]
    while todo:
        n = todo.pop()
        yield n
        todo.extend(c for c in ast.iter_child_nodes(n) if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)))


def _sets_marker(m) -> bool:
    for n in _runs_on_import(m.pf.tree):
        target = None
        if isinstance(n, (ast.Name, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)):
            target = n
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in ("append", "extend", "insert", "update"):
            target = n.func.value
        while isinstance(target, (ast.Subscript, ast.Attribute)):
            target = target.value
        if isinstance(target, ast.Name) and target.id in _DJANGO_MARKERS:
            return True
    return False


def _loads_dynamically(m) -> bool:
    """The module pulls in settings by a route no import statement shows."""
    for n in _runs_on_import(m.pf.tree):
        if isinstance(n, ast.Call):
            name = (_dotted(n.func) or "").rsplit(".", 1)[-1]
            if name in _DYNAMIC_LOADS or _dotted(n.func) == "globals().update" or (
                    isinstance(n.func, ast.Attribute) and n.func.attr == "update"
                    and isinstance(n.func.value, ast.Call) and _dotted(n.func.value.func) == "globals"):
                return True
    return False


def _imported_modules(project: PyProject, m, plain: bool) -> list:
    """Project modules `m` star-imports; with `plain`, also those it imports as modules."""
    names = []
    for n in _runs_on_import(m.pf.tree):
        if isinstance(n, ast.ImportFrom):
            base = pyenv.abs_import(m, n)
            if any(a.name == "*" for a in n.names):
                names.append(base)
            elif plain:
                names += [f"{base}.{a.name}" for a in n.names]
        elif plain and isinstance(n, ast.Import):
            names += [a.name for a in n.names]
    found = (project.module_for_import(m.name, x) for x in names if x)
    return [t for t in found if t is not None and t.name != m.name]


def _env_settings_names(project: PyProject) -> list:
    """(naming module or None, dotted name) for every literal DJANGO_SETTINGS_MODULE."""
    ctx = _ctx(project)
    out: list = []
    for m in project.iter_modules(include_tests=True):
        probe = None
        for n in ast.walk(m.pf.tree):
            val = None
            if isinstance(n, ast.Call) and len(n.args) >= 2 and _str_const(n.args[0]) == _SETTINGS_ENV:
                probe = probe or _Ev(ctx, _Mod(m, ctx), lambda n: None)
                if probe.qual(n.func) in ("os.environ.setdefault", "os.putenv"):
                    val = _str_const(n.args[1])
            elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Subscript) \
                    and _str_const(n.targets[0].slice) == _SETTINGS_ENV:
                probe = probe or _Ev(ctx, _Mod(m, ctx), lambda n: None)
                if probe.is_environ(n.targets[0].value):
                    val = _str_const(n.value)
            if val:
                out.append((m, val))
    for path in iter_named_files(project.root, _INI_FILES):
        out += [(None, val) for val in _INI_SETTINGS.findall(read_text_safe(path))]
    return out


def _proven_settings(project: PyProject) -> set:
    """Names of the modules Django is shown to load: named by DJANGO_SETTINGS_MODULE or setting a
    Django marker, what those import, and every candidate that star-imports one of them."""
    hit = project.__dict__.get("_config_proven")
    if hit is not None:
        return hit
    cands = _settings_candidates(project)
    seeds = [m for m in cands if _sets_marker(m)]
    for naming, val in _env_settings_names(project):
        target = project.module_for_import(naming.name, val) if naming is not None else project.module(val)
        if target is not None:
            seeds.append(target)
        else:  # the project root is not the import root: go by the dotted tail
            seeds += [m for m in cands if m.name == val or m.name.endswith("." + val) or val.endswith("." + m.name)]
    proven: set = set()
    dynamic = False
    todo = list(seeds)
    while todo:
        m = todo.pop()
        if m.name in proven:
            continue
        proven.add(m.name)
        dynamic = dynamic or _loads_dynamically(m)
        todo += _imported_modules(project, m, plain=True)
    stars = {m.name: [t.name for t in _imported_modules(project, m, plain=False)]
             for m in project.iter_modules()}
    grew = True
    while grew:
        grew = False
        for name, targets in stars.items():
            if name not in proven and any(t in proven for t in targets):
                proven.add(name)
                grew = True
    if dynamic:  # what else it loads is not known, so no candidate is ruled out
        proven |= {m.name for m in cands}
    project.__dict__["_config_proven"] = proven
    return proven


def _uses_django(project: PyProject) -> bool:
    for m in project.iter_modules(include_tests=True):
        if m.pf.path.name == "manage.py":
            return True
        for n in ast.walk(m.pf.tree):
            mods = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                [n.module or ""] if isinstance(n, ast.ImportFrom) and not n.level else []
            if any(x.split(".")[0] in ("django", "rest_framework") for x in mods):
                return True
    return any("django" in read_text_safe(p).lower()
               for p in iter_files(project.root, (".txt", ".toml", ".cfg", ".lock"))
               if p.suffix != ".txt" or "requirements" in str(p.relative_to(project.root)).lower()) \
        or any("django" in read_text_safe(p).lower() for p in iter_named_files(project.root, ("Pipfile",)))


def _views(project: PyProject, cands: list) -> list:
    """A view of each candidate that no other of `cands` star-imports."""
    names = {m.name for m in cands}
    imported: set = set()
    for m in cands:
        for st in m.pf.tree.body:
            if isinstance(st, ast.ImportFrom) and any(a.name == "*" for a in st.names):
                t = project.module_for_import(m.name, pyenv.abs_import(m, st))
                if t is not None and t.name in names and t.name != m.name:
                    imported.add(t.name)
    return [m for m in cands if m.name not in imported] or cands


def _view_of(ctx, modules: list) -> list:
    views = []
    for m in modules:
        mi = ctx.module(m.name)
        if mi is None:
            continue
        values = {k: v for k, v in mi.exported().items() if k.isupper()}
        views.append(SettingsView(mi.name, mi.file, not mi.incomplete, values))
    return views


def _build_settings(project: PyProject) -> list:
    proven = _proven_settings(project)
    cands = [m for m in _settings_candidates(project)
             if m.name in proven and not pyenv.is_dev_settings(m.pf.rel)]
    chosen = _views(project, cands)
    for m in _named_settings(project):
        if m not in chosen:
            chosen.append(m)
    return _view_of(_ctx(project), chosen)


def _build_unproven(project: PyProject) -> list:
    proven = _proven_settings(project)
    cands = [m for m in _settings_candidates(project)
             if m.name not in proven and not pyenv.is_dev_settings(m.pf.rel)]
    if not cands or not _uses_django(project):
        return []
    return _view_of(_ctx(project), _views(project, cands))


@_api
def django_settings(project: PyProject) -> list:
    """Proven non-dev settings modules not star-imported by another, plus each non-dev module a
    literal DJANGO_SETTINGS_MODULE names. A dev-named module is never a view."""
    hit = project.__dict__.get("_config_django")
    if hit is None:
        hit = project.__dict__["_config_django"] = _build_settings(project)
    return list(hit)


@_api
def unproven_settings(project: PyProject) -> list:
    """Views of settings-named modules that nothing shows Django loads, in a project that uses
    Django. Only what they assign may be judged, as REVIEW: a setting they lack means nothing."""
    hit = project.__dict__.get("_config_unproven")
    if hit is None:
        hit = project.__dict__["_config_unproven"] = _build_unproven(project)
    return list(hit)


@_api
def flask_apps(project: PyProject) -> list:
    ctx = _ctx(project)
    ctx.finish()
    apps = [a for a in ctx.apps.values() if a.kind == "flask" and not pyenv.is_test_file(a.file)]
    values = ctx.effective("flask", apps)
    out = [FlaskApp(a.name, a.mod, a.file, a.line, a.complete and "flask" not in ctx.unresolved,
                    values[a.key], frozenset(a.ext)) for a in apps]
    return sorted(out, key=lambda a: (a.file, a.line))


@_api
def asgi_apps(project: PyProject) -> list:
    ctx = _ctx(project)
    ctx.finish()
    apps = [a for a in ctx.apps.values() if a.kind != "flask" and not pyenv.is_test_file(a.file)]
    values = ctx.effective("asgi", apps)
    out = [AsgiApp(a.name, a.mod, a.file, a.line, a.kind, values[a.key], list(a.mws),
                   a.complete and "asgi" not in ctx.unresolved) for a in apps]
    return sorted(out, key=lambda a: (a.file, a.line))


@_api
def config_notes(project: PyProject) -> list:
    """One note on configuration the engine could not read (config readers and settings files)."""
    ctx = _ctx(project)
    ctx.finish()
    parts = []
    seen: set = set()
    for f, line, reader in ctx.sources:
        if not pyenv.is_test_file(f):
            seen.add((f, line, reader))
    if seen:
        parts.append("Flask configuration read from files or the environment could not be read: "
                     + ", ".join(f"{r} at {f}:{ln}" for f, ln, r in sorted(seen))
                     + ". Settings from those sources are unknown.")
    cands = _settings_candidates(project)
    dev = [m for m in cands if pyenv.is_dev_settings(m.pf.rel)]
    if dev and not django_settings(project):
        parts.append("Every Django settings module is named as a development module ("
                     + ", ".join(sorted(m.pf.rel.replace("\\", "/") for m in dev)[:5])
                     + "), so no production settings were read; settings checks are not run on them.")
    incomplete = sorted({(v.file, 1) for v in django_settings(project) + unproven_settings(project)
                         if not v.complete}
                        | {(a.file, a.line) for a in flask_apps(project) + asgi_apps(project) if not a.complete})
    if incomplete:
        shown = ", ".join(f"{f}:{ln}" for f, ln in incomplete[:10])
        more = f" and {len(incomplete) - 10} more" if len(incomplete) > 10 else ""
        parts.append(f"Configuration could not be read completely for {len(incomplete)} Django settings module(s), "
                     f"Flask app(s) or ASGI app(s): {shown}{more}. A setting that is missing for them could not be "
                     "confirmed: it may be set where the engine could not read, so it needs a manual check.")
    return [" ".join(parts)] if parts else []
