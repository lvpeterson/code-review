"""Value flow for the object- and property-level authorization rules.

Follows request data, the current user and loaded objects through the functions of
one route (or Lambda handler). Flow-insensitive inside a function, context-sensitive
per call site. Every unsure choice keeps REQUEST and withholds USER, and a flow that
cannot be followed sets `RouteFlow.truncated`: the rules built on this must never
read silence here as "safe".

USER is withheld when the same value may also be request data or a loaded object,
and when any other assignment of the same name (or any other return of the same
function) is not the user. `LoadSite.key_marks` is the union over the key
arguments, so a user marker there means "one argument of the query is the user".
Only an argument of a recognised filtering step can say so: see `_FILTER_STEPS`.
"""
from __future__ import annotations

import ast
import builtins
import re
import sys
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

from checks.py import auth as pyauth
from checks.py import entry as pyentry
from checks.py.callgraph import class_bases, find_method, resolve_call
from checks.py.lambda_util import dotted
from checks.py.project import PyProject, Symbol

REQUEST = "request"
USER = "user"
USER_UNSURE = "user?"
# Internal: "this may be something other than the user". Added rather than removing
# USER, so that it survives the rounds in which values only ever grow. Never exposed.
_NOT_USER = "!user"

MAX_DEPTH = 4
MAX_FRAMES = 200
_MAX_ROUNDS = 12
_MAX_PATH = 8
_MAX_EXPR_NEST = 60  # nested expressions (a long method chain) before one is read in outline

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_EMPTY: frozenset = frozenset()


@dataclass
class LoadSite:
    id: int
    frame: "Frame"
    node: ast.AST
    model: str
    key_marks: frozenset
    param_names: frozenset
    implicit: bool


@dataclass(eq=False)
class Frame:
    """One function as called from one site.

    `fn` is not always a function: the frame that carries the implicit load of a DRF or
    Django generic view has the view *class* as `fn` (there is no view method to point
    at). Check `isinstance(fn.node, ast.FunctionDef | ast.AsyncFunctionDef)` before
    reading arguments or a body.
    """
    fn: Symbol
    marks: dict
    origins: dict
    caller: Optional["Frame"]
    call: Optional[ast.Call]
    depth: int = field(default=0, repr=False)
    binds: dict = field(default_factory=dict, repr=False)
    returns: dict = field(default_factory=dict, repr=False)


@dataclass
class RouteFlow:
    frames: list
    loads: list
    truncated: bool
    engine: object = field(default=None, repr=False)


class _Val(NamedTuple):
    """`paths` says what kind of object this is (request, event node, query, instance);
    a marked value of no special kind has ("data",). `raw` is non-empty while the value
    is still exactly what the client sent ("input") or a credential it sent ("cred")."""
    marks: frozenset = _EMPTY
    origins: frozenset = _EMPTY
    paths: frozenset = _EMPTY
    raw: frozenset = _EMPTY


_NOTHING = _Val()
_DATA = ("data",)


def _data(marks=_EMPTY, origins=_EMPTY, raw=_EMPTY) -> _Val:
    marks = frozenset(marks)
    return _Val(marks, frozenset(origins), frozenset({_DATA}) if marks else _EMPTY, frozenset(raw))


def _union(vals) -> _Val:
    marks, origins, paths, raw = set(), set(), set(), set()
    for v in vals:
        marks |= v.marks
        origins |= v.origins
        paths |= v.paths
        raw |= v.raw
    return _Val(frozenset(marks), frozenset(origins), frozenset(paths), frozenset(raw))


def _is_load_mark(m: str) -> bool:
    return m.startswith("load:")


def _norm(marks: frozenset) -> frozenset:
    """A value that may be request data or a loaded object is never the user."""
    if _NOT_USER in marks or REQUEST in marks or any(_is_load_mark(m) for m in marks):
        return marks - {USER, USER_UNSURE}
    if USER_UNSURE in marks:
        return marks - {USER}
    return marks


def _alternatives(union: frozenset, each: list) -> frozenset:
    """The user only when every alternative is the user."""
    userish = {USER, USER_UNSURE}
    if union & userish and any(not marks & userish for marks in each):
        union = union | {_NOT_USER}
    return _norm(union)


def _must(vals) -> _Val:
    vals = list(vals)
    out = _union(vals)
    return out._replace(marks=_alternatives(out.marks, [v.marks for v in vals]))


def _exposed(marks: frozenset) -> frozenset:
    return _norm(marks) - {_NOT_USER}


def _not_an_owner(v: _Val) -> _Val:
    """`v` as part of a negated condition."""
    return v._replace(marks=v.marks - {USER, USER_UNSURE})


def _unsure(v: _Val) -> _Val:
    """`v` given to a step that may or may not filter."""
    return v._replace(marks=v.marks - {USER} | {USER_UNSURE}) if USER in v.marks else v


def _beside_queries(vals: list) -> list:
    """What an unreadable call is given: beside a query, the user may or may not filter it."""
    queries = [any(p[0] == "query" for p in v.paths) for v in vals]
    return [_unsure(v) if sum(queries) > q else v for v, q in zip(vals, queries)]


def _negates(node) -> bool:
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, (ast.Invert, ast.Not))
    return isinstance(node, ast.Compare) and any(
        isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot)) for op in node.ops)


def _pass_through(vals) -> _Val:
    """The result of an operation on `vals`: their marks, with no special kind left."""
    u = _union(vals)
    return _data(_norm(u.marks), u.origins, u.raw)


# -- names ---------------------------------------------------------------------

_CRED_SEGMENTS = frozenset({"authorization", "token", "apikey", "key", "jwt", "bearer", "credentials",
                            "creds", "sessionid", "session", "cookie"})


def _raw_label(name: str) -> str:
    segs = set(re.split(r"[^a-z0-9]+", name.lower()))
    return "cred" if segs & _CRED_SEGMENTS else "input"


_SESSION_KEYS = frozenset({
    "user", "user_id", "userid", "uid", "username", "user_email", "_user_id", "current_user",
    "current_user_id", "auth_user", "auth_user_id", "_auth_user_id", "identity", "principal",
})
_USER_CALLS = frozenset({"flask_jwt_extended.get_jwt_identity", "flask_jwt_extended.get_current_user"})
_USER_NAMES = frozenset({"flask_login.current_user", "flask_jwt_extended.current_user"})
_SCHEMES = frozenset({
    "OAuth2PasswordRequestForm", "OAuth2PasswordRequestFormStrict", "HTTPBearer", "HTTPBasic",
    "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie", "OAuth2PasswordBearer",
    "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect",
})
_EVENT_CONTAINERS = frozenset({
    "body", "pathParameters", "queryStringParameters", "multiValueQueryStringParameters",
    "headers", "multiValueHeaders", "requestContext", "authorizer", "identity",
})

_LIBS = frozenset(sys.stdlib_module_names) | {
    "flask", "flask_login", "flask_jwt_extended", "flask_restful", "flask_sqlalchemy", "django",
    "rest_framework", "fastapi", "starlette", "sqlalchemy", "sqlmodel", "werkzeug", "pydantic",
    "boto3", "botocore", "bson", "pymongo", "jwt", "jose", "requests", "httpx", "marshmallow",
    "aws_lambda_powertools", "guardian",
}
_BUILTINS = frozenset(dir(builtins))

# Methods that only read or reshape data; trusted when the receiver is itself data.
_DATA_METHODS = frozenset({
    "get", "getlist", "getall", "pop", "items", "keys", "values", "copy", "strip", "lstrip", "rstrip",
    "lower", "upper", "split", "rsplit", "splitlines", "replace", "format", "join", "startswith",
    "endswith", "encode", "decode", "isdigit", "removeprefix", "removesuffix", "partition",
    "rpartition", "count", "index", "find", "title", "casefold", "zfill", "to_dict", "dict",
    "model_dump", "get_json", "json", "form", "body", "read",
})
# Methods that only re-express an object's own data.
_SERIALIZERS = frozenset({"dict", "model_dump", "json", "model_dump_json", "to_dict", "copy", "model_copy"})
_MUTATORS = frozenset({"append", "extend", "add", "update", "insert", "setdefault", "appendleft"})
# A condition that says what the object is *not* never ties it to the user.
_NEGATED_COLUMN_METHODS = frozenset({"not_in", "notin_", "is_not", "not_like", "not_ilike"})
_COLUMN_METHODS = frozenset({"in_", "not_in", "notin_", "like", "ilike", "contains", "is_", "is_not",
                             "between", "startswith", "endswith"})
_LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "log"})
_LOGGERS = frozenset({"logger", "log", "logging"})
_SESSION_WRITES = frozenset({"add", "add_all", "refresh", "commit", "flush"})
_MANAGER_METHODS = frozenset({"create", "bulk_create", "order_by", "annotate", "values", "values_list",
                              "select_related", "prefetch_related", "using", "distinct"})
# Framework methods of class views that are not object loads.
_VIEW_METHODS = frozenset({
    "get_serializer", "get_success_headers", "filter_queryset", "paginate_queryset",
    "get_paginated_response", "render_to_response", "check_object_permissions", "perform_create",
    "perform_update", "perform_destroy", "get_context_data", "form_valid", "form_invalid",
    "check_permissions",
})
# Calls that reach stored objects by key in ways not modelled as load sites.
_OPAQUE_ACCESS = frozenset({
    "execute", "executemany", "scalar", "scalars", "raw", "update_item", "delete_item", "query",
    "get_object", "update_one", "delete_one", "update_many", "delete_many", "replace_one",
    "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
})

_KEYED_STEPS = frozenset({"get", "filter", "filter_by", "exclude", "where", "get_or_404", "get_or_create",
                          "update_or_create", "in_bulk", "first_or_404", "one_or_404"})
_DJANGO_STEPS = frozenset({"get", "filter", "exclude", "get_or_404", "get_or_create", "update_or_create"})
_QUERY_METHODS = _KEYED_STEPS | frozenset({
    "all", "first", "last", "one", "one_or_none", "scalar_one", "scalar_one_or_none", "scalars",
    "order_by", "options", "join", "outerjoin", "select_related", "prefetch_related", "values",
    "values_list", "annotate", "using", "limit", "offset", "distinct", "only", "defer", "count",
    "exists", "delete", "update", "with_for_update", "execution_options", "select_from", "group_by",
    "having", "earliest", "latest", "none", "reverse", "paginate",
})
_NOT_KEY_KW = frozenset({"default", "type", "timeout", "defaults"})
# Allowlist: the only methods whose arguments can show that the user owns what is loaded.
# `union` and `execute`/`scalar(s)` only carry conditions built by the steps before them.
_FILTER_STEPS = _COLUMN_METHODS | frozenset({
    "filter", "filter_by", "where", "having", "exclude", "get", "get_or_404", "get_or_create",
    "update_or_create", "with_parent", "get_object_or_404", "get_list_or_404", "find_one", "get_item", "Q", "and_",
    "or_", "has", "any", "union", "execute", "scalar", "scalars",
})
# Known to shape the result without narrowing which rows match: their arguments never count.
# Any other method not in `_FILTER_STEPS` may or may not filter, so it counts as USER_UNSURE.
_NON_FILTER_STEPS = frozenset({
    "annotate", "alias", "aggregate", "prefetch_related", "select_related", "order_by", "values",
    "values_list", "only", "defer", "distinct", "extra", "options", "join", "outerjoin", "group_by",
    "select_from", "add_columns", "add_entity", "using", "limit", "offset", "with_for_update",
    "execution_options",
})
_NON_FILTER_KW = frozenset({"defaults", "options", "execution_options"})
_BY_ID = re.compile(r"^(get_.+_by_id|find_by_id|get_by_id)$")

_GENERIC_OBJECT_VIEWS = frozenset({
    "RetrieveAPIView", "UpdateAPIView", "DestroyAPIView", "RetrieveUpdateAPIView",
    "RetrieveDestroyAPIView", "RetrieveUpdateDestroyAPIView", "RetrieveModelMixin",
    "UpdateModelMixin", "DestroyModelMixin", "DetailView", "UpdateView", "DeleteView",
})
_VIEWSETS = frozenset({"ModelViewSet", "ReadOnlyModelViewSet"})


def _const_str(node) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _is_empty_literal(node) -> bool:
    if isinstance(node, ast.Constant):
        return node.value is None or node.value == ""
    if isinstance(node, ast.Dict):
        return not node.keys
    return isinstance(node, (ast.List, ast.Tuple)) and not node.elts


def _is_stub(fn: Symbol) -> bool:
    """A body that does nothing: an interface method the real code overrides."""
    body = getattr(fn.node, "body", [])
    for st in body:
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant):
            continue
        if isinstance(st, ast.Raise) and st.exc is not None and "NotImplemented" in dotted(st.exc):
            continue
        return False
    return True


def _target_names(target) -> list:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for e in target.elts for n in _target_names(e)]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _reads(node, name: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def _preorder(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(list(ast.iter_child_nodes(n))))


class _Engine:
    def __init__(self, project: PyProject, framework: str, path: str = ""):
        self.project = project
        self.framework = framework
        self.path_params = frozenset(pyentry._converters(path))
        self.frames: list = []
        self.sites: dict = {}       # (frame id, node id) -> LoadSite
        self.by_id: dict = {}       # site number -> LoadSite
        self.children: dict = {}    # (frame id, call node id, target) -> Frame
        self.self_attrs: dict = {}  # class key -> attr -> {node id: _Val}
        self.self_classes: dict = {}  # frame id -> class Symbol whose instance is `self`
        self.locals: dict = {}      # frame id -> {name: nested def}
        self.query_frames: set = set()  # QuerySet / Manager method frames: `self` is the caller's query
        self.roots: set = set()
        self.truncated = False
        self.capped = False         # MAX_FRAMES was hit
        self.partial = False        # stopped before the values settled
        self.changed = False
        self.readonly = False
        self.memo: dict = {}
        self.nesting = 0           # expressions being read inside one another
        self.outlining = False
        self.seeding: set = set()  # frames whose parameters are being bound
        self.querysets: dict = {}   # implicit site number -> frame of the view's own get_queryset
        self.view: Optional[Symbol] = None

    # -- state ---------------------------------------------------------------

    def _bind(self, store: dict, name, key, val: _Val, exempt: bool = False) -> None:
        slot = store.setdefault(name, {})
        old = slot.get(key)
        new = (val, exempt) if old is None else (_union([old[0], val]), old[1] and exempt)
        if new != old:
            slot[key] = new
            self.changed = True

    @staticmethod
    def _read(slot: dict) -> _Val:
        out = _union(v for v, _e in slot.values())
        each = [v.marks for v, exempt in slot.values() if not exempt]
        return out._replace(marks=_alternatives(out.marks, each))

    def _frame(self, fn: Symbol, caller: Optional[Frame], call, depth: int,
               self_class: Optional[Symbol]) -> Optional[Frame]:
        if len(self.frames) >= MAX_FRAMES or depth > MAX_DEPTH:
            self.capped = self.capped or len(self.frames) >= MAX_FRAMES
            self.truncated = True
            return None
        frame = Frame(fn, {}, {}, caller, call, depth)
        self.frames.append(frame)
        if self_class is None and fn.kind == "method":
            head = fn.qualname.rpartition(".")[0]
            self_class = self.project.symbols(fn.module).get(head)
        self.self_classes[id(frame)] = self_class
        self.locals[id(frame)] = {n.name: n for n in ast.walk(fn.node)
                                  if isinstance(n, _FUNC) and n is not fn.node}
        self.changed = True
        return frame

    def _site(self, frame: Frame, node, model: str, keys: list, extra: _Val = _NOTHING,
              implicit: bool = False) -> int:
        """Record (or grow) the load site at `node`; returns its number, 0 when not a load."""
        key_val = _union(keys)
        marks = key_val.marks
        site = self.sites.get((id(frame), id(node)))
        if REQUEST not in marks and site is None:
            return 0
        if self.readonly:
            return site.id if site else 0
        marks = (marks | extra.marks) - {_NOT_USER}
        if site is None:
            site = LoadSite(len(self.sites) + 1, frame, node, model, marks, key_val.origins, implicit)
            self.sites[(id(frame), id(node))] = site
            self.by_id[site.id] = site
            self.changed = True
        else:
            self._grow(site, marks, key_val.origins)
            if model and not site.model:
                site.model = model
        return site.id

    def _grow(self, site: LoadSite, marks: frozenset, origins: frozenset) -> None:
        marks = marks - {_NOT_USER}
        if not (marks <= site.key_marks and origins <= site.param_names):
            site.key_marks |= marks
            site.param_names |= origins
            self.changed = True

    # -- driver --------------------------------------------------------------

    def solve(self, extra=None) -> None:
        for done in range(_MAX_ROUNDS):
            self.changed = False
            self.memo = {}
            if extra is not None:
                extra()
            i = 0
            while i < len(self.frames):
                self._run(self.frames[i])
                i += 1
            if not self.changed:
                return
            if self.capped and done:
                # Already truncated: one round to carry return values back, then stop paying.
                self.partial = True
                return
        self.truncated = True

    def _scope(self, child: Frame, expr, marks: frozenset) -> Optional[str]:
        """USER / USER_UNSURE when one `return` of a get_queryset is limited to the user."""
        for mark in (USER, USER_UNSURE):
            if mark in _exposed(marks):
                return mark
        # `return Order.objects.filter(owner=user, shop=kwarg)`: the value is the load, the
        # user is in its key. Only the returned chain itself counts, never a stored name.
        while isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr != "union":
            site = self.sites.get((id(child), id(expr)))
            if site is not None:
                return next((m for m in (USER, USER_UNSURE) if m in site.key_marks), None)
            expr = expr.func.value
        return None

    def _queryset_marks(self, child: Frame) -> frozenset:
        """What an overridden get_queryset adds to the implicit load's key."""
        slot = child.returns.get("return")
        if not slot:
            return _EMPTY
        exprs = {id(n): n.value for n in ast.walk(child.fn.node)
                 if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom))}
        scopes = [self._scope(child, exprs.get(key), v.marks) for key, (v, exempt) in slot.items() if not exempt]
        marks = _exposed(self._read(slot).marks) - {USER, USER_UNSURE}
        if scopes and all(scopes):
            marks |= {USER if all(x == USER for x in scopes) else USER_UNSURE}
        return marks

    def visible(self, marks: frozenset) -> frozenset:
        marks = _exposed(marks)
        return marks - {USER, USER_UNSURE} if self.partial else marks

    def finish(self) -> RouteFlow:
        # Added last: key marks only grow, so a user mark from an early round could not be withdrawn.
        for sid, child in self.querysets.items():
            self._grow(self.by_id[sid], self._queryset_marks(child), _EMPTY)
        if self.partial:
            # A later round could have shown that a "user" value is not only the user.
            for site in self.sites.values():
                site.key_marks -= {USER, USER_UNSURE}
        for frame in self.frames:
            for name, slot in frame.binds.items():
                v = self._read(slot)
                marks = self.visible(v.marks)
                if marks:
                    frame.marks[name] = marks
                if v.origins:
                    frame.origins[name] = v.origins
        self.readonly = True
        self.memo = {}
        loads = sorted(self.sites.values(), key=lambda s: s.id)
        return RouteFlow(self.frames, loads, self.truncated, self)

    def _run(self, frame: Frame) -> None:
        node = frame.fn.node
        if not isinstance(node, _FUNC):
            return
        for st in node.body:
            for n in _preorder(st):
                self._statement(frame, n)

    def _statement(self, frame: Frame, n: ast.AST) -> None:
        if isinstance(n, ast.Assign):
            val = self.eval(frame, n.value)
            for t in n.targets:
                self._assign(frame, t, val, n.value)
        elif isinstance(n, ast.AnnAssign) and n.value is not None:
            self._assign(frame, n.target, self.eval(frame, n.value), n.value)
        elif isinstance(n, ast.AugAssign):
            # `|=` widens: the old value is no longer the whole story.
            self._assign(frame, n.target, self.eval(frame, n.value), n.value,
                         augmented=not isinstance(n.op, ast.BitOr))
        elif isinstance(n, ast.NamedExpr):
            self._assign(frame, n.target, self.eval(frame, n.value), n.value)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            self._assign(frame, n.target, self.eval(frame, n.iter), n.iter)
        elif isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for g in n.generators:  # bind the targets before the element is read
                self._assign(frame, g.target, self.eval(frame, g.iter), g.iter)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            self._assign(frame, n.optional_vars, self.eval(frame, n.context_expr), n.context_expr)
        elif isinstance(n, ast.Match):
            val = self.eval(frame, n.subject)
            for case in n.cases:
                for p in ast.walk(case.pattern):
                    name = getattr(p, "name", None) or getattr(p, "rest", None)
                    if isinstance(name, str):
                        self._bind(frame.binds, name, id(p), val)
        elif isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value is not None:
            if not self._in_nested(frame, n):
                self._bind(frame.returns, "return", id(n), self.eval(frame, n.value),
                           self._is_empty(frame, n.value))
        elif isinstance(n, ast.Call):
            self.eval(frame, n)

    def _is_empty(self, frame: Frame, node) -> bool:
        """An empty literal or `queryset.none()`: an alternative that yields no object."""
        if _is_empty_literal(node):
            return True
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "none"
                and not node.args and not node.keywords
                and any(p[0] == "query" for p in self.eval(frame, node.func.value).paths))

    def _in_nested(self, frame: Frame, node) -> bool:
        return any(node is x for d in self.locals[id(frame)].values() for x in ast.walk(d))

    def _assign(self, frame: Frame, target, val: _Val, value, augmented: bool = False) -> None:
        if isinstance(target, (ast.Name, ast.Tuple, ast.List, ast.Starred)):
            for name in _target_names(target):
                exempt = augmented or _is_empty_literal(value) or _reads(value, name)
                self._bind(frame.binds, name, id(value), val, exempt)
            return
        if isinstance(target, ast.Attribute):
            if self._is_self(frame, target.value):
                cls = self.self_classes[id(frame)]
                self._bind(self.self_attrs.setdefault(cls, {}), target.attr, id(value), val,
                           _is_empty_literal(value))
                return
            name = dotted(target)
            if name:
                self._bind(frame.binds, name, id(value), val)
                base = target.value
                if isinstance(base, ast.Name) and not self.eval(frame, base).marks and val.marks:
                    self._bind(frame.binds, base.id, id(value), _pass_through([val]), True)
            return
        if isinstance(target, ast.Subscript):
            slot = self._slot(target.value, _const_str(target.slice))
            if slot:
                self._bind(frame.binds, slot, id(value), val, _is_empty_literal(value))
            base = target.value
            while isinstance(base, ast.Subscript):
                base = base.value
            if isinstance(base, ast.Name) and val.marks:
                self._bind(frame.binds, base.id, id(value), _pass_through([val]), True)

    # -- expressions ---------------------------------------------------------

    @staticmethod
    def _slot(base, key: Optional[str]) -> str:
        name = dotted(base) if isinstance(base, (ast.Name, ast.Attribute)) else ""
        return f"{name}[{key}]" if name and key is not None else ""

    def _with_stored(self, frame: Frame, base, key: Optional[str], got: _Val) -> _Val:
        stored = frame.binds.get(self._slot(base, key))
        return _must([got, self._read(stored)]) if stored else got

    def _is_self(self, frame: Frame, node) -> bool:
        if not isinstance(node, ast.Name) or self.self_classes.get(id(frame)) is None \
                or id(frame) in self.query_frames:
            return False
        args = frame.fn.node.args.posonlyargs + frame.fn.node.args.args if isinstance(frame.fn.node, _FUNC) else []
        return frame.fn.kind == "method" and bool(args) and node.id == args[0].arg

    def eval(self, frame: Frame, node) -> _Val:
        if node is None or isinstance(node, ast.Constant):
            return _NOTHING
        key = (id(frame), id(node))
        got = self.memo.get(key)
        if got is None:
            self.memo[key] = _NOTHING  # self-reference guard
            if self.nesting >= _MAX_EXPR_NEST:
                got = self._outline(frame, node)
            else:
                self.nesting += 1
                try:
                    got = self._eval(frame, node)
                finally:
                    self.nesting -= 1
            self.memo[key] = got
        return got

    def _outline(self, frame: Frame, node) -> _Val:
        """An expression nested too deeply to follow: whatever its names hold, and the innermost
        part of its chain (`request.args.copy()`), pass through it."""
        self.truncated = True
        vals = [self._name(frame, n.id) for n in ast.walk(node)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)]
        spine = [node]
        while isinstance(spine[-1], (ast.Call, ast.Attribute, ast.Subscript)):
            spine.append(spine[-1].func if isinstance(spine[-1], ast.Call) else spine[-1].value)
        if len(spine) > 1 and not self.outlining:
            nesting, self.nesting, self.outlining = self.nesting, _MAX_EXPR_NEST // 2, True
            try:
                vals.append(self.eval(frame, spine[-8:][0]))
            finally:
                self.nesting, self.outlining = nesting, False
        return _pass_through(vals)

    def _eval(self, frame: Frame, node) -> _Val:
        if isinstance(node, ast.Name):
            return self._name(frame, node.id)
        if isinstance(node, ast.Attribute):
            return self._attribute(frame, node)
        if isinstance(node, ast.Subscript):
            index = self.eval(frame, node.slice)
            key = _const_str(node.slice)
            got = self._with_stored(frame, node.value, key, self._item(frame, self.eval(frame, node.value), key))
            return _union([got, _data(index.marks, index.origins, index.raw)]) if index.marks else got
        if isinstance(node, ast.Call):
            return self._call(frame, node)
        if isinstance(node, ast.Await):
            return self.eval(frame, node.value)
        if isinstance(node, ast.BoolOp):
            return _must(self.eval(frame, v) for v in node.values if not _is_empty_literal(v))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            # A union of querysets or an OR of conditions: the user only if both sides are.
            return _must([self.eval(frame, node.left), self.eval(frame, node.right)])
        if isinstance(node, ast.IfExp):
            return _must(self.eval(frame, v) for v in (node.body, node.orelse) if not self._is_empty(frame, v))
        if isinstance(node, ast.NamedExpr):
            return self.eval(frame, node.value)
        if isinstance(node, ast.Lambda):
            return _NOTHING
        vals = [self.eval(frame, c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)]
        vals += [self.eval(frame, g.iter) for g in getattr(node, "generators", [])]
        vals += [self.eval(frame, k.value) for k in getattr(node, "keywords", [])]
        if _negates(node):
            vals = [_not_an_owner(v) for v in vals]
        return _pass_through(vals)

    def _name(self, frame: Frame, name: str) -> _Val:
        f: Optional[Frame] = frame
        slot = f.binds.get(name)
        if slot is not None:
            return self._read(slot)
        module = frame.fn.module
        q = self.project.qualify(module, name)
        if q == "flask.request":
            return _Val(frozenset({REQUEST}), _EMPTY, frozenset({("req",)}), frozenset({"input"}))
        if q == "flask.session":
            return _Val(frozenset({REQUEST}), _EMPTY, frozenset({("session",)}), _EMPTY)
        if q == "flask.g":
            return _Val(frozenset({REQUEST}), _EMPTY, frozenset({("g",)}), _EMPTY)
        if q in _USER_NAMES:
            return _data({USER})
        sym = self.project.resolve(module, name)
        if sym is not None and sym.kind == "assign":
            value = getattr(sym.node, "value", None)
            if isinstance(value, ast.Call):
                target = self.project.resolve(sym.module, dotted(value.func) or "?")
                if target is not None and target.kind == "class":
                    return _Val(paths=frozenset({("inst", target)}))
        return _NOTHING

    def _attribute(self, frame: Frame, node: ast.Attribute) -> _Val:
        attr = node.attr
        if self._is_self(frame, node.value):
            return self._self_attr(frame, attr)
        stored = frame.binds.get(dotted(node))
        q = self.project.qualify(frame.fn.module, dotted(node))
        if q in _USER_NAMES:
            return _data({USER})
        if attr in ("objects", "query") and self._is_model(frame, node.value):
            return self._query(frame.fn.module, dotted(node.value))
        base = self.eval(frame, node.value)
        out = []
        for p in base.paths:
            if p[0] == "req":
                if attr in ("user", "auth") and self.framework == "django":
                    out.append(_data({USER}))
                elif attr == "session":
                    out.append(_Val(frozenset({REQUEST}), _EMPTY, frozenset({("session",)}), _EMPTY))
                else:
                    out.append(_data({REQUEST}, raw={"input"}))
            elif p[0] == "g":
                out.append(_data({USER}) if attr in ("user", "current_user") else _data({REQUEST}))
            elif p[0] == "query":
                out.append(_Val(base.marks, base.origins, frozenset({p}), base.raw))
            elif p[0] == "inst":
                slot = self.self_attrs.get(p[1], {}).get(attr)
                if slot is not None:
                    out.append(self._read(slot))
                out.append(_data(base.marks, base.origins, base.raw))
            else:
                out.append(_data(base.marks, base.origins, base.raw))
        got = _must(out) if out else _data(base.marks, base.origins, base.raw)
        return _must([got, self._read(stored)]) if stored is not None else got

    def _self_attr(self, frame: Frame, attr: str) -> _Val:
        cls = self.self_classes[id(frame)]
        slot = self.self_attrs.get(cls, {}).get(attr)
        if slot is not None:
            return self._read(slot)
        if self.framework == "django" and attr == "request":
            return _Val(frozenset({REQUEST}), _EMPTY, frozenset({("req",)}), frozenset({"input"}))
        if self.framework == "django" and attr in ("kwargs", "args"):
            return _data({REQUEST}, raw={"input"})
        if attr == "object":
            ids = [s.id for s in self.by_id.values() if s.implicit]
            return _data({f"load:{i}" for i in ids})
        if attr == "queryset":
            return self._query(cls.module, self._view_model(cls))
        return _NOTHING

    def _item(self, frame: Frame, base: _Val, key: Optional[str]) -> _Val:
        """`base[key]` / `base.get(key)`."""
        out = []
        more = frozenset({key}) if key is not None else _EMPTY
        label = frozenset({_raw_label(key)}) if key else frozenset({"input"})
        for p in base.paths:
            if p[0] == "ev":
                out.append(self._event(p, key))
            elif p[0] == "session":
                if key is not None and key.lower() in _SESSION_KEYS:
                    out.append(_data({USER}))
                else:
                    out.append(_data({REQUEST}, more))
            elif p[0] == "query":
                out.append(_Val(base.marks, base.origins, frozenset({p}), base.raw))
            else:
                marks = base.marks
                raw = label if base.raw else _EMPTY
                out.append(_data(marks, base.origins | more if REQUEST in marks else base.origins, raw))
        if not out:
            return _data(base.marks, base.origins, base.raw)
        return _must(out)

    @staticmethod
    def _event(path: tuple, key: Optional[str]) -> _Val:
        new = path + (key if key is not None else "?",)
        keys = new[1:]
        trusted = keys[:2] == ("requestContext", "authorizer") or (
            keys[:2] == ("requestContext", "identity") and len(keys) > 2 and keys[2].startswith("cognito"))
        if trusted:
            paths = frozenset({new if len(new) <= _MAX_PATH else _DATA})
            return _Val(frozenset({USER}), _EMPTY, paths, _EMPTY)
        origins = frozenset({key}) if key is not None and key not in _EVENT_CONTAINERS else _EMPTY
        paths = frozenset({new if len(new) <= _MAX_PATH else _DATA})
        return _Val(frozenset({REQUEST}), origins, paths, frozenset({_raw_label(key or "")}))

    # -- calls ---------------------------------------------------------------

    @staticmethod
    def _client_data(v: _Val) -> bool:
        """A container the client filled, not some object that merely saw request data."""
        return any(p[0] in ("req", "ev", "session") for p in v.paths) or (_DATA in v.paths and bool(v.raw))

    def _call(self, frame: Frame, call: ast.Call) -> _Val:
        func = call.func
        module = frame.fn.module
        args = [self.eval(frame, a) for a in call.args]
        kwargs = [(k.arg, self.eval(frame, k.value)) for k in call.keywords]
        if isinstance(func, ast.Attribute) and (func.attr == "exclude" or func.attr in _NEGATED_COLUMN_METHODS):
            args = [_not_an_owner(v) for v in args]
            kwargs = [(k, _not_an_owner(v)) for k, v in kwargs]
        everything = args + [v for _k, v in kwargs]
        written = args, kwargs
        passed = list(call.args) + [k.value for k in call.keywords]
        if any(isinstance(a, ast.Lambda) for a in passed) and not self.readonly:
            given = everything + ([self.eval(frame, func.value)] if isinstance(func, ast.Attribute) else [])
            for a in passed:
                if isinstance(a, ast.Lambda):
                    for p in a.args.posonlyargs + a.args.args + a.args.kwonlyargs:
                        self._bind(frame.binds, p.arg, id(a), _pass_through(given))
                    self.eval(frame, a.body)
        name = dotted(func)
        leaf = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
        q = self.project.qualify(module, name) if name else ""
        if q in _USER_CALLS:
            return _data({USER})

        if isinstance(func, ast.Name):
            nested = self.locals[id(frame)].get(func.id)
            if nested is not None:
                return self._nested(frame, call, nested, args, kwargs)

        is_super = (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call)
                    and dotted(func.value.func) == "super")
        on_self = isinstance(func, ast.Attribute) and self._is_self(frame, func.value)

        target = resolve_call(self.project, frame.fn, call)
        # A QuerySet / Manager method: follow it with the query as `self`.
        queried = None
        if isinstance(func, ast.Attribute):
            if is_super and id(frame) in self.query_frames:
                queried = self._name(frame, frame.fn.node.args.args[0].arg)
                is_super = False
            elif not is_super:
                got = self.eval(frame, func.value)
                if any(p[0] == "query" for p in got.paths):
                    queried = got
                    target = self._manager_method(got, leaf) or target
        if queried is not None:
            if leaf == "get_queryset":
                return queried
            if target is not None:
                return self._project_call(frame, call, target, args, kwargs, None, queried)
        if on_self:
            cls = self.self_classes[id(frame)]
            target = find_method(self.project, cls, func.attr) or target
        if target is not None:
            return self._project_call(frame, call, target, args, kwargs,
                                      self.self_classes[id(frame)] if on_self or is_super else None)

        # A library, query or unknown call from here on: only a filtering step can carry the user.
        literal = isinstance(func, ast.Attribute) and isinstance(func.value, (ast.Constant, ast.JoinedStr))
        if isinstance(func, ast.Attribute) and not literal and leaf not in _FILTER_STEPS \
                and not self._imported_lib(frame, func, q):
            weaken = _not_an_owner if leaf in _NON_FILTER_STEPS else _unsure
            args = [weaken(v) for v in args]
            kwargs = [(k, weaken(v)) for k, v in kwargs]
        kwargs = [(k, _not_an_owner(v) if k in _NON_FILTER_KW else v) for k, v in kwargs]
        everything = args + [v for _k, v in kwargs]

        recv = _NOTHING
        if queried is not None:
            recv = queried
        elif isinstance(func, ast.Attribute) and not is_super:
            recv = self.eval(frame, func.value)
        elif not isinstance(func, ast.Name) and not is_super:
            recv = self.eval(frame, func)

        instances = [p[1] for p in recv.paths if p[0] == "inst"]
        if instances:
            # A method we cannot find (inherited from a library) still works on the receiver.
            serializer = leaf in _SERIALIZERS
            unseen = everything if serializer else everything + [recv]
            kept = recv if serializer else recv._replace(marks=recv.marks - {USER, USER_UNSURE})
            out = []
            for cls in instances:
                m = find_method(self.project, cls, leaf)
                if m is None:
                    self._unfollowed(unseen)
                    out.append(_pass_through(_beside_queries(everything) + [kept]))
                else:
                    out.append(self._project_call(frame, call, m, *written, cls))
            if len(instances) < len(recv.paths):
                self._unfollowed(unseen)
                out.append(_pass_through(everything + [recv]))
            return _must(out)

        if leaf == "get_object" and (on_self or is_super) and self.framework == "django":
            return self._implicit(frame, call, self.self_classes[id(frame)])
        if leaf == "get_queryset" and (on_self or is_super):
            cls = self.self_classes[id(frame)]
            return self._query(cls.module if cls else module, self._view_model(cls))

        got = self._load(frame, call, leaf, q, recv, args, kwargs)
        if got is not None:
            return got
        return self._library(frame, call, leaf, q, recv, args, kwargs, is_super or on_self)

    def _unfollowed(self, vals: list) -> None:
        if not self.readonly and any(REQUEST in v.marks for v in vals):
            self.truncated = True

    def _imported_lib(self, frame: Frame, func, q: str) -> bool:
        """The call is on something imported from a library, not merely named like one."""
        module = frame.fn.module
        root = func
        while isinstance(root, (ast.Attribute, ast.Call, ast.Subscript)):
            root = root.func if isinstance(root, ast.Call) else root.value
        return (isinstance(root, ast.Name) and self.project.binding(module, root.id) is not None
                and not q.startswith("flask.g.") and q.partition(".")[0] in _LIBS
                and self.project.module(q.partition(".")[0]) is None
                and not self.project.local_unresolved(module, dotted(func) or "?"))

    def _library(self, frame: Frame, call: ast.Call, leaf: str, q: str, recv: _Val, args: list,
                 kwargs: list, view_call: bool) -> _Val:
        func = call.func
        everything = args + [v for _k, v in kwargs]
        module = frame.fn.module
        known = False
        lib = False
        if isinstance(func, ast.Name) and self.project.binding(module, func.id) is None:
            known = func.id in _BUILTINS and func.id not in frame.binds
        else:
            lib = known = self._imported_lib(frame, func, q)
        if isinstance(func, ast.Attribute):
            owner = dotted(func.value).rpartition(".")[2]
            if any(p[0] == "lib" for p in recv.paths):
                lib = known = True
            if leaf in _DATA_METHODS and self._client_data(recv):
                known = True
            if isinstance(func.value, (ast.Constant, ast.JoinedStr)) and leaf in _DATA_METHODS:
                known = True
            if leaf in _LOG_METHODS and owner.lower() in _LOGGERS:
                known = True
            if leaf in _SESSION_WRITES and owner.lower() in ("session", "db"):
                known = True
            if leaf in _COLUMN_METHODS and self._is_model(frame, getattr(func.value, "value", None)):
                known = True
            if any(p[0] == "query" for p in recv.paths) and leaf in _QUERY_METHODS | _MANAGER_METHODS:
                known = True
            if leaf in _MUTATORS and isinstance(func.value, ast.Name) and func.value.id in frame.binds:
                if not recv.paths or recv.paths == frozenset({_DATA}):
                    known = True
                    if not self.readonly and any(v.marks for v in everything):
                        self._bind(frame.binds, func.value.id, id(call), _pass_through(everything), True)
            if view_call and (leaf in _VIEW_METHODS or isinstance(func.value, ast.Call)):
                known = True
        if leaf in _OPAQUE_ACCESS and not any(p[0] == "query" for p in recv.paths):
            selects = [v for v in everything if any(p[0] == "query" and p[2] for p in v.paths)]
            if leaf in ("execute", "scalar", "scalars") and selects:
                return _union(selects)
            if not any(p[0] == "query" for v in everything for p in v.paths):
                self._unfollowed(everything)
        # A project function handed to someone else runs where we cannot see it.
        for a in list(call.args) + [k.value for k in call.keywords]:
            if isinstance(a, (ast.Name, ast.Attribute)) and not self._is_model(frame, a):
                sym = self.project.resolve(module, dotted(a) or "?")
                passed = sym is not None and sym.kind in ("function", "method")
                if passed or (isinstance(a, ast.Name) and a.id in self.locals[id(frame)]):
                    self._unfollowed(everything)
        if not known:
            self._unfollowed(everything)
            *everything, recv = _beside_queries(everything + [recv])

        vals = everything + ([recv] if recv.marks else [])
        if leaf in ("get", "pop", "setdefault", "getlist") and isinstance(func, ast.Attribute) and recv.paths:
            key = _const_str(call.args[0]) if call.args else None
            got = self._with_stored(frame, func.value, key, self._item(frame, recv, key))
            default = [v for i, v in enumerate(args) if i == 1] + [v for k, v in kwargs if k == "default"]
            return _union([got] + [d for d in default if d.marks]) if default else got
        out = _pass_through(vals)
        if self._is_verify(leaf, q, call):
            out = out._replace(raw=_EMPTY)
        if lib:
            out = out._replace(paths=out.paths | {("lib",)})
        return out

    @staticmethod
    def _is_verify(leaf: str, q: str, call: ast.Call) -> bool:
        if not (q in pyauth._VERIFY_QUALIFIED or pyauth._VERIFY_LEAF.match(leaf)):
            return False
        return not pyauth._is_unverified(call)

    def _nested(self, frame: Frame, call: ast.Call, fn: ast.AST, args: list, kwargs: list) -> _Val:
        """A call to a function defined inside this one: same scope, arguments bound to it."""
        a = fn.args
        names = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]
        for i, v in enumerate(args):
            if not self.readonly and names:
                self._bind(frame.binds, names[min(i, len(names) - 1)], (id(call), i), v)
        for k, v in kwargs:
            if not self.readonly and k in names:
                self._bind(frame.binds, k, (id(call), k), v)
        return _must(self.eval(frame, r.value) for r in ast.walk(fn)
                     if isinstance(r, ast.Return) and r.value is not None and not _is_empty_literal(r.value))

    def _project_call(self, frame: Frame, call: ast.Call, target: Symbol, args: list, kwargs: list,
                      self_class: Optional[Symbol], query: Optional[_Val] = None) -> _Val:
        everything = args + [v for _k, v in kwargs]
        if target.kind == "class":
            init = find_method(self.project, target, "__init__")
            if init is not None:
                self._project_call(frame, call, init, args, kwargs, target)
            got = _pass_through(everything)
            return got._replace(paths=frozenset({("inst", target)}))
        if target.kind not in ("function", "method"):
            self._unfollowed(everything)
            return _pass_through(everything)
        if _is_stub(target):
            self._unfollowed(everything)
        child = self._child(frame, call, target, self_class)
        if child is None:
            return _pass_through(everything)
        if not self.readonly:
            self._bind_args(child, call, args, kwargs)
            own = child.fn.node.args.posonlyargs + child.fn.node.args.args
            if query is not None and child.fn.kind == "method" and own:
                self.query_frames.add(id(child))
                self._bind(child.binds, own[0].arg, id(call), query)
        slot = child.returns.get("return")
        if slot:
            return self._read(slot)
        # Not run yet: a queryset method still returns a query, not an unknown value.
        return _NOTHING if query is None else _Val(paths=query.paths)

    def _child(self, frame: Frame, call, target: Symbol, self_class: Optional[Symbol]) -> Optional[Frame]:
        up: Optional[Frame] = frame
        while up is not None:
            if up.fn.node is target.node:
                return up  # recursion: feed the frame already on the stack
            up = up.caller
        key = (id(frame), id(call), target)
        child = self.children.get(key)
        if child is None and not self.readonly:
            child = self._frame(target, frame, call, frame.depth + 1, self_class)
            if child is not None:
                self.children[key] = child
        return child

    def _bind_args(self, child: Frame, call, args: list, kwargs: list) -> None:
        a = child.fn.node.args
        pos = [p.arg for p in a.posonlyargs + a.args]
        if child.fn.kind == "method" and pos and not any(
                dotted(d) == "staticmethod" for d in child.fn.node.decorator_list):
            pos = pos[1:]
        kwonly = [p.arg for p in a.kwonlyargs]
        got: dict = {}
        spread = []
        for i, (node, v) in enumerate(zip(call.args, args)):
            if isinstance(node, ast.Starred):
                spread.append(v)
            elif i < len(pos):
                got.setdefault(pos[i], []).append(v)
            elif a.vararg:
                got.setdefault(a.vararg.arg, []).append(v)
        for k, v in kwargs:
            if k is None:
                spread.append(v)
            elif k in pos or k in kwonly:
                got.setdefault(k, []).append(v)
            elif a.kwarg:
                got.setdefault(a.kwarg.arg, []).append(v)
        if spread:
            for p in pos + kwonly + [x.arg for x in (a.vararg, a.kwarg) if x]:
                got.setdefault(p, []).extend(spread)
        for name in pos + kwonly + [x.arg for x in (a.vararg, a.kwarg) if x]:
            if name in got:
                self._bind(child.binds, name, id(call), _union(got[name]))

    # -- loads ----------------------------------------------------------------

    def _is_model(self, frame: Frame, node) -> bool:
        """A class name: a project class, or a CamelCase name that is not a local."""
        name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
        if not name or name.split(".")[0] in frame.binds:
            return False
        sym = self.project.resolve(frame.fn.module, name)
        if sym is not None:
            return sym.kind == "class"
        leaf = name.rpartition(".")[2]
        return leaf[:1].isupper() and not leaf.isupper() or name == "self.model"

    def _model_of(self, frame: Frame, node) -> str:
        if isinstance(node, ast.Attribute) and not self._is_model(frame, node):
            node = node.value
        return dotted(node).rpartition(".")[2] if self._is_model(frame, node) else ""

    def _load(self, frame: Frame, call: ast.Call, leaf: str, q: str, recv: _Val, args: list,
              kwargs: list) -> Optional[_Val]:
        func = call.func
        is_attr = isinstance(func, ast.Attribute)
        passed = list(call.args) + [k.value for k in call.keywords]
        keys = args + [v for k, v in kwargs if k not in _NOT_KEY_KW]
        everything = args + [v for _k, v in kwargs]

        if leaf in ("get_object_or_404", "get_list_or_404") and args:
            queries = [p for p in args[0].paths if p[0] == "query"]
            model = queries[0][1] if queries else self._model_of(frame, call.args[0])
            sid = self._site(frame, call, model, keys[1:], args[0])
            return self._loaded(sid, everything[1:])

        if leaf == "select" and not (is_attr and recv.paths and ("lib",) not in recv.paths) and call.args:
            model = self._model_of(frame, call.args[0])
            # The selected columns do not filter.
            return self._query(frame.fn.module, model, _not_an_owner(_pass_through(everything)).marks)

        if is_attr and leaf == "query" and call.args:
            return self._query(frame.fn.module, self._model_of(frame, call.args[0]))

        queries = sorted((p for p in recv.paths if p[0] == "query"), key=lambda p: (p[2], p[1], repr(p[3])))
        if is_attr and queries and not _BY_ID.match(leaf):
            if leaf not in _QUERY_METHODS | _MANAGER_METHODS:
                self._unfollowed(everything)  # a custom manager method or raw SQL
            return self._step(frame, call, leaf, queries, recv, keys, everything)

        if is_attr and leaf in ("get", "get_or_404") and len(call.args) >= 2 and self._is_model(frame, call.args[0]):
            sid = self._site(frame, call, self._model_of(frame, call.args[0]), keys[1:], recv)
            return self._loaded(sid, everything[1:])

        lib_receiver = any(p[0] == "lib" for p in recv.paths)
        data_receiver = self._client_data(recv)
        if (is_attr and leaf in _DJANGO_STEPS and not lib_receiver and not data_receiver
                and q.partition(".")[0] not in _LIBS):
            q_objects = any(isinstance(a, ast.Call) and dotted(a.func).rpartition(".")[2] == "Q" for a in call.args)
            if q_objects or any(k not in _NOT_KEY_KW for k, _v in kwargs):
                sid = self._site(frame, call, "", keys, recv)
                if sid:
                    return _Val(frozenset({f"load:{sid}"}), paths=frozenset({("query", "", sid, ())}),
                                raw=self._chosen(recv, keys))
                return _pass_through(everything)

        if leaf == "get_item":
            key_vals = [v for k, v in kwargs if k == "Key"]
            if key_vals:
                node = next(k.value for k in call.keywords if k.arg == "Key")
                sid = self._site(frame, call, "", self._conditions(frame, node))
                return self._loaded(sid, key_vals)
        if is_attr and leaf == "find_one" and keys:
            model = dotted(func.value).rpartition(".")[2]
            node = passed[0] if passed else None
            sid = self._site(frame, call, model, self._conditions(frame, node), recv)
            return self._loaded(sid, keys)
        if _BY_ID.match(leaf):
            return self._loaded(self._site(frame, call, "", keys, recv), everything)
        return None

    def _conditions(self, frame: Frame, node) -> list:
        """The values of a key document. In a literal dict each entry is its own
        condition, so an owner entry stays visible beside the requested id."""
        if isinstance(node, ast.Dict) and None not in node.keys:
            return [self.eval(frame, v) for v in node.values]
        return [self.eval(frame, node)]

    @staticmethod
    def _chosen(recv: _Val, keys: list) -> frozenset:
        """`raw` of a loaded object: the client picked which one."""
        return frozenset({"input"}) if "input" in _union(keys).raw | recv.raw else _EMPTY

    def _loaded(self, sid: int, vals: list) -> _Val:
        """The result of a load: the object, or (no request key) what the key arguments were."""
        u = _union(vals)
        if sid:
            raw = frozenset({"input"}) if "input" in u.raw else _EMPTY
            return _data({f"load:{sid}"}, raw=raw)
        return _data(_norm(u.marks - {REQUEST}), u.origins)

    def _step(self, frame: Frame, call: ast.Call, leaf: str, queries: list, recv: _Val, keys: list,
              everything: list) -> _Val:
        """One method of a query chain. The whole chain is one load site."""
        model = next((p[1] for p in queries if p[1]), "")
        sid = max(p[2] for p in queries)
        keyed = leaf in _KEYED_STEPS
        if keyed and sid and sid in self.by_id:
            site = self.by_id[sid]
            val = _union(keys)
            marks = val.marks
            # The user counts only when this step is part of the same expression as the load.
            if not any(n is site.node for n in ast.walk(call)):
                marks = marks - {USER, USER_UNSURE}
            if not self.readonly:
                self._grow(site, marks, val.origins)
        elif keyed:
            sid = self._site(frame, call, model, keys, recv)
        marks = recv.marks | _union(everything).marks
        if leaf == "union":
            marks = _must([recv, *everything]).marks
        if sid:
            marks = frozenset({f"load:{sid}"})
        managers = next((p[3] for p in queries if p[3]), ())
        return _Val(marks, paths=frozenset({("query", model, sid, managers)}), raw=self._chosen(recv, keys))

    def _query(self, module: str, model: str, marks: frozenset = _EMPTY) -> _Val:
        """A query on `model`: ("query", model name, load site number, manager classes)."""
        managers = self._managers(module, model) if model else ()
        return _Val(marks, paths=frozenset({("query", model.rpartition(".")[2], 0, managers)}))

    def _managers(self, module: str, model: str) -> tuple:
        """The project classes whose methods `<model>.objects` offers."""
        cache = self.project.__dict__.setdefault("_manager_cache", {})
        if (module, model) not in cache:
            cache[module, model] = self._read_managers(module, model)
        return cache[module, model]

    def _read_managers(self, module: str, model: str) -> tuple:
        cls = self.project.resolve(module, model)
        if cls is None or cls.kind != "class":
            return ()
        for c in [cls, *class_bases(self.project, cls)]:
            for st in getattr(c.node, "body", []):
                if isinstance(st, ast.Assign) and any(dotted(t) == "objects" for t in st.targets):
                    return tuple(self._manager_classes(c.module, st.value, set()))
        return ()

    def _manager_classes(self, module: str, value, seen: set) -> list:
        """`X()`, `X.as_manager()`, `Y.from_queryset(X)()`, or a name assigned one of these."""
        def classes(expr) -> list:
            sym = self.project.resolve(module, dotted(expr) or "?")
            if sym is None or sym in seen:
                return []
            seen.add(sym)
            if sym.kind == "assign":
                return self._manager_classes(sym.module, getattr(sym.node, "value", None), seen)
            if sym.kind != "class":
                return []
            out = [sym]
            own = find_method(self.project, sym, "get_queryset")
            for r in ast.walk(own.node) if own is not None else ():
                if isinstance(r, ast.Return) and r.value is not None:
                    for n in ast.walk(r.value):
                        if isinstance(n, ast.Call):
                            made = self.project.resolve(own.module, dotted(n.func) or "?")
                            if made is not None and made.kind == "class" and made not in seen:
                                seen.add(made)
                                out.append(made)
            return out

        if not isinstance(value, ast.Call):
            return []
        func = value.func
        if isinstance(func, ast.Attribute) and func.attr == "as_manager":
            return classes(func.value)
        if isinstance(func, ast.Attribute) and func.attr == "from_queryset" and value.args:
            return classes(func.value) + classes(value.args[0])
        if isinstance(func, ast.Call):
            return self._manager_classes(module, func, seen)
        return classes(func)

    def _manager_method(self, query: _Val, name: str) -> Optional[Symbol]:
        for p in sorted(query.paths, key=repr):
            for cls in p[3] if p[0] == "query" else ():
                found = find_method(self.project, cls, name)
                if found is not None:
                    return found
        return None

    def _view_model(self, cls: Optional[Symbol]) -> str:
        if cls is None:
            return ""
        for c in [cls, *class_bases(self.project, cls)]:
            for st in getattr(c.node, "body", []):
                if isinstance(st, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id in ("queryset", "model") for t in st.targets):
                    v = st.value
                    while isinstance(v, (ast.Call, ast.Attribute)):
                        if isinstance(v, ast.Attribute) and v.attr == "objects":
                            v = v.value
                            break
                        v = v.func if isinstance(v, ast.Call) else v.value
                    return dotted(v).rpartition(".")[2]
        return ""

    def _lookup_names(self, cls: Symbol) -> frozenset:
        found: list = []
        for c in [cls, *class_bases(self.project, cls)]:
            for st in getattr(c.node, "body", []):
                if isinstance(st, ast.Assign) and _const_str(st.value):
                    for t in st.targets:
                        if isinstance(t, ast.Name) and t.id in (
                                "lookup_url_kwarg", "lookup_field", "pk_url_kwarg", "slug_url_kwarg"):
                            found.append((t.id, st.value.value))
        named = dict(reversed(found))
        if "lookup_url_kwarg" in named:
            return frozenset({named["lookup_url_kwarg"]})
        out = {v for v in named.values()} or {"pk"}
        if self.path_params and not out & self.path_params:
            out |= self.path_params
        return frozenset(out)

    def _implicit(self, frame: Frame, node, cls: Optional[Symbol]) -> _Val:
        names = self._lookup_names(cls) if cls is not None else frozenset({"pk"})
        for s in self.by_id.values():
            if s.implicit:
                return _data({f"load:{s.id}"})
        sid = self._site(frame, node, self._view_model(cls), [_data({REQUEST}, names)], implicit=True)
        own = find_method(self.project, cls, "get_queryset") if cls is not None else None
        if sid and own is not None and own.kind == "method":
            child = self._child(frame, node if isinstance(node, ast.Call) else None, own, cls)
            if child is not None:
                self.querysets[sid] = child
        return _data({f"load:{sid}"}) if sid else _NOTHING

    # -- entries ---------------------------------------------------------------

    def seed(self, frame: Frame, name: str, val: _Val) -> None:
        self._bind(frame.binds, name, "arg", val)

    def seed_fastapi(self, frame: Frame) -> None:
        """Bind a handler's or dependency's own parameters (run every round)."""
        if id(frame) in self.seeding:
            return  # a dependency that depends on itself, directly or through others
        self.seeding.add(id(frame))
        try:
            self._seed_params(frame)
        finally:
            self.seeding.discard(id(frame))

    def _seed_params(self, frame: Frame) -> None:
        fn = frame.fn
        for name, ann, default in pyentry._params(fn):
            deps = [(fn.module, pyentry._ann_parts(ann)[0], c) for c in pyentry._depends_calls(default)]
            deps += _annotation_depends(self.project, fn.module, ann)
            if deps:
                self.seed(frame, name, _union(self._dependency(frame, m, c, base, name) for m, base, c in deps))
                continue
            members = pyentry._members(ann)
            kinds = [pyentry._framework_kind(self.project, fn.module, m) for m in members]
            if "request" in kinds:
                self.seed(frame, name, _Val(frozenset({REQUEST}), _EMPTY, frozenset({("req",)}),
                                            frozenset({"input"})))
            elif kinds and all(k == "framework" for k in kinds):
                continue
            else:
                self.seed(frame, name, _data({REQUEST}, {name}, {_raw_label(name)}))
                for m in members:
                    cls = self.project.resolve(fn.module, dotted(m) or "?")
                    if cls is not None and cls.kind == "class":
                        self.seed(frame, name, _Val(paths=frozenset({("inst", cls), _DATA})))

    def _dependency(self, frame: Frame, module: str, call: ast.Call, ann, param: str) -> _Val:
        """What `param = Depends(x)` receives. `module` is where `call` is written."""
        node = call.args[0] if call.args else next(
            (k.value for k in call.keywords if k.arg == "dependency"), None)
        if node is None:
            members = pyentry._members(ann)
            node = members[0] if members else None
        name = dotted(node) if node is not None else ""
        unresolved = _data({REQUEST}, {param}, {_raw_label(param)})
        if not name:
            self.truncated = True
            return unresolved
        sym = self.project.resolve(module, name)
        leaf = name.rpartition(".")[2]
        value = getattr(sym.node, "value", None) if sym is not None and sym.kind == "assign" else None
        if (isinstance(value, ast.Call) and dotted(value.func).rpartition(".")[2] in _SCHEMES) \
                or (sym is None and leaf in _SCHEMES):
            return _data({REQUEST}, {param}, {"cred"})
        verdict = pyauth.classify_guard(self.project, module, name, set(), None).verdict
        targets = pyentry._dep_target(self.project, module, call, ann)
        returned = []
        cls = sym if sym is not None and sym.kind == "class" else None
        for t in targets:
            child = self._child(frame, call, t, cls)
            if child is None:
                returned.append(unresolved)
                continue
            self.roots.add(t.node)
            self.seed_fastapi(child)
            if cls is not None and t.node.name == "__init__":
                args = [self._read(s) for n, s in child.binds.items() if "arg" in s]
                got = _pass_through(args)
                returned.append(got._replace(paths=got.paths | {("inst", cls)}))
            else:
                slot = child.returns.get("return")
                if slot:
                    returned.append(self._read(slot))
        out = _must(returned) if targets else unresolved
        if verdict in ("protects", "unknown") and not out.raw:
            mark = USER if verdict == "protects" else USER_UNSURE
            paths = frozenset(p for p in out.paths if p[0] == "inst") | {_DATA}
            return _Val(frozenset({mark}), _EMPTY, paths, _EMPTY)
        if verdict == "unknown" and not targets:
            return _data({USER_UNSURE})
        return out


def _annotation_depends(project: PyProject, module: str, ann, depth: int = 0) -> list:
    """[(module, type annotation, Depends/Security call)] carried by `Annotated[T, Depends(x)]`,
    written in place or behind module-level aliases. Each call is paired with the module it is
    written in, where its names are resolved."""
    if ann is None or depth > 4:
        return []
    base, meta = pyentry._ann_parts(ann)
    if base is not ann:  # Annotated[...] or a string annotation
        inner = _annotation_depends(project, module, base, depth + 1)
        return inner + [(module, base, c) for m in meta for c in pyentry._depends_calls(m)]
    sym = project.resolve(module, dotted(ann) or "?")
    if sym is None or sym.kind != "assign":
        return []
    return _annotation_depends(project, sym.module, getattr(sym.node, "value", None), depth + 1)


# -- public API -------------------------------------------------------------------


def _base_names(project: PyProject, cls: Symbol) -> set:
    names: set = set()
    for c in [cls, *class_bases(project, cls)]:
        for b in getattr(c.node, "bases", []):
            names.add(dotted(b).rpartition(".")[2])
    return names


def route_flow(project: PyProject, route, framework: str) -> RouteFlow:
    cache = project.__dict__.setdefault("_route_flows", {})
    hit = cache.get((id(route), framework))
    if hit is not None and hit[0] is route:
        return hit[1]
    flow = _route_flow(project, route, framework)
    cache[(id(route), framework)] = (route, flow)
    return flow


def _route_flow(project: PyProject, route, framework: str) -> RouteFlow:
    eng = _Engine(project, framework, route.path)
    entries = pyentry.entries_for_route(project, route, framework)
    sym = pyentry.handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = pyentry._unalias(project, sym)
    cls = sym if sym is not None and sym.kind == "class" else None
    eng.view = cls
    if not entries and cls is None:
        eng.truncated = True

    roots: list = []  # (frame, entry) for the entry points
    called = set()
    if cls is not None:
        for e in entries:
            fn = e.functions[0]
            for n in ast.walk(fn.node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                        and dotted(n.func.value) == "self" and n.func.attr.startswith("_"):
                    called.add(n.func.attr)
    for e in entries:
        fn = e.functions[0]
        if fn.node in eng.roots or (cls is not None and fn.node.name in called):
            continue  # already a dependency frame, or a private helper reached through its callers
        frame = eng._frame(fn, None, None, 0, cls)
        if frame is None:
            break
        eng.roots.add(fn.node)
        roots.append((frame, e))
        if framework == "fastapi":
            eng.seed_fastapi(frame)

    def seeds() -> None:
        for frame, e in roots:
            if framework == "fastapi":
                eng.seed_fastapi(frame)
                continue
            for name, _ann, _d in pyentry._params(frame.fn):
                if name in e.request_params:
                    eng.seed(frame, name, _Val(frozenset({REQUEST}), _EMPTY, frozenset({("req",)}),
                                               frozenset({"input"})))
                else:
                    eng.seed(frame, name, _data({REQUEST}, {name}, {"input"}))

    if cls is not None and framework == "django" and find_method(project, cls, "get_object") is None:
        names = _base_names(project, cls)
        kind = str(route.meta.get("view_kind", "view"))
        detail = kind == "detail" or (kind == "view" and bool(eng.path_params))
        if names & _GENERIC_OBJECT_VIEWS and kind != "list" and not kind.startswith("action:") \
                or names & _VIEWSETS and detail:
            frame = Frame(cls, {}, {}, None, None)
            eng.frames.append(frame)
            eng.self_classes[id(frame)] = cls
            eng.locals[id(frame)] = {}
            eng._implicit(frame, cls.node, cls)

    eng.solve(seeds)
    return eng.finish()


def lambda_flow(project: PyProject, entry_point) -> RouteFlow:
    cache = project.__dict__.setdefault("_lambda_flows", {})
    key = (str(entry_point.file), entry_point.line, entry_point.handler_name)
    hit = cache.get(key)
    if hit is None:
        hit = cache[key] = _lambda_flow(project, entry_point)
    return hit


def _lambda_handler(project: PyProject, entry_point) -> Optional[Symbol]:
    mod = project.module_for_rel(str(entry_point.file))
    if mod is None:
        return None
    leaf = entry_point.handler_name.rpartition(".")[2]
    lines = {entry_point.line, entry_point.source_start_line}
    for qual, kind, node in pyentry._defs(mod.pf.tree):
        if kind == "class" or node.name != leaf:
            continue
        if node.lineno in lines or any(d.lineno in lines for d in node.decorator_list):
            return Symbol(mod.name, qual, kind, node)
    return None


def _lambda_flow(project: PyProject, entry_point) -> RouteFlow:
    eng = _Engine(project, "lambda")
    handler = _lambda_handler(project, entry_point)
    frame = eng._frame(handler, None, None, 0, None) if handler is not None else None
    if frame is None:
        eng.truncated = True
        return eng.finish()
    rows = pyentry._params(handler)

    def seeds() -> None:
        if rows:
            eng.seed(frame, rows[0][0], _Val(frozenset({REQUEST}), _EMPTY, frozenset({("ev",)}),
                                             frozenset({"input"})))

    eng.solve(seeds)
    return eng.finish()


def _query(flow: RouteFlow, frame: Frame, node) -> _Val:
    flow.engine.memo = {}  # keyed by node identity: a caller's temporary node must not hit a stale entry
    return flow.engine.eval(frame, node)


def expr_marks(project: PyProject, flow: RouteFlow, frame: Frame, node) -> frozenset:
    return flow.engine.visible(_query(flow, frame, node).marks)


def expr_origins(project: PyProject, flow: RouteFlow, frame: Frame, node) -> frozenset:
    return _query(flow, frame, node).origins
