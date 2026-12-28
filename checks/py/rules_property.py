"""Property-level and function-level authorization.

  mass_assignment / lambda_mass_assignment  -> MASS-001 (over-posting)
  exposure                                  -> PY-AUTHZ-002 (excessive data exposure)
  function_level / lambda_function_level    -> PY-AUTHZ-003 (admin function behind authentication only)

A value or class that cannot be read is REVIEW, never clean. Request data and the
current user come from `valueflow`; the structure of the code is read here.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Optional

from checks.py import auth as pyauth
from checks.py import entry as pyentry
from checks.py import valueflow as vf
from checks.py.callgraph import class_bases, find_method
from checks.py.lambda_util import dotted
from checks.py.project import PyProject, Symbol
from checks.py.rulebase import call_sites, py_finding
from checks.py.rules_object import OWNED, _bindings_of, _leaf, _shape, _trigger, ownership
from checks.py.guards import _suppresses
from checks.py.rules_taint import _is_test_module, caller_text, dedupe_routes, pick_route, with_callers
from checks.py.parse import quiet_parse
from core.models import Finding

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_WRITABLE = frozenset({"POST", "PUT", "PATCH"})
REQ, USER = vf.REQUEST, vf.USER


def _segments(name: str) -> list:
    return [s.lower() for s in pyauth._NAME_SEGMENT.findall(name)]


def write_sensitive(name: str) -> bool:
    segs = _segments(name)
    return "_".join(segs) in ("is_admin", "is_staff", "is_superuser", "balance", "price", "verified") \
        or bool(segs) and segs[0] in ("role", "roles", "permission", "permissions", "owner")


def read_sensitive(name: str) -> bool:
    segs = _segments(name)
    return "_".join(segs) in ("is_admin", "ssn", "api_key") \
        or bool(set(segs) & {"password", "hash", "token", "secret", "role"})


def _exposure_severity(names) -> str:
    return "high" if any(set(_segments(n)) & {"password", "hash", "secret"} for n in names) else "medium"


# -- models ----------------------------------------------------------------------------------


@dataclass(eq=False)
class ModelInfo:
    sym: Symbol
    kind: str  # "django" | "sqlalchemy" | "pydantic"
    fields: frozenset
    complete: bool


_DJANGO_AUTH = {"AbstractUser": {"password", "is_staff", "is_superuser", "groups", "user_permissions"},
                "AbstractBaseUser": {"password"},
                "PermissionsMixin": {"is_superuser", "groups", "user_permissions"}}
_PYDANTIC_BASES = frozenset({"pydantic.BaseModel", "pydantic.main.BaseModel", "pydantic.BaseSettings",
                             "pydantic_settings.BaseSettings", "ninja.Schema"})
_PLAIN_BASES = frozenset({"object", "abc.ABC", "typing.Generic", "enum.Enum"})


def _qual(project: PyProject, module: str, node) -> str:
    name = dotted(node)
    return project.qualify(module, name) if name else ""


def _base_kind(project: PyProject, cls: Symbol, base) -> tuple:
    """(kind or "", known, implied fields) of a base that is not a project class."""
    expr = base.value if isinstance(base, ast.Subscript) else base
    q = _qual(project, cls.module, expr)
    leaf = q.rpartition(".")[2]
    if leaf in _DJANGO_AUTH and q.startswith("django."):
        return "django", True, _DJANGO_AUTH[leaf]
    if q == "django.db.models.Model":
        return "django", True, set()
    if q in _PYDANTIC_BASES:
        return "pydantic", True, set()
    if q == "sqlmodel.SQLModel":
        return "sqlmodel", True, set()
    if q.startswith("sqlalchemy.") and leaf.startswith("DeclarativeBase"):
        return "sqlalchemy", True, set()
    head, _, attr = q.rpartition(".")
    sym = project.resolve(cls.module, dotted(expr) or "?")
    if sym is not None and sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call) and _leaf(value) in ("declarative_base", "as_declarative"):
            return "sqlalchemy", True, set()
    if attr == "Model" and head:
        owner = project.resolve(cls.module, dotted(expr).rpartition(".")[0] or "?")
        value = getattr(owner.node, "value", None) if owner is not None and owner.kind == "assign" else None
        if isinstance(value, ast.Call) and _leaf(value) == "SQLAlchemy":
            return "sqlalchemy", True, set()
    return "", q in _PLAIN_BASES, set()


def _chain(project: PyProject, cls: Symbol) -> list:
    return [cls, *class_bases(project, cls)]


def _external_bases(project: PyProject, chain: list):
    """(class, base node) for every base of the chain that is not itself a class of the chain."""
    for c in chain:
        for b in getattr(c.node, "bases", []):
            expr = b.value if isinstance(b, ast.Subscript) else b
            sym = project.resolve(c.module, dotted(expr) or "?")
            if sym is None or sym.kind != "class":
                yield c, b


def _class_fields(project: PyProject, cls: Symbol, kind: str) -> set:
    out: set = set()
    for st in cls.node.body:
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            if "ClassVar" not in ast.dump(st.annotation) and kind != "django":
                out.add(st.target.id)
            elif kind == "django" and isinstance(st.value, ast.Call):
                out.add(st.target.id)
        elif isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
            leaf = _leaf(st.value)
            if kind == "pydantic" and leaf != "Field" or leaf.endswith("Manager") or leaf == "as_manager":
                continue
            out.update(t.id for t in st.targets if isinstance(t, ast.Name))
    return {n for n in out if not n.startswith("_") and n not in ("model_config", "objects")}


def _orm_evidence(project: PyProject, chain: list) -> str:
    for c in chain:
        for st in c.node.body:
            value = getattr(st, "value", None) if isinstance(st, (ast.Assign, ast.AnnAssign)) else None
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__tablename__"
                                                  for t in st.targets):
                return "sqlalchemy"
            if isinstance(value, ast.Call):
                q = _qual(project, c.module, value.func)
                if q.startswith("django.db.models."):
                    return "django"
                if _leaf(value) in ("Column", "mapped_column"):
                    return "sqlalchemy"
    return ""


def _model_info(project: PyProject, cls: Symbol) -> Optional[ModelInfo]:
    chain = _chain(project, cls)
    kinds: set = set()
    implied: set = set()
    complete = True
    for c, b in _external_bases(project, chain):
        kind, known, extra = _base_kind(project, c, b)
        if kind:
            kinds.add(kind)
        complete = complete and known
        implied |= extra
    if "sqlmodel" in kinds:
        table = any(k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for c in chain for k in c.node.keywords)
        kind = "sqlalchemy" if table else "pydantic"
    else:
        kind = next((k for k in ("django", "sqlalchemy", "pydantic") if k in kinds), "") \
            or _orm_evidence(project, chain)
    if not kind:
        return None
    names = set(implied)
    for c in chain:
        names |= _class_fields(project, c, kind)
        if any(isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__table__" for t in st.targets)
               for st in c.node.body):
            complete = False  # reflected or hand-built table: the columns are not here
    return ModelInfo(cls, kind, frozenset(names), complete)


def models(project: PyProject) -> dict:
    """Every ORM and Pydantic class of the application, keyed "module:Class"."""
    hit = project.__dict__.get("_models")
    if hit is None:
        hit = {}
        for mod in project.iter_modules():
            for sym in project.symbols(mod.name).values():
                if sym.kind == "class":
                    info = _model_info(project, sym)
                    if info is not None:
                        hit[f"{sym.module}:{sym.qualname}"] = info
        project.__dict__["_models"] = hit
    return hit


def _class(project: PyProject, module: str, node) -> Optional[Symbol]:
    name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        name = node.value
    sym = project.resolve(module, name) if name else None
    return sym if sym is not None and sym.kind == "class" else None


def _info(project: PyProject, sym: Optional[Symbol]) -> Optional[ModelInfo]:
    return models(project).get(f"{sym.module}:{sym.qualname}") if sym is not None else None


# -- constants -------------------------------------------------------------------------------


def _const_set(project: PyProject, module: str, node, fn=None, depth: int = 0) -> Optional[frozenset]:
    """The strings of a collection that is constant in the code, else None."""
    if depth > 4 or node is None:
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
        elts = node.keys if isinstance(node, ast.Dict) else node.elts
        out: set = set()
        for e in elts:
            if isinstance(e, ast.Starred):
                inner = _const_set(project, module, e.value, fn, depth + 1)
                if inner is None:
                    return None
                out |= inner
            elif isinstance(e, ast.Constant) and isinstance(e.value, str):
                out.add(e.value)
            else:
                return None
        return frozenset(out)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.BitOr)):
        a = _const_set(project, module, node.left, fn, depth + 1)
        b = _const_set(project, module, node.right, fn, depth + 1)
        return a | b if a is not None and b is not None else None
    if isinstance(node, ast.Call) and _leaf(node) in ("frozenset", "set", "list", "tuple") and len(node.args) == 1:
        return _const_set(project, module, node.args[0], fn, depth + 1)
    if isinstance(node, ast.Name) and fn is not None:
        binds = _bindings_of(_shape(project, fn), node.id)
        if binds:
            return _const_set(project, module, binds[0][1], fn, depth + 1) if len(binds) == 1 else None
    name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
    if not name or name.startswith("request."):
        return None
    head, _, attr = name.partition(".")
    if fn is not None and head in ("self", "cls") and attr:
        for cls in project.symbols(module).values():
            if cls.kind == "class" and fn in cls.node.body:
                for c in _chain(project, cls):
                    for st in c.node.body:
                        if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr
                                                              for t in st.targets):
                            return _const_set(project, c.module, st.value, None, depth + 1)
        return None
    sym = project.resolve(module, name)
    if sym is None and "." in name:
        head, _, attr = name.rpartition(".")
        cls = project.resolve(module, head)
        if cls is not None and cls.kind == "class":
            for st in cls.node.body:
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets):
                    return _const_set(project, cls.module, st.value, None, depth + 1)
    if sym is not None and sym.kind == "assign":
        return _const_set(project, sym.module, getattr(sym.node, "value", None), None, depth + 1)
    return None


# -- MASS-001: code forms ----------------------------------------------------------------------

# Verdicts on a value written to a model: None is safe.
HIGH, FLAG, UNREAD = "high", "flag", "unread"
PRIVILEGED = "privileged"  # a privileged name the code lists, filled by the client (REVIEW, one lower)
_PRIVILEGED_REVIEW = "a privileged field is in the list the client fills; confirm the caller may set it"
_LOWER = {"high": "medium", "medium": "low"}


def _worst(values) -> Optional[str]:
    values = set(values)
    return next((v for v in (HIGH, FLAG, UNREAD, PRIVILEGED) if v in values), None)


def _extra_policy(project: PyProject, sym: Symbol) -> str:
    """"allow", "no" or "unread" for a Pydantic model's `extra` setting (nearest class wins)."""
    def read(value) -> str:
        if value is None:
            return ""
        if isinstance(value, ast.Constant):
            return "allow" if value.value == "allow" else "no"
        return "allow" if dotted(value).rpartition(".")[2] == "allow" else (
            "no" if dotted(value).rpartition(".")[2] in ("forbid", "ignore") else "unread")

    for c in _chain(project, sym):
        got = [read(k.value) for k in c.node.keywords if k.arg == "extra"]
        for st in c.node.body:
            if isinstance(st, ast.ClassDef) and st.name == "Config":
                got += [read(x.value) for x in st.body if isinstance(x, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "extra" for t in x.targets)]
            if isinstance(st, (ast.Assign, ast.AnnAssign)) and any(
                    isinstance(t, ast.Name) and t.id == "model_config"
                    for t in (st.targets if isinstance(st, ast.Assign) else [st.target])):
                v = st.value
                if isinstance(v, ast.Call) and _leaf(v) in ("ConfigDict", "SettingsConfigDict", "dict"):
                    got += [read(k.value) if k.arg else "unread" for k in v.keywords
                            if k.arg in ("extra", None)] or ["no"]
                elif isinstance(v, ast.Dict):
                    got += [read(x) if k is not None else "unread" for k, x in zip(v.keys, v.values)
                            if k is None or isinstance(k, ast.Constant) and k.value == "extra"] or ["no"]
                else:
                    got.append("unread")
        if got:
            return "allow" if "allow" in got else got[-1]
    return "no"


def _leaf_name(node) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def _exclude_auto(expr) -> ast.AST:
    return expr.value if isinstance(expr, ast.Await) else expr


@dataclass
class _Write:
    node: ast.AST
    module: str
    verdict: str
    severity: str
    review: str
    what: str


class _Writes:
    """MASS-001 code forms over the frames of one route or handler flow."""

    def __init__(self, project: PyProject, flow, view: Optional[Symbol] = None):
        self.project, self.flow, self.view = project, flow, view
        self.children: dict = {}
        for f in flow.frames:
            if f.caller is not None and f.call is not None:
                self.children.setdefault((id(f.caller), id(f.call)), []).append(f)

    def marks(self, frame, node) -> frozenset:
        return vf.expr_marks(self.project, self.flow, frame, node)

    def paths(self, frame, node) -> frozenset:
        return vf._query(self.flow, frame, node).paths

    def sent(self, frame, node) -> bool:
        """`node` is (part of) what the client sent."""
        got = vf._query(self.flow, frame, node)
        return bool(got.raw) or any(p[0] in ("req", "ev") for p in got.paths)

    # -- is the written value safe ------------------------------------------------

    def judge(self, frame, expr, depth: int = 0) -> Optional[str]:
        expr = _exclude_auto(expr)
        if REQ not in self.marks(frame, expr):
            return None
        if depth > 6:
            return UNREAD
        module, fn = frame.fn.module, frame.fn.node
        if isinstance(expr, ast.Dict):
            out = []
            for k, v in zip(expr.keys, expr.values):
                if k is None:
                    out.append(self.judge(frame, v, depth + 1))
                elif not isinstance(k, ast.Constant) and REQ in self.marks(frame, k):
                    out.append(FLAG)
                elif isinstance(k, ast.Constant) and write_sensitive(str(k.value)) and REQ in self.marks(frame, v):
                    out.append(PRIVILEGED)
            return _worst(out)
        if isinstance(expr, ast.DictComp):
            allowed = self._allowlisted(frame, expr)
            return FLAG if allowed is None else self._listed(allowed)
        if isinstance(expr, (ast.BoolOp, ast.IfExp)):
            parts = expr.values if isinstance(expr, ast.BoolOp) else [expr.body, expr.orelse]
            return _worst(self.judge(frame, v, depth + 1) for v in parts)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return _worst([self.judge(frame, expr.left, depth + 1), self.judge(frame, expr.right, depth + 1)])
        if isinstance(expr, ast.Attribute):
            if expr.attr in ("validated_data", "cleaned_data"):
                return self._validated(frame, expr.value)
            if dotted(expr) == "self.kwargs":
                return None
            if expr.attr == "__dict__":
                return self._dumped(frame, expr.value, None)
            return FLAG
        if isinstance(expr, ast.Name):
            return self._name(frame, expr.id, depth)
        if isinstance(expr, ast.Call):
            leaf = _leaf(expr)
            recv = expr.func.value if isinstance(expr.func, ast.Attribute) else None
            if leaf in ("model_dump", "dict") and recv is not None:
                return self._dumped(frame, recv, expr)
            if leaf in ("jsonable_encoder", "vars") and expr.args:
                return self._dumped(frame, expr.args[0], None)
            if leaf in ("dict", "deepcopy") and len(expr.args) == 1:
                return self.judge(frame, expr.args[0], depth + 1)
            if leaf == "copy" and recv is not None and not expr.args:
                return self.judge(frame, recv, depth + 1)
            kids = self.children.get((id(frame), id(expr)), ())
            returns = [(k, r.value) for k in kids if isinstance(k.fn.node, _FUNC)
                       for r in ast.walk(k.fn.node) if isinstance(r, ast.Return) and r.value is not None]
            if returns:
                return _worst(self.judge(k, v, depth + 1) for k, v in returns)
        return FLAG

    def _name(self, frame, name: str, depth: int) -> Optional[str]:
        fn = frame.fn.node
        if not isinstance(fn, _FUNC):
            return FLAG
        args = fn.args
        binds = _bindings_of(_shape(self.project, fn), name)
        out = []
        params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        if frame.caller is None and args.kwarg is not None and args.kwarg.arg == name and not binds:
            return None  # the URL pattern chose these keys
        if name in params:
            passed = self._argument(frame, name)
            out.append(self.judge(frame.caller, passed, depth + 1) if passed is not None else FLAG)
        elif not binds:
            out.append(FLAG)
        for _st, value in binds:
            if value is None:
                out.append(FLAG)
            elif not (isinstance(value, ast.Name) and value.id == name):
                out.append(self.judge(frame, value, depth + 1))
        for n in ast.walk(fn):  # keys added after the value was built
            if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and dotted(n.value) == name \
                    and not isinstance(n.slice, ast.Constant) and REQ in self.marks(frame, n.slice):
                out.append(FLAG)
            elif isinstance(n, ast.Assign) and any(
                    isinstance(t, ast.Subscript) and dotted(t.value) == name and isinstance(t.slice, ast.Constant)
                    and write_sensitive(str(t.slice.value)) for t in n.targets) and REQ in self.marks(frame, n.value):
                out.append(PRIVILEGED)
            elif isinstance(n, ast.Call) and _leaf(n) == "update" and isinstance(n.func, ast.Attribute) \
                    and dotted(n.func.value) == name:
                out += [self.judge(frame, a, depth + 1) for a in n.args]
                out += [self.judge(frame, k.value, depth + 1) for k in n.keywords if k.arg is None]
        return _worst(out)

    def _argument(self, frame, name: str):
        """The expression the caller passes for parameter `name`, or None."""
        call = frame.call
        if frame.caller is None or not isinstance(call, ast.Call):
            return None
        a = frame.fn.node.args
        pos = [p.arg for p in a.posonlyargs + a.args]
        if frame.fn.kind == "method" and pos:
            pos = pos[1:]
        for k in call.keywords:
            if k.arg == name:
                return k.value
        if name in pos and pos.index(name) < len(call.args):
            return call.args[pos.index(name)]
        return None

    @staticmethod
    def _listed(allowed: frozenset) -> Optional[str]:
        return PRIVILEGED if any(write_sensitive(n) for n in allowed) else None

    def _allowlisted(self, frame, comp: ast.DictComp) -> Optional[frozenset]:
        """The constant collection that keys come from or are filtered by, else None."""
        if len(comp.generators) != 1 or not isinstance(comp.key, ast.Name):
            return None
        gen = comp.generators[0]
        module, fn = frame.fn.module, frame.fn.node
        if isinstance(gen.target, ast.Name) and gen.target.id == comp.key.id:
            chosen = _const_set(self.project, module, gen.iter, fn)
            if chosen is not None:
                return chosen
        return next((got for got in (self._member(frame, c, comp.key.id, ast.In) for c in gen.ifs)
                     if got is not None), None)

    def _member(self, frame, cond, key: str, op) -> Optional[frozenset]:
        if isinstance(cond, ast.BoolOp) and isinstance(cond.op, ast.And) and op is ast.In:
            return next((got for got in (self._member(frame, v, key, op) for v in cond.values)
                         if got is not None), None)
        if isinstance(cond, ast.Compare) and len(cond.ops) == 1 and isinstance(cond.ops[0], op) \
                and isinstance(cond.left, ast.Name) and cond.left.id == key:
            return _const_set(self.project, frame.fn.module, cond.comparators[0], frame.fn.node)
        return None

    def _type_of(self, frame, node) -> Optional[ModelInfo]:
        for p in self.paths(frame, node):
            if p[0] == "inst":
                info = _info(self.project, p[1])
                if info is not None:
                    return info
        if isinstance(node, ast.Name) and isinstance(frame.fn.node, _FUNC):
            for name, ann, _d in pyentry._params(frame.fn):
                if name == node.id and ann is not None:
                    base, _meta = pyentry._ann_parts(ann)
                    for m in pyentry._members(base):
                        info = _info(self.project, _class(self.project, frame.fn.module, m))
                        if info is not None:
                            return info
                    passed = self._argument(frame, name)
                    return self._type_of(frame.caller, passed) if passed is not None else None
            passed = self._argument(frame, node.id)
            if passed is not None:
                return self._type_of(frame.caller, passed)
            for _st, value in _bindings_of(_shape(self.project, frame.fn.node), node.id):
                if isinstance(value, ast.Call):
                    f = value.func
                    if isinstance(f, ast.Attribute) and f.attr in ("model_validate", "parse_obj", "model_validate_json",
                                                                   "parse_raw"):
                        f = f.value
                    info = _info(self.project, _class(self.project, frame.fn.module, f))
                    if info is not None:
                        return info
        return None

    def _dumped(self, frame, recv, call: Optional[ast.Call]) -> Optional[str]:
        """`recv.model_dump()`: safe only for a closed, complete Pydantic model with nothing privileged."""
        info = self._type_of(frame, recv)
        if info is None or info.kind != "pydantic":
            # `request.args.to_dict()` / `form.dict()`: still just what the client sent.
            return FLAG if self.sent(frame, recv) else UNREAD
        sensitive = {f for f in info.fields if write_sensitive(f)}
        policy = _extra_policy(self.project, info.sym)
        if policy == "allow":
            return HIGH if sensitive else FLAG
        for k in (call.keywords if call is not None else []):
            chosen = _const_set(self.project, frame.fn.module, k.value, frame.fn.node) \
                if k.arg in ("include", "exclude") else None
            if chosen is not None:
                sensitive = sensitive & chosen if k.arg == "include" else sensitive - chosen
        if sensitive:
            return FLAG
        return UNREAD if policy == "unread" or not info.complete else None

    def _validated(self, frame, recv) -> Optional[str]:
        """`x.validated_data` / `x.cleaned_data`: the serializer or form decides."""
        classes: list = []
        values = [recv]
        if isinstance(recv, ast.Name) and isinstance(frame.fn.node, _FUNC):
            values = [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), recv.id) if v is not None]
        for v in values:
            if isinstance(v, ast.Call):
                got = _class(self.project, frame.fn.module, v.func)
                if got is not None:
                    classes.append(got)
        if not classes and self.view is not None:
            classes = _view_classes(self.project, self.view)[0]
        if not classes:
            return UNREAD
        out = []
        for cls in classes:
            kind = _form_kind(self.project, cls)
            if kind in ("modelserializer", "modelform"):
                continue  # judged on its own fields
            if not kind:
                out.append(UNREAD)
            elif any(write_sensitive(n) for n, (ro, _wo, _c) in _declared(self.project, cls).items() if not ro):
                out.append(FLAG)
        return _worst(out)

    # -- sinks ---------------------------------------------------------------------

    def _query_model(self, frame, node) -> tuple:
        """(is a database query, model class or None) for a receiver chain."""
        module = frame.fn.module
        cur = node
        query = False
        model = None
        while True:
            if isinstance(cur, ast.Call):
                if _leaf(cur) in ("query", "insert", "update", "select") and cur.args:
                    got = _class(self.project, module, cur.args[0])
                    if got is not None or isinstance(cur.args[0], (ast.Name, ast.Attribute)) \
                            and dotted(cur.args[0])[:1].isupper():
                        query, model = True, got
                if _leaf(cur) in ("filter", "filter_by", "where"):
                    query = True
                cur = cur.func
            elif isinstance(cur, ast.Attribute):
                if cur.attr in ("objects", "query"):
                    query = True
                    model = model or _class(self.project, module, cur.value)
                cur = cur.value
            elif isinstance(cur, ast.Subscript):
                cur = cur.value
            else:
                break
        for p in self.paths(frame, node):
            if p[0] == "query":
                query = True
                if model is None and p[1]:
                    model = next((i.sym for k, i in models(self.project).items() if k.endswith(f":{p[1]}")), None)
        return query, model

    def _target(self, frame, call: ast.Call) -> tuple:
        """(is a model write through `**`, model class or None)."""
        func, module = call.func, frame.fn.module
        leaf = _leaf(call)
        if isinstance(func, ast.Attribute):
            query, model = self._query_model(frame, func.value)
            if leaf in ("create", "update_or_create", "get_or_create"):
                related = any(m.startswith("load:") for m in self.marks(frame, func.value))
                return query or related, model
            if leaf == "values":
                return query, model
            if leaf == "update":
                if query:
                    return True, model
                if isinstance(func.value, ast.Name) and isinstance(frame.fn.node, _FUNC):
                    values = [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), func.value.id)]
                    if values and all(isinstance(v, ast.Dict) or isinstance(v, ast.Call) and _leaf(v) == "dict"
                                      for v in values):
                        return False, None
                return not dotted(func.value).endswith((".headers", ".cookies", ".session")), None
        cls = _class(self.project, module, func)
        if cls is not None:
            info = _info(self.project, cls)
            if info is not None:
                return info.kind != "pydantic", cls
            unknown = not all(_base_kind(self.project, c, b)[1]
                              for c, b in _external_bases(self.project, _chain(self.project, cls)))
            return unknown, None
        name = dotted(func)
        last = name.rpartition(".")[2]
        if name == "cls" or name == "self.model":
            return True, None
        if not last[:1].isupper() or last.isupper() or self.project.resolve(module, name) is not None:
            return False, None
        head = self.project.qualify(module, name).partition(".")[0]
        if isinstance(func, ast.Name) and self.project.binding(module, name) is None and name in vf._BUILTINS:
            return False, None
        return head not in _NOT_ORM_LIBS, None

    def writes(self) -> list:
        out: list = []
        for frame in self.flow.frames:
            fn = frame.fn.node
            if not isinstance(fn, _FUNC):
                continue
            for n in ast.walk(fn):
                if not isinstance(n, ast.Call):
                    continue
                if isinstance(n.func, ast.Name) and n.func.id == "setattr" and len(n.args) == 3:
                    verdict = self._setattr(frame, n)
                    if verdict:
                        out.append(self._bulk(frame, n, verdict, "setattr"))
                    continue
                if isinstance(n.func, ast.Attribute) and n.args and (
                        n.func.attr == "sqlmodel_update" or n.func.attr == "update" and (
                            dotted(n.func.value).endswith("__dict__") or isinstance(n.func.value, ast.Call)
                            and _leaf(n.func.value) == "vars")):
                    verdict = self.judge(frame, n.args[0])
                    if verdict:
                        out.append(self._bulk(frame, n, verdict, f"{_leaf(n)} on the object"))
                    continue
                out += self._construct(frame, n)
                out += self._method_call(frame, n)
        return out

    # -- methods of a loaded object --------------------------------------------------

    def _method_call(self, frame, call: ast.Call) -> list:
        """`obj.meth(data)` on a model the value flow did not follow into."""
        func = call.func
        if not isinstance(func, ast.Attribute) or self.children.get((id(frame), id(call))):
            return []
        passed = [*call.args, *(k.value for k in call.keywords)]
        if not any(REQ in self.marks(frame, a) for a in passed):
            return []
        found = _Types(self.project, self.flow, self.view).of(frame, func.value)
        held = {i for _k, i, _g in found if i is not None and i.kind != "pydantic"}
        if not held and dotted(func.value) in _USER_ROOTS:  # the signed-in user is a loaded model too
            held = {i for i in models(self.project).values()
                    if i.kind != "pydantic" and find_method(self.project, i.sym, func.attr) is not None}
        out: list = []
        for info in sorted(held, key=lambda i: (i.sym.module, i.sym.qualname)):
            method = find_method(self.project, info.sym, func.attr)
            if method is not None and isinstance(method.node, _FUNC):
                out += _MethodWrites(self, frame, call, method).writes_in()
            elif func.attr not in _CONSTRUCT_CALLS and self._instance(frame, func.value) \
                    and any(self._bulk_value(frame, a) for a in passed):
                out.append(_Write(call, frame.fn.module, UNREAD, "medium",
                                  f"`{func.attr}` of `{info.sym.qualname}` is not in the code",
                                  f"request data is handed to a method of `{info.sym.qualname}`"))
        return out

    def _instance(self, frame, node, depth: int = 0) -> bool:
        """One object, not a queryset."""
        node = _exclude_auto(node)
        if isinstance(node, ast.Call):
            return _leaf(node) in _ONE_OBJECT or _class(self.project, frame.fn.module, node.func) is not None
        if isinstance(node, ast.Name) and depth < 3 and isinstance(frame.fn.node, _FUNC):
            return any(v is not None and self._instance(frame, v, depth + 1)
                       for _s, v in _bindings_of(_shape(self.project, frame.fn.node), node.id))
        return False

    def _bulk_value(self, frame, node, depth: int = 0) -> bool:
        """A whole container the client filled, not one value out of it."""
        node = _exclude_auto(node)
        if REQ not in self.marks(frame, node):
            return False
        if isinstance(node, ast.Attribute):
            return node.attr in ("json", "form", "args", "values", "data", "POST", "GET", "query_params")
        if isinstance(node, ast.Call):
            return _leaf(node) in ("get_json", "loads", "dict", "model_dump", "to_dict", "copy")
        if isinstance(node, ast.Dict):
            return any(k is None and self._bulk_value(frame, v, depth + 1) for k, v in zip(node.keys, node.values))
        if isinstance(node, ast.Name) and depth < 3 and isinstance(frame.fn.node, _FUNC):
            return any(v is not None and self._bulk_value(frame, v, depth + 1)
                       for _s, v in _bindings_of(_shape(self.project, frame.fn.node), node.id))
        return False

    def _bulk(self, frame, node, verdict: str, how: str) -> _Write:
        if verdict == PRIVILEGED:
            return _Write(node, frame.fn.module, verdict, "medium", _PRIVILEGED_REVIEW,
                          f"request data is written attribute by attribute ({how})")
        unread = verdict == UNREAD
        return _Write(node, frame.fn.module, verdict, "medium" if unread else "high",
                      "the written keys could not be read" if unread else "",
                      f"request data is written attribute by attribute ({how})")

    def _validated_into(self, frame, call: ast.Call) -> Optional[tuple]:
        """(verdict, class) for `TableModel.model_validate(data)`: the same write as `TableModel(**data)`."""
        if _leaf(call) not in _VALIDATORS or not isinstance(call.func, ast.Attribute):
            return None
        cls = _class(self.project, frame.fn.module, call.func.value)
        info = _info(self.project, cls)
        if info is None or info.kind == "pydantic":
            return None
        verdicts = []
        for data in [*call.args[:1], *(k.value for k in call.keywords if k.arg in ("obj", "update", "json_data", "b"))]:
            if REQ not in self.marks(frame, data):
                continue
            sent = self._type_of(frame, data)
            closed = sent is not None and sent.kind == "pydantic"
            verdicts.append(self._dumped(frame, data, None) if closed else self.judge(frame, data))
        return _worst(verdicts), cls

    def _saver(self, frame, recv) -> tuple:
        """(is a serializer or form, its model class or None) for the receiver of `.save()`."""
        classes: list = []
        values = [recv]
        if isinstance(recv, ast.Name) and isinstance(frame.fn.node, _FUNC):
            values = [v for _s, v in _bindings_of(_shape(self.project, frame.fn.node), recv.id) if v is not None]
        for v in values:
            if isinstance(v, ast.Call):
                got = _class(self.project, frame.fn.module, v.func)
                if got is not None and _form_kind(self.project, got):
                    classes.append(got)
        named = bool(set(_segments(_leaf_name(recv))) & {"serializer", "form"})
        if not classes and self.view is not None and (named or any(
                isinstance(v, ast.Call) and _leaf(v) in ("get_serializer", "get_form") for v in values)):
            classes, named = _view_classes(self.project, self.view)[0], True
        for cls in classes:
            if _form_kind(self.project, cls) in ("modelserializer", "modelform"):
                model = _form_of(self.project, cls).model
                if model is not None:
                    return True, model.sym
        return bool(classes) or named, None

    def _construct(self, frame, call: ast.Call) -> list:
        leaf = _leaf(call)
        validated = self._validated_into(frame, call)
        if validated is not None:
            return self._written(frame, call, validated[0], validated[1])
        values = [k.value for k in call.keywords if k.arg is None]
        if leaf in ("update_or_create", "get_or_create"):
            values += [k.value for k in call.keywords if k.arg in ("defaults", "create_defaults")]
        if leaf in ("update", "values") and len(call.args) == 1 and isinstance(call.func, ast.Attribute) \
                and self._query_model(frame, call.func.value)[0]:
            values.append(call.args[0])
        named = [k for k in call.keywords if k.arg and write_sensitive(k.arg) and leaf not in _NOT_WRITES
                 and REQ in self.marks(frame, k.value)]
        if not values and not named:
            return []
        verdict = _worst([self.judge(frame, v) for v in values] + ([PRIVILEGED] if named else []))
        if verdict is None:
            return []
        if leaf == "save" and isinstance(call.func, ast.Attribute):
            writes, model = self._saver(frame, call.func.value)
        else:
            writes, model = self._target(frame, call)
        return self._written(frame, call, verdict, model) if writes else []

    def _written(self, frame, call: ast.Call, verdict: Optional[str], model: Optional[Symbol]) -> list:
        if verdict is None:
            return []
        leaf = _leaf(call)
        info = _info(self.project, model)
        review = []
        if info is None:
            review.append("the model being written could not be read")
        if verdict == UNREAD:
            review.append("the written keys could not be read")
        high = verdict == HIGH or info is not None and info.complete and any(write_sensitive(f) for f in info.fields)
        name = model.qualname if model is not None else dotted(call.func) or leaf
        severity = "high" if high and info is not None else "medium"
        if verdict == PRIVILEGED:
            severity = _LOWER[severity]
            review.append(_PRIVILEGED_REVIEW)
        return [_Write(call, frame.fn.module, verdict, severity, "; ".join(review),
                       f"client-chosen fields are written to `{name}`")]

    def _setattr(self, frame, call: ast.Call) -> Optional[str]:
        fn = frame.fn.node
        key = call.args[1]
        if isinstance(key, ast.Constant):
            return None
        shape = _shape(self.project, fn)
        names = {n.id for n in ast.walk(key) if isinstance(n, ast.Name)}
        child = call
        for up in shape.up(call):
            if isinstance(up, (ast.For, ast.AsyncFor)) \
                    and names & {n.id for n in ast.walk(up.target) if isinstance(n, ast.Name)}:
                allowed = self._guarded_key(frame, up, call, key.id) if isinstance(key, ast.Name) else None
                if allowed is not None:
                    return self._listed(allowed) if REQ in self.marks(frame, call.args[2]) else None
                source = up.iter
                allowed = _const_set(self.project, frame.fn.module, source, fn)
                if allowed is not None:
                    return self._listed(allowed) if REQ in self.marks(frame, call.args[2]) else None
                looked_up = self._looked_up(frame, key, call.args[2])
                while isinstance(source, ast.Call) and _leaf(source) in ("list", "items", "keys", "sorted"):
                    source = source.args[0] if isinstance(source.func, ast.Name) and source.args \
                        else getattr(source.func, "value", None)
                got = self.judge(frame, source) if source is not None else UNREAD
                return _worst([got, looked_up])
            if up is fn:
                break
            child = up
        return FLAG if REQ in self.marks(frame, key) else None

    def _looked_up(self, frame, key, value) -> Optional[str]:
        """`setattr(o, k, data[k])`: `data` decides, wherever `k` comes from."""
        name = ast.dump(key)
        if isinstance(value, ast.Subscript) and ast.dump(value.slice) == name:
            return self.judge(frame, value.value)
        if isinstance(value, ast.Call) and value.args and isinstance(value.func, ast.Attribute) \
                and value.func.attr == "get" and ast.dump(value.args[0]) == name:
            return self.judge(frame, value.func.value)
        if isinstance(value, ast.Call) and _leaf(value) == "getattr" and len(value.args) > 1 \
                and ast.dump(value.args[1]) == name:
            return self._dumped(frame, value.args[0], None) \
                if REQ in self.marks(frame, value.args[0]) else None
        return None

    def _guarded_key(self, frame, loop, call, key: str) -> Optional[frozenset]:
        """The constant names a membership test limits the loop's key to, else None."""
        shape = _shape(self.project, frame.fn.node)
        child = call
        for up in shape.up(call):
            if up is loop:
                break
            if isinstance(up, ast.If) and any(child is s for s in up.body):
                got = self._member(frame, up.test, key, ast.In)
                if got is not None:
                    return got
            child = up
        for st in loop.body:
            if st is child:
                return None
            if isinstance(st, ast.If) and st.body \
                    and isinstance(st.body[-1], (ast.Continue, ast.Raise, ast.Return, ast.Break)):
                got = self._member(frame, st.test, key, ast.NotIn)
                if got is not None:
                    return got
        return None


# Calls that take column names as keywords without writing them.
_NOT_WRITES = frozenset({"filter", "filter_by", "get", "where", "exclude", "dict"})
_VALIDATORS = frozenset({"model_validate", "from_orm", "parse_obj", "model_validate_json", "parse_raw"})
_CONSTRUCT_CALLS = frozenset({"create", "update", "values", "update_or_create", "get_or_create", "save"})
_ONE_OBJECT = frozenset({"get", "get_or_404", "get_object_or_404", "first", "first_or_404", "one", "one_or_none",
                         "scalar_one", "scalar_one_or_none", "get_or_none", "get_object"})


@dataclass(eq=False)
class _MethodFrame:
    fn: Symbol
    caller: object
    call: ast.Call


class _MethodWrites(_Writes):
    """The same write forms inside a method (or helper) that is handed the object and request data.

    The value flow has no frame for it: a name is request data when it comes from a
    parameter whose argument is, and everything else is asked of the caller."""

    def __init__(self, outer: _Writes, frame, call: ast.Call, fn: Symbol, params: Optional[set] = None,
                 depth: int = 0):
        super().__init__(outer.project, outer.flow, outer.view)
        self.outer, self.depth = outer, depth
        self.frame = _MethodFrame(fn, frame, call)
        a = fn.node.args
        if params is None:
            params = set()
            for p in a.posonlyargs + a.args + a.kwonlyargs:
                got = self._argument(self.frame, p.arg)
                if got is not None and REQ in outer.marks(frame, got):
                    params.add(p.arg)
            named = {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs}
            if a.kwarg is not None and any(k.arg not in named and REQ in outer.marks(frame, k.value)
                                           for k in call.keywords):
                params.add(a.kwarg.arg)
            if a.vararg is not None and any(REQ in outer.marks(frame, x) for x in call.args):
                params.add(a.vararg.arg)
        self.tainted = set(params)
        while True:
            before = len(self.tainted)
            for n in ast.walk(fn.node):
                pairs = []
                if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                    pairs = [(t, n.value) for t in getattr(n, "targets", None) or [n.target]]
                elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                    pairs = [(n.target, n.iter)]
                for target, value in pairs:
                    if self._tainted(value):
                        self.tainted.update(x.id for x in ast.walk(target)
                                            if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store))
            if len(self.tainted) == before:
                break

    def _tainted(self, node) -> bool:
        return any(isinstance(x, ast.Name) and x.id in self.tainted for x in ast.walk(node))

    def marks(self, frame, node) -> frozenset:
        if frame is self.frame:
            return frozenset({REQ}) if self._tainted(node) else frozenset()
        return self.outer.marks(frame, node)

    def paths(self, frame, node) -> frozenset:
        return frozenset() if frame is self.frame else self.outer.paths(frame, node)

    def sent(self, frame, node) -> bool:
        return self._tainted(node) if frame is self.frame else self.outer.sent(frame, node)

    def _name(self, frame, name: str, depth: int) -> Optional[str]:
        a = frame.fn.node.args
        if frame is not self.frame or a.kwarg is None or a.kwarg.arg != name:
            return super()._name(frame, name, depth)
        named = {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs}
        out = []
        for k in self.frame.call.keywords:
            if k.arg is None:
                out.append(self.outer.judge(self.frame.caller, k.value, depth + 1))
            elif k.arg not in named and write_sensitive(k.arg) and REQ in self.outer.marks(self.frame.caller,
                                                                                            k.value):
                out.append(PRIVILEGED)
        return _worst(out)

    def writes_in(self) -> list:
        frame, out = self.frame, []
        fn = frame.fn.node
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Attribute) and t.attr == "__dict__"
                                                 for t in n.targets):
                verdict = self.judge(frame, n.value)
                if verdict:
                    out.append(self._bulk(frame, n, verdict, "`__dict__` assignment"))
            if not isinstance(n, ast.Call):
                continue
            if isinstance(n.func, ast.Name) and n.func.id == "setattr" and len(n.args) == 3:
                verdict = self._setattr(frame, n)
                if verdict:
                    out.append(self._bulk(frame, n, verdict, "setattr"))
                continue
            if isinstance(n.func, ast.Attribute) and n.func.attr == "update" and n.args and (
                    dotted(n.func.value).endswith("__dict__")
                    or isinstance(n.func.value, ast.Call) and _leaf(n.func.value) == "vars"):
                verdict = self.judge(frame, n.args[0])
                if verdict:
                    out.append(self._bulk(frame, n, verdict, "update on the object"))
                continue
            out += self._construct(frame, n)
            out += self._onward(n)
        return out

    def _onward(self, call: ast.Call) -> list:
        """`self.other(data)` and `helper(self, data)`."""
        fn = self.frame.fn
        passed = [*call.args, *(k.value for k in call.keywords)]
        if self.depth >= 3 or not any(self._tainted(a) for a in passed):
            return []
        a = fn.node.args
        own = (a.posonlyargs + a.args)[:1]
        me = own[0].arg if own else "self"
        target = None
        if isinstance(call.func, ast.Attribute) and dotted(call.func.value) == me and fn.kind == "method":
            owner = self.project.symbols(fn.module).get(fn.qualname.rpartition(".")[0])
            target = find_method(self.project, owner, call.func.attr) if owner is not None else None
        elif any(isinstance(x, ast.Name) and x.id == me for x in passed):
            target = self.project.resolve(fn.module, dotted(call.func) or "?")
            target = target if target is not None and target.kind == "function" else None
        if target is None or not isinstance(target.node, _FUNC) or target.node is fn.node:
            return []
        return _MethodWrites(self, self.frame, call, target, depth=self.depth + 1).writes_in()


_NOT_ORM_LIBS = frozenset(vf.sys.stdlib_module_names) | {
    "flask", "fastapi", "starlette", "werkzeug", "pydantic", "boto3", "botocore", "requests", "httpx", "jwt",
    "celery", "redis"}


# -- serializers and forms ---------------------------------------------------------------------

_SAFE_FORMS = ("django.contrib.auth.forms.", "rest_framework.authtoken.", "rest_framework_simplejwt.",
               "django.contrib.auth.views.")


def _form_kind(project: PyProject, cls: Symbol) -> str:
    leaves = set()
    for c, b in _external_bases(project, _chain(project, cls)):
        q = _qual(project, c.module, b)
        leaves.add(q.rpartition(".")[2])
    for names, kind in (({"ModelSerializer", "HyperlinkedModelSerializer"}, "modelserializer"),
                        ({"ModelForm"}, "modelform"), ({"Serializer"}, "serializer"), ({"Form"}, "form")):
        if leaves & names:
            return kind
    return ""


def _true(call: ast.Call, name: str) -> bool:
    return any(k.arg == name and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)


def _declared(project: PyProject, cls: Symbol) -> dict:
    """name -> (read only, write only, class that declares it) for declared fields."""
    out: dict = {}
    for c in reversed(_chain(project, cls)):
        for st in c.node.body:
            if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
                leaf = _leaf(st.value)
                if not (leaf.endswith(("Field", "Serializer")) or st.value.keywords):
                    continue
                ro = leaf in ("ReadOnlyField", "SerializerMethodField", "HiddenField") \
                    or _true(st.value, "read_only") or _true(st.value, "disabled")
                wo = leaf == "HiddenField" or _true(st.value, "write_only")
                for t in st.targets:
                    if isinstance(t, ast.Name):
                        out[t.id] = (ro, wo, c)
    return out


def _meta(project: PyProject, cls: Symbol) -> tuple:
    """(attribute -> (value, class), readable) of the effective `Meta`."""
    out: dict = {}
    readable = True
    for c in _chain(project, cls):
        meta = next((s for s in c.node.body if isinstance(s, ast.ClassDef) and s.name == "Meta"), None)
        if meta is None:
            continue
        for st in meta.body:
            if isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Name):
                        out.setdefault(t.id, (st.value, c))
        if not meta.bases:
            break
        readable = readable and all(dotted(b).rpartition(".")[2] == "Meta" for b in meta.bases)
    return out, readable


def _editable_false(project: PyProject, info: ModelInfo) -> set:
    out: set = set()
    for c in _chain(project, info.sym):
        for st in c.node.body:
            if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
                if any(k.arg == "editable" and isinstance(k.value, ast.Constant) and k.value.value is False
                       for k in st.value.keywords) or _true(st.value, "auto_now") or _true(st.value, "auto_now_add"):
                    out.update(t.id for t in st.targets if isinstance(t, ast.Name))
    return out


@dataclass
class _Form:
    """What a serializer or ModelForm accepts and returns."""
    name: str
    module: str
    line: int
    model: Optional[ModelInfo]
    wide: bool          # fields = "__all__" or exclude
    listed: Optional[frozenset]
    excluded: Optional[frozenset]
    read_only: Optional[frozenset]
    write_only: frozenset
    readable_meta: bool
    declared: dict
    depth: bool = False

    def names(self) -> frozenset:
        if self.wide:
            base = self.model.fields if self.model is not None else frozenset()
            return (base - (self.excluded or frozenset())) | frozenset(self.declared)
        return (self.listed or frozenset()) | frozenset(n for n in self.declared if self.listed is None)


def _read_form(project: PyProject, name: str, module: str, line: int, attrs: dict, declared: dict,
               readable: bool) -> _Form:
    def value(key):
        return attrs.get(key, (None, None))[0]

    def strings(key) -> Optional[frozenset]:
        v, cls = attrs.get(key, (None, None))
        return frozenset() if v is None else _const_set(project, cls.module if cls else module, v)

    model = None
    if value("model") is not None:
        owner = attrs["model"][1]
        model = _info(project, _class(project, owner.module if owner else module, value("model")))
    fields = value("fields")
    wide = isinstance(fields, ast.Constant) and fields.value == "__all__" or value("exclude") is not None
    listed = strings("fields") if fields is not None and not wide else None
    excluded = strings("exclude")
    read_only = strings("read_only_fields")
    write_only: set = {n for n, (_r, wo, _c) in declared.items() if wo}
    extra_ro: set = {n for n, (ro, _w, _c) in declared.items() if ro}
    extra = value("extra_kwargs")
    if isinstance(extra, ast.Dict):
        for k, v in zip(extra.keys, extra.values):
            if isinstance(k, ast.Constant) and isinstance(v, ast.Dict):
                for ik, iv in zip(v.keys, v.values):
                    if isinstance(ik, ast.Constant) and isinstance(iv, ast.Constant) and iv.value is True:
                        (extra_ro if ik.value == "read_only" else write_only if ik.value == "write_only"
                         else set()).add(k.value)
    if model is not None:
        extra_ro |= _editable_false(project, model)
    if fields is None and value("exclude") is None or fields is not None and not wide and listed is None:
        readable = False
    depth = value("depth")
    return _Form(name, module, line, model, wide, listed, excluded,
                 frozenset(extra_ro) | (read_only or frozenset()), frozenset(write_only), readable, declared,
                 isinstance(depth, ast.Constant) and bool(depth.value))


def _form_of(project: PyProject, cls: Symbol) -> _Form:
    attrs, readable = _meta(project, cls)
    anchor = attrs.get("fields") or attrs.get("exclude")
    module, line = cls.module, cls.node.lineno
    if anchor is not None:
        module, line = anchor[1].module, anchor[0].lineno
    return _read_form(project, cls.qualname, module, line, attrs, _declared(project, cls), readable)


def _view_classes(project: PyProject, view: Symbol) -> tuple:
    """(serializer / form classes a view names, whether some choice could not be read)."""
    found: list = []
    unread = False

    def take(module: str, node) -> None:
        nonlocal unread
        if isinstance(node, ast.Constant):
            return
        cls = _class(project, module, node)
        if cls is not None:
            if cls not in found:
                found.append(cls)
        elif not _qual(project, module, node).startswith(_SAFE_FORMS):
            unread = True

    for c in _chain(project, view):
        for st in c.node.body:
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("serializer_class",
                                                                                       "form_class")
                                                  for t in st.targets):
                take(c.module, st.value)
            elif isinstance(st, ast.Assign) and isinstance(st.value, ast.Dict) and any(
                    isinstance(t, ast.Name) and "serializer" in t.id.lower() for t in st.targets):
                for v in st.value.values:
                    take(c.module, v)
    for method in ("get_serializer_class", "get_form_class"):
        own = find_method(project, view, method)
        if own is None:
            continue
        before = len(found)
        for n in ast.walk(own.node):
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load):
                cls = _class(project, own.module, n)
                if cls is not None and _form_kind(project, cls) and cls not in found:
                    found.append(cls)
        returns = [r.value for r in ast.walk(own.node) if isinstance(r, ast.Return) and r.value is not None]
        if len(found) == before and any(not dotted(r).startswith(("self.", "super")) for r in returns):
            unread = True
    return found, unread


# -- routes --------------------------------------------------------------------------------------


def _view_of(project: PyProject, route) -> Optional[Symbol]:
    named = route.meta.get("view_class")
    if named:
        sym = project.symbols(named[0]).get(named[1])
        if sym is not None and sym.kind == "class":
            return sym
    sym = pyentry.handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = pyentry._unalias(project, sym)
    if sym is None:
        return None
    if sym.kind == "class":
        return sym
    if sym.kind == "method":
        cls = project.symbols(sym.module).get(sym.qualname.rpartition(".")[0])
        return cls if cls is not None and cls.kind == "class" else None
    return None


def _methods(route) -> frozenset:
    if route.meta.get("methods_unknown"):
        return frozenset({"GET"}) | _MUTATING
    return frozenset(m.upper() for m in route.methods)


def _rel(project: PyProject, module: str) -> Optional[str]:
    mod = project.module(module)
    if mod is None or _is_test_module(mod.pf.rel):
        return None
    return mod.pf.rel.replace("\\", "/")


class _Found:
    """One finding per (location, subject), with every route or handler that reaches it."""

    def __init__(self, project: PyProject, rule: str):
        self.project, self.rule, self.rows = project, rule, {}

    def add(self, module: str, line: int, col: int, subject: str, severity: str, review: str, title: str,
            text: str, route=None, caller: str = "", api: Optional[bool] = None) -> None:
        file = _rel(self.project, module)
        if file is None:
            return
        self.rows.setdefault((file, line, col, subject), []).append(
            (severity, review, title, text, route, caller or (caller_text(route) if route else ""),
             route.meta.get("api_surface") if route is not None else api))

    def findings(self) -> list:
        out = []
        for (file, line, _col, _subject), uses in sorted(self.rows.items()):
            sure = [u for u in uses if not u[1]]
            picked = sure or uses
            severity = max((u[0] for u in picked), key=("low", "medium", "high").index)
            _s, _r, title, text, *_rest = picked[0]
            if not sure:
                title = "Review: " + title
                text += " Review: " + "; ".join(sorted({u[1] for u in uses if u[1]})) + "."
            routes = dedupe_routes([u[4] for u in uses if u[4] is not None])
            route = pick_route(routes)
            api = True if any(u[6] for u in uses) else (route.meta.get("api_surface") if route else False)
            out.append(py_finding(self.rule, severity, title, with_callers(text, list(dict.fromkeys(
                u[5] for u in uses if u[5]))), file, line, route=route, confidence=None if sure else "REVIEW",
                api_surface=api))
        return out


def _guarded_each(project: PyProject, name: str, items: list, fn) -> None:
    for item in items:
        try:
            fn(item)
        except Exception:  # one route must not hide the others
            project.__dict__.setdefault("_rule_failures", set()).add(name)


_MASS_TEXT = ("The client can set fields the code did not mean to expose. Write an explicit list of fields, or "
              "validate with a schema that has only the fields a user may change.")


def _add_writes(found: _Found, writes: list, **who) -> None:
    for w in writes:
        found.add(w.module, w.node.lineno, w.node.col_offset, "code", w.severity, w.review,
                  f"Mass assignment: {w.what}", f"{w.what[:1].upper()}{w.what[1:]}. {_MASS_TEXT}", **who)


def _constructed(project: PyProject, flow) -> list:
    """(class, call, frame, takes client data) for every serializer or form a flow builds."""
    out = []
    for frame in flow.frames:
        if not isinstance(frame.fn.node, _FUNC):
            continue
        for n in ast.walk(frame.fn.node):
            if not isinstance(n, ast.Call):
                continue
            cls = _class(project, frame.fn.module, n.func)
            if cls is None or not _form_kind(project, cls):
                continue
            data = any(k.arg == "data" for k in n.keywords) or bool(n.args) and (
                REQ in vf.expr_marks(project, flow, frame, n.args[0])
                or any(isinstance(x, ast.Attribute) and x.attr == "POST" for x in ast.walk(n.args[0])))
            out.append((cls, n, frame, data))
    return out


def _judge_writable(found: _Found, form: _Form, route) -> None:
    writable = form.names() - form.read_only
    sensitive = sorted(n for n in writable if write_sensitive(n))
    model = form.model
    review = ""
    if not form.readable_meta or form.read_only is None or form.excluded is None:
        severity, review = "medium", "the field list could not be read"
    elif form.wide:
        severity = "high" if sensitive else "medium"
        if not sensitive and (model is None or not model.complete):
            review = "the model's fields could not be read"
    elif sensitive:
        severity = "high"
    else:
        return
    what = f"`{form.name}` accepts " + (f"`{', '.join(sensitive)}` from the client" if sensitive
                                        else "every field of its model from the client")
    found.add(form.module, form.line, 0, form.name, severity, review, f"Mass assignment: {what}",
              f"{what}. {_MASS_TEXT}", route=route)


def _view_form(project: PyProject, view: Symbol) -> Optional[_Form]:
    """A generic CreateView / UpdateView with `model` and `fields`: an implicit ModelForm."""
    if not vf._base_names(project, view) & {"CreateView", "UpdateView"}:
        return None
    attrs: dict = {}
    for c in _chain(project, view):
        for st in c.node.body:
            if isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Name) and t.id in ("model", "fields"):
                        attrs.setdefault(t.id, (st.value, c))
    if "fields" not in attrs:
        return None
    return _read_form(project, view.qualname, attrs["fields"][1].module, attrs["fields"][0].lineno, attrs, {}, True)


def mass_assignment(project: PyProject, routes: list, framework: str) -> list[Finding]:
    found = _Found(project, "MASS-001")

    def one(route) -> None:
        flow = vf.route_flow(project, route, framework)
        view = _view_of(project, route)
        _add_writes(found, _Writes(project, flow, view).writes(), route=route)
        if not _methods(route) & _WRITABLE:
            return
        classes: list = []
        if view is not None and framework == "django":
            classes, unread = _view_classes(project, view)
            if unread:
                found.add(view.module, view.node.lineno, 0, view.qualname, "medium",
                          "a serializer or form class could not be read",
                          f"Mass assignment: the fields `{view.qualname}` accepts cannot be read",
                          f"`{view.qualname}` chooses a serializer or form that is not in the code. {_MASS_TEXT}",
                          route=route)
            implicit = _view_form(project, view)
            if implicit is not None:
                _judge_writable(found, implicit, route)
        classes += [cls for cls, _n, _f, data in _constructed(project, flow) if data]
        for cls in dict.fromkeys(classes):
            if _form_kind(project, cls) in ("modelserializer", "modelform"):
                _judge_writable(found, _form_of(project, cls), route)

    _guarded_each(project, "mass_assignment", [r for r in routes if r.meta.get("kind") != "static"], one)
    return found.findings()


def lambda_mass_assignment(project: PyProject, entry_points: list) -> list[Finding]:
    found = _Found(project, "MASS-001")

    def one(ep) -> None:
        file = str(ep.file).replace("\\", "/")
        _add_writes(found, _Writes(project, vf.lambda_flow(project, ep)).writes(),
                    caller=f"Lambda handler {ep.handler_name} ({file}:{ep.line})",
                    api=_trigger(project, ep) == "api")

    _guarded_each(project, "lambda_mass_assignment", list(entry_points), one)
    return found.findings()


# -- PY-AUTHZ-002 ------------------------------------------------------------------------------

_EXPOSE_TEXT = ("Return a schema or an explicit list of the fields the client needs, and keep secrets, hashes, "
                "tokens and privilege flags out of it.")
_SCALARS = frozenset({"str", "int", "float", "bool", "bytes", "None", "UUID", "datetime", "date", "Decimal"})
_UNFILTERED = frozenset({"dict", "Dict", "Any", "object", "Mapping"})
_WRAPPERS = frozenset({"Optional", "Union", "list", "List", "Sequence", "Iterable", "set", "Set", "tuple", "Tuple",
                       "Annotated"})
_CALL_WRAPPERS = frozenset({"list", "tuple", "sorted"})


def _own_view(node) -> bool:
    """`self` or `super()`."""
    return isinstance(node, ast.Name) and node.id == "self" \
        or isinstance(node, ast.Call) and _leaf(node) == "super"


_NOT_OBJECTS = frozenset({"count", "exists", "values", "values_list", "delete", "len", "str", "int", "bool",
                          "float", "scalar_one_count", "aggregate"})
_LOADER_PREFIXES = ("get", "find", "fetch", "load", "list")
_REPO_SEGMENTS = frozenset({"repo", "repos", "repository", "crud", "dao", "service", "services", "manager", "store"})
_UNKNOWN = ("unknown", None, frozenset())
_MAX_TYPE_NEST = 100  # expressions followed into one another


class _Types:
    """Which model objects an expression of a route's flow holds."""

    def __init__(self, project: PyProject, flow, view: Optional[Symbol] = None):
        self.project, self.flow, self.view = project, flow, view
        self.writes = _Writes(project, flow)
        self.seen: set = set()
        self.outlining = False

    def of(self, frame, node) -> set:
        key = (id(frame), id(node))
        if node is None or key in self.seen:
            return set()
        if len(self.seen) >= _MAX_TYPE_NEST:
            return self._outline(frame, node)
        self.seen.add(key)
        try:
            return self._of(frame, node)
        finally:
            self.seen.discard(key)

    def _outline(self, frame, node) -> set:
        """A chain too long to follow: unknown, plus what the name it starts from holds."""
        while isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Await)):
            node = node.func if isinstance(node, ast.Call) else node.value
        if not isinstance(node, ast.Name) or self.outlining:
            return {_UNKNOWN}
        self.outlining = True
        try:
            return {_UNKNOWN} | self._name(frame, node.id)
        finally:
            self.outlining = False

    def _model(self, frame, node) -> Optional[ModelInfo]:
        return _info(self.project, _class(self.project, frame.fn.module, node))

    def _all(self, frame, nodes) -> set:
        out: set = set()
        for n in nodes:
            out |= self.of(frame, n)
        return out

    def _of(self, frame, node) -> set:
        if isinstance(node, (ast.Await, ast.Starred)):
            return self.of(frame, node.value)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._all(frame, node.elts)
        if isinstance(node, ast.Dict):
            return self._all(frame, node.values)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self.of(frame, node.elt)
        if isinstance(node, ast.DictComp):
            return self.of(frame, node.value)
        if isinstance(node, ast.IfExp):
            return self._all(frame, [node.body, node.orelse])
        if isinstance(node, ast.BoolOp):
            return self._all(frame, node.values)
        if isinstance(node, ast.Subscript):
            return self.of(frame, node.value)
        if isinstance(node, ast.Attribute):
            return self.of(frame, node.value) if node.attr == "__dict__" else set()
        if isinstance(node, ast.Name):
            return self._name(frame, node.id)
        if isinstance(node, ast.Call):
            return self._call(frame, node)
        return set()

    def _name(self, frame, name: str) -> set:
        fn = frame.fn.node
        if not isinstance(fn, _FUNC):
            return set()
        out: set = set()
        for n in ast.walk(fn):
            gens = getattr(n, "generators", None) or ([n] if isinstance(n, (ast.For, ast.AsyncFor)) else [])
            for g in gens:
                if any(isinstance(x, ast.Name) and x.id == name for x in ast.walk(g.target)):
                    out |= self.of(frame, g.iter)
        for _st, value in _bindings_of(_shape(self.project, fn), name):
            out |= self.of(frame, value)
        for pname, ann, default in pyentry._params(frame.fn):
            if pname != name:
                continue
            base, meta = pyentry._ann_parts(ann)
            calls = pyentry._depends_calls(default) + [c for m in meta for c in pyentry._depends_calls(m)]
            typed: set = set()
            for m in pyentry._members(base):
                info = self._model(frame, m)
                if info is not None:
                    typed.add((info.kind, info, frozenset()))
            out |= typed
            if calls and not typed:
                for c in calls:
                    for k in self.writes.children.get((id(frame), id(c)), ()):
                        out |= self._returns(k)
            passed = self.writes._argument(frame, name)
            if passed is not None:
                out |= self.of(frame.caller, passed)
        return out

    def _returns(self, frame) -> set:
        if not isinstance(frame.fn.node, _FUNC):
            return set()
        shape = _shape(self.project, frame.fn.node)
        return self._all(frame, [r.value for r in ast.walk(frame.fn.node)
                                 if isinstance(r, (ast.Return, ast.Yield)) and shape.own(r)])

    def _call(self, frame, call: ast.Call) -> set:
        leaf = _leaf(call)
        func = call.func
        module = frame.fn.module
        recv = func.value if isinstance(func, ast.Attribute) else None
        args = list(call.args) + [k.value for k in call.keywords]
        if isinstance(func, ast.Name) and func.id in _CALL_WRAPPERS and self.project.binding(module, func.id) is None:
            return self._all(frame, call.args[:1])
        if leaf in ("get_object", "get_queryset") and _own_view(recv):
            found: set = set()
            for k in self.writes.children.get((id(frame), id(call)), ()):
                found |= self._returns(k)
            return found or self._view_rows()
        if leaf in _NOT_OBJECTS:
            return set()
        info = self._model(frame, func)
        if info is not None:
            return {(info.kind, info, frozenset())}
        got = self._method(frame, call)
        if got is not None:
            return got
        if recv is not None and leaf in ("model_validate", "from_orm", "parse_obj", "construct", "model_construct"):
            info = self._model(frame, recv)
            if info is not None:
                return {(info.kind, info, frozenset())}
        dump = leaf in ("model_dump", "dict") and recv is not None
        if dump or leaf in ("jsonable_encoder", "model_to_dict"):
            inner = self.of(frame, recv if dump else (call.args[0] if call.args else None))
            return self._narrow(frame, call, inner)
        if leaf in ("jsonify", "JSONResponse", "ORJSONResponse", "UJSONResponse", "JsonResponse", "Response",
                    "asdict", "paginate"):
            return self._all(frame, args)
        kids = self.writes.children.get((id(frame), id(call)), ())
        if kids:
            out: set = set()
            for k in kids:
                out |= self._returns(k)
            return out
        return self._query(frame, call)

    def _view_rows(self) -> set:
        """The rows a generic view's `get_object` / `get_queryset` hand out."""
        view = self.view
        if view is None:
            return set()
        named: list = []
        for c in _chain(self.project, view):
            for st in c.node.body:
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("queryset", "model")
                                                      for t in st.targets):
                    named.append((c.module, st.value))
                elif isinstance(st, _FUNC) and st.name == "get_queryset":
                    named += [(c.module, r.value) for r in ast.walk(st)
                              if isinstance(r, ast.Return) and r.value is not None]
        infos = []
        for module, node in named:
            cur = node
            while isinstance(cur, (ast.Call, ast.Attribute, ast.Subscript)):
                if isinstance(cur, ast.Attribute) and cur.attr == "objects":
                    cur = cur.value
                    break
                cur = cur.func if isinstance(cur, ast.Call) else cur.value
            infos.append(_info(self.project, _class(self.project, module, cur)))
        if not any(infos):
            for cls in _view_classes(self.project, view)[0]:
                if _form_kind(self.project, cls) in ("modelserializer", "modelform"):
                    infos.append(_form_of(self.project, cls).model)
        return {(i.kind, i, frozenset()) for i in infos if i is not None}

    def _method(self, frame, call: ast.Call) -> Optional[set]:
        """What a model's own method sends back, or None when `call` is not one."""
        func = call.func
        if not isinstance(func, ast.Attribute):
            return None
        out, hit = set(), False
        for kind, info, gone in self.of(frame, func.value):
            method = find_method(self.project, info.sym, func.attr) if info is not None else None
            if method is None or not isinstance(method.node, _FUNC):
                continue
            hit = True
            shown, unread = _MethodResult(self.project, info, method).result()
            if unread and func.attr.startswith(_PREDICATES):
                unread = False
            if shown:
                out.add((kind, info, gone | (info.fields - shown)))
            if unread and any(read_sensitive(f) for f in info.fields - gone):
                out.add(_UNKNOWN)
        return out if hit else None

    def _narrow(self, frame, call: ast.Call, inner: set) -> set:
        out = set()
        for kind, info, gone in inner:
            if info is not None:
                for k in call.keywords:
                    chosen = _const_set(self.project, frame.fn.module, k.value, frame.fn.node) \
                        if k.arg in ("fields", "include", "exclude") else None
                    if chosen is not None:
                        gone = gone | (chosen if k.arg == "exclude" else info.fields - chosen)
            out.add((kind, info, gone))
        return out

    def _column(self, frame, node) -> bool:
        return isinstance(node, ast.Attribute) and self._model(frame, node.value) is not None

    def _query(self, frame, call: ast.Call) -> set:
        """A query chain, a session lookup or an opaque loader."""
        module = frame.fn.module
        cur = call
        queried = False
        found: set = set()
        root = None
        while True:
            if isinstance(cur, ast.Call):
                leaf = _leaf(cur)
                if leaf in ("values", "values_list"):
                    return set()
                if leaf == "get_queryset" and isinstance(cur.func, ast.Attribute) and _own_view(cur.func.value):
                    found |= self.of(frame, cur)
                    break
                if leaf in ("query", "select", "get", "get_or_404", "get_object_or_404", "get_list_or_404",
                            "exec", "scalar", "scalars", "execute", "where", "join") and cur.args:
                    info = self._model(frame, cur.args[0])
                    if info is not None:
                        found.add((info.kind, info, frozenset()))
                    elif leaf in ("query", "select") and not self._column(frame, cur.args[0]):
                        queried = True
                    elif leaf in ("query", "select"):
                        return set()  # selected columns, not the object
                    elif dotted(cur.args[0]) in ("self.model", "cls"):
                        queried = True
                    else:
                        for a in cur.args:
                            found |= self.of(frame, a)
                cur = cur.func
            elif isinstance(cur, ast.Attribute):
                if cur.attr in ("objects", "query"):
                    queried = True
                    info = self._model(frame, cur.value)
                    if info is not None:
                        found.add((info.kind, info, frozenset()))
                cur = cur.value
            elif isinstance(cur, (ast.Subscript, ast.Await)):
                cur = cur.value
            else:
                root = cur
                break
        if found:
            return found
        if isinstance(root, ast.Name):
            found = self._name(frame, root.id) if _leaf(call) in ("all", "first", "one", "one_or_none", "filter",
                                                                  "filter_by", "order_by", "limit") else set()
            if found:
                return found
        if queried:
            return {_UNKNOWN}
        name = dotted(call.func)
        head = self.project.qualify(module, name).partition(".")[0] if name else ""
        if not name or head in _NOT_ORM_LIBS or self.project.resolve(module, name) is not None:
            return set()
        leaf = name.rpartition(".")[2]
        owner = {s for part in name.split(".")[:-1] for s in _segments(part)}
        external = isinstance(root, ast.Name) and self.project.binding(module, root.id) is not None
        if external and leaf.startswith(_LOADER_PREFIXES) or owner & _REPO_SEGMENTS and leaf.startswith(
                _LOADER_PREFIXES):
            return {_UNKNOWN}
        return set()


_PREDICATES = ("is_", "has_", "can_", "check_", "verify_")
_TEXT_CALLS = frozenset({"str", "int", "float", "bool", "len", "format", "isoformat", "strftime", "lower", "upper",
                         "strip", "title", "join", "list", "dict", "copy", "deepcopy", "items", "sorted"})


class _MethodResult:
    """The fields of its own model that a method's return values carry."""

    def __init__(self, project: PyProject, info: ModelInfo, method: Symbol, depth: int = 0):
        self.project, self.info, self.method, self.depth = project, info, method, depth
        args = method.node.args.posonlyargs + method.node.args.args
        self.me = args[0].arg if args else "self"
        self.unread = False
        self.seen: set = set()

    def result(self) -> tuple:
        """(fields shown, whether some part could not be read)."""
        fn = self.method.node
        shape = _shape(self.project, fn)
        shown: set = set()
        for r in ast.walk(fn):
            if isinstance(r, (ast.Return, ast.Yield)) and r.value is not None and shape.own(r):
                shown |= self.shown(r.value)
        if fn.returns is not None and dotted(fn.returns).rpartition(".")[2] in _SCALARS:
            self.unread = False
        return frozenset(shown) & self.info.fields, self.unread

    def _unknown(self) -> set:
        self.unread = True
        return set()

    def _all(self, call: Optional[ast.Call] = None) -> set:
        out = set(self.info.fields)
        for k in (call.keywords if call is not None else []):
            chosen = _const_set(self.project, self.method.module, k.value, self.method.node) \
                if k.arg in ("fields", "include", "exclude") else None
            if chosen is not None:
                out = out - chosen if k.arg == "exclude" else out & chosen
        return out

    def _union(self, nodes) -> set:
        out: set = set()
        for n in nodes:
            out |= self.shown(n)
        return out

    def shown(self, node) -> set:
        if isinstance(node, (ast.Constant, ast.Compare, ast.UnaryOp)):
            return set()
        if isinstance(node, ast.Await):
            return self.shown(node.value)
        if isinstance(node, ast.JoinedStr):
            return self._union(v.value for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.Dict):
            return self._union(node.values)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._union(node.elts)
        if isinstance(node, ast.BinOp):
            return self._union([node.left, node.right])
        if isinstance(node, ast.BoolOp):
            return self._union(node.values)
        if isinstance(node, ast.IfExp):
            return self._union([node.body, node.orelse])
        if isinstance(node, (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._comprehension(node)
        if isinstance(node, ast.Attribute):
            if dotted(node.value) == self.me:
                return self._all() if node.attr == "__dict__" else {node.attr}
            return self.shown(node.value)
        if isinstance(node, ast.Name):
            return self._name(node.id)
        if isinstance(node, ast.Call):
            return self._call(node)
        return self._unknown()

    def _call(self, call: ast.Call) -> set:
        leaf = _leaf(call)
        recv = call.func.value if isinstance(call.func, ast.Attribute) else None
        if leaf.startswith(_PREDICATES) or leaf == "encode":
            return set()
        whole = bool(call.args) and dotted(call.args[0]) == self.me
        if leaf in ("vars", "asdict", "model_to_dict") and whole:
            return self._all(call)
        if recv is not None and dotted(recv) == self.me:
            if leaf in ("model_dump", "dict"):
                return self._all(call)
            other = find_method(self.project, self.info.sym, leaf)
            if other is None or self.depth >= 3 or other.node is self.method.node:
                return self._unknown()
            inner = _MethodResult(self.project, self.info, other, self.depth + 1)
            shown, unread = inner.result()
            self.unread = self.unread or unread
            return set(shown)
        if leaf == "getattr" and len(call.args) > 1 and dotted(call.args[0]) == self.me:
            key = call.args[1]
            return {str(key.value)} if isinstance(key, ast.Constant) else self._unknown()
        if leaf in _TEXT_CALLS:
            parts = [*call.args, *(k.value for k in call.keywords)]
            return self._union(parts + ([recv] if recv is not None else []))
        return self._unknown()

    def _comprehension(self, node) -> set:
        gen = node.generators[0]
        columns = any(isinstance(x, ast.Attribute) and x.attr in ("__table__", "__mapper__", "_meta", "__dict__")
                      or isinstance(x, ast.Call) and _leaf(x) == "vars" for x in ast.walk(gen.iter))
        if columns:
            out = self._all()
        else:
            chosen = _const_set(self.project, self.method.module, gen.iter, self.method.node)
            if chosen is None:
                return self._unknown()
            out = set(chosen)
        for cond in gen.ifs:
            for c in (cond.values if isinstance(cond, ast.BoolOp) and isinstance(cond.op, ast.And) else [cond]):
                if not (isinstance(c, ast.Compare) and len(c.ops) == 1):
                    continue
                op, other = c.ops[0], c.comparators[0]
                if isinstance(op, ast.NotEq) and isinstance(other, ast.Constant):
                    out.discard(other.value)
                    continue
                names = _const_set(self.project, self.method.module, other, self.method.node)
                if names is not None and isinstance(op, ast.NotIn):
                    out -= names
                elif names is not None and isinstance(op, ast.In):
                    out &= names
        return out

    def _name(self, name: str) -> set:
        if name == self.me:
            return self._all()
        if name in self.seen:
            return set()
        self.seen.add(name)
        fn = self.method.node
        binds = _bindings_of(_shape(self.project, fn), name)
        if not binds:
            return self._unknown()
        out: set = set()
        for _st, value in binds:
            out |= self._unknown() if value is None else self.shown(value)
        dropped: set = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Subscript) and dotted(t.value) == name:
                        if not isinstance(t.slice, ast.Constant):
                            self.unread = True
                        out |= self.shown(n.value)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and dotted(n.func.value) == name:
                if n.func.attr == "pop" and n.args and isinstance(n.args[0], ast.Constant):
                    dropped.add(n.args[0].value)
                elif n.func.attr in ("update", "append", "extend"):
                    out |= self._union(n.args)
            elif isinstance(n, ast.Delete):
                dropped.update(t.slice.value for t in n.targets if isinstance(t, ast.Subscript)
                               and dotted(t.value) == name and isinstance(t.slice, ast.Constant))
        self.seen.discard(name)
        return out - dropped


def _leaks(project: PyProject, info: ModelInfo, gone: frozenset) -> list:
    out = {f for f in info.fields - gone if read_sensitive(f)}
    if info.kind == "pydantic":  # its nested schemas are serialized with it
        sym = info.sym
        nested = _response_fields(project, sym.module, ast.Name(id=sym.qualname, ctx=ast.Load()))[1]
        out = {f for f in out if f not in _hidden(project, sym)}
        out |= {f for c, f in nested if c != sym.qualname and f not in gone}
    return sorted(out)


def _expose(found: _Found, route, module: str, node, types: set, how: str, unknown_counts: bool = True) -> None:
    line, col = getattr(node, "lineno", route.line), 0  # one finding per object and line
    for _kind, info, gone in types:
        if info is None:
            if unknown_counts:
                found.add(module, line, col, "unknown", "low", "the returned object could not be read",
                          f"Possible excessive data exposure: {how}",
                          f"{how[:1].upper()}{how[1:]}, and what the object holds is not visible. {_EXPOSE_TEXT}",
                          route=route)
            continue
        bad = _leaks(found.project, info, gone)
        if not bad:
            continue
        name = info.sym.qualname
        found.add(module, line, col, name, _exposure_severity(bad), "",
                  f"Excessive data exposure: `{name}` returns {', '.join(bad)}",
                  f"{how[:1].upper()}{how[1:]}, which sends `{', '.join(bad)}` of `{name}` to the client. "
                  f"{_EXPOSE_TEXT}", route=route)


def _hidden(project: PyProject, sym: Symbol) -> set:
    """Fields declared `Field(exclude=True)`."""
    out: set = set()
    for c in _chain(project, sym):
        for st in c.node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                calls = [x for x in (st.value, st.annotation) if x is not None for x in ast.walk(x)
                         if isinstance(x, ast.Call) and _leaf(x) == "Field"]
                if any(_true(x, "exclude") for x in calls):
                    out.add(st.target.id)
    return out


def _response_fields(project: PyProject, module: str, ann, depth: int = 0) -> tuple:
    """(filters the response, [(class name, field)], unread) for a response model annotation."""
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            ann = quiet_parse(ann.value, mode="eval").body
        except SyntaxError:
            return True, [], True
    if isinstance(ann, ast.Constant):
        return True, [], False
    if isinstance(ann, ast.BinOp):
        a = _response_fields(project, module, ann.left, depth)
        b = _response_fields(project, module, ann.right, depth)
        return a[0] and b[0], a[1] + b[1], a[2] or b[2]
    if isinstance(ann, ast.Tuple):
        parts = [_response_fields(project, module, e, depth) for e in ann.elts]
        return all(p[0] for p in parts), [x for p in parts for x in p[1]], any(p[2] for p in parts)
    if isinstance(ann, ast.Subscript):
        head = dotted(ann.value).rpartition(".")[2]
        if head in _UNFILTERED:
            return False, [], False
        inner = ann.slice.elts[0] if head == "Annotated" and isinstance(ann.slice, ast.Tuple) else ann.slice
        got = _response_fields(project, module, inner, depth)
        if head in _WRAPPERS:
            return got
        own = _response_fields(project, module, ann.value, depth)
        return True, got[1] + own[1], got[2] or own[2]
    name = dotted(ann)
    leaf = name.rpartition(".")[2]
    if leaf in _UNFILTERED or leaf.endswith("Response") or leaf in ("list", "List"):
        return False, [], False
    if leaf in _SCALARS:
        return True, [], False
    cls = _class(project, module, ann)
    if cls is None:
        sym = project.resolve(module, name) if name else None
        if sym is not None and sym.kind == "assign" and depth < 3:
            return _response_fields(project, sym.module, getattr(sym.node, "value", None), depth + 1)
        return True, [], True
    info = _info(project, cls)
    hidden = _hidden(project, cls)
    names: set = set(info.fields) if info is not None else set()
    bad: list = []
    unread = info is not None and not info.complete
    for c in _chain(project, cls):
        for st in c.node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                names.add(st.target.id)
                if depth < 3 and st.target.id not in hidden:
                    for x in ast.walk(st.annotation):
                        nested = _class(project, c.module, x) if isinstance(x, (ast.Name, ast.Constant)) else None
                        if nested is not None and nested != cls:
                            got = _response_fields(project, c.module, x, depth + 1)
                            bad += got[1]
                            unread = unread or got[2]
    bad += [(cls.qualname, f) for f in names - hidden if read_sensitive(f)]
    return True, bad, unread


def _fastapi_declarations(project: PyProject, route) -> list:
    """(module, call) of the decorator or `add_api_route` that registers the handler."""
    sym = pyentry.handler_symbol(project, route)
    if sym is None or not isinstance(sym.node, _FUNC):
        return []
    out = [(sym.module, d) for d in sym.node.decorator_list if isinstance(d, ast.Call)
           and _leaf(d) in ("get", "post", "put", "patch", "delete", "api_route", "route", "head", "options")]
    if len(out) > 1:
        lines = [(m, d) for m, d in out if d.args and isinstance(d.args[0], ast.Constant)
                 and str(route.path).endswith(str(d.args[0].value))
                 and _leaf(d).upper() in _methods(route)]
        out = lines or out
    if not out:
        for site in call_sites(project):
            if _leaf(site.call) == "add_api_route":
                passed = list(site.call.args[1:2]) + [k.value for k in site.call.keywords if k.arg == "endpoint"]
                if any(project.resolve(site.module, dotted(p) or "?") == sym for p in passed):
                    out.append((site.module, site.call))
    return out


def _fastapi_exposure(project: PyProject, found: _Found, route, types: _Types) -> None:
    sym = pyentry.handler_symbol(project, route)
    if sym is None or not isinstance(sym.node, _FUNC):
        return
    handler = next((f for f in types.flow.frames if f.fn.node is sym.node), None)
    if handler is None:
        return
    for module, call in _fastapi_declarations(project, route) or [(sym.module, None)]:
        kws = {k.arg: k.value for k in call.keywords if k.arg} if call is not None else {}
        model_module = module
        if "response_model" in kws:
            ann = kws["response_model"]
            if isinstance(ann, ast.Constant) and ann.value is None:
                ann = None
        else:
            ann, model_module = sym.node.returns, sym.module
        filters, bad, unread = (False, [], False) if ann is None else _response_fields(project, model_module, ann)
        exclude = _const_set(project, module, kws.get("response_model_exclude")) or frozenset()
        include = _const_set(project, module, kws.get("response_model_include"))
        bad = [(c, f) for c, f in bad if f not in exclude and (include is None or f in include)]
        anchor = call if call is not None else sym.node
        if bad:
            names = sorted({f for _c, f in bad})
            owner = sorted({c for c, _f in bad})[0]
            found.add(module, anchor.lineno, anchor.col_offset, owner, _exposure_severity(names), "",
                      f"Excessive data exposure: response model `{owner}` includes {', '.join(names)}",
                      f"The response model sends `{', '.join(names)}` to the client. {_EXPOSE_TEXT}", route=route)
        elif unread:
            returned = types._returns(handler)
            if any(i is None or _leaks(project, i, g) for _k, i, g in returned) or not returned:
                found.add(module, anchor.lineno, anchor.col_offset, "response", "low",
                          "the response model could not be read",
                          "Possible excessive data exposure: unread response model",
                          f"The response model cannot be read, so what it sends is not visible. {_EXPOSE_TEXT}",
                          route=route)
        shape = _shape(project, sym.node)
        for ret in ast.walk(sym.node):
            if not (isinstance(ret, ast.Return) and ret.value is not None and shape.own(ret)):
                continue
            if not filters:
                _expose(found, route, sym.module, ret, types.of(handler, ret.value),
                        "the route returns the object with no response model")
                continue
            # A returned Response is sent as it is: response_model is not applied to it.
            for frame, response in _responses(project, types, handler, ret.value):
                got: set = set()
                for value in [*response.args, *(k.value for k in response.keywords)]:
                    got |= types.of(frame, value)
                _expose(found, route, sym.module, ret, got, "the route returns its own response")


def _is_response(project: PyProject, module: str, call: ast.Call) -> bool:
    cls = _class(project, module, call.func)
    if cls is None:
        return _leaf(call).endswith("Response") and project.resolve(module, dotted(call.func) or "?") is None
    return any(_qual(project, c.module, b).rpartition(".")[2].endswith("Response")
               for c, b in _external_bases(project, _chain(project, cls)))


def _responses(project: PyProject, types: _Types, frame, expr, depth: int = 0):
    """(frame, call) for every `Response(...)` that `expr` may be."""
    if depth > 4:
        return
    if isinstance(expr, ast.Await):
        expr = expr.value
    if isinstance(expr, (ast.IfExp, ast.BoolOp)):
        for part in (expr.values if isinstance(expr, ast.BoolOp) else [expr.body, expr.orelse]):
            yield from _responses(project, types, frame, part, depth + 1)
    elif isinstance(expr, ast.Name) and isinstance(frame.fn.node, _FUNC):
        for _st, value in _bindings_of(_shape(project, frame.fn.node), expr.id):
            if value is not None and not (isinstance(value, ast.Name) and value.id == expr.id):
                yield from _responses(project, types, frame, value, depth + 1)
    elif isinstance(expr, ast.Call):
        if _is_response(project, frame.fn.module, expr):
            yield frame, expr
            return
        for kid in types.writes.children.get((id(frame), id(expr)), ()):
            if isinstance(kid.fn.node, _FUNC):
                shape = _shape(project, kid.fn.node)
                for r in ast.walk(kid.fn.node):
                    if isinstance(r, ast.Return) and r.value is not None and shape.own(r):
                        yield from _responses(project, types, kid, r.value, depth + 1)


def _response_exprs(fn) -> set:
    """ids of the nodes that end up in a response: returned or given to a JSON builder."""
    roots: list = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Return) and n.value is not None:
            roots.append(n.value)
        elif isinstance(n, ast.Call) and _leaf(n) in ("jsonify", "JsonResponse", "Response", "JSONResponse",
                                                      "HttpResponse", "dumps", "make_response"):
            roots += [*n.args, *(k.value for k in n.keywords)]
    for r in list(roots):
        if isinstance(r, ast.Name):
            roots += [v for _s, v in _bindings_of_fn(fn, r.id)]
    wrapped = list(roots)
    for r in wrapped:  # grows: `list(rows)` and `{"a": list(rows)}` hand `rows` on
        if isinstance(r, ast.Dict):
            wrapped += r.values
        elif isinstance(r, ast.Call) and isinstance(r.func, ast.Name) and r.func.id in ("list", "tuple", "sorted"):
            wrapped += r.args
            for a in r.args:
                if isinstance(a, ast.Name):
                    bound = [v for _s, v in _bindings_of_fn(fn, a.id)]
                    wrapped += bound
                    roots += bound
    return {id(x) for r in roots for x in ast.walk(r)}


def _bindings_of_fn(fn, name: str) -> list:
    return [(n, n.value) for n in ast.walk(fn) if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]


def _queryset_model(project: PyProject, frame, node, depth: int = 0) -> tuple:
    """(is a Django queryset, model class or None) for the receiver of `.values()`."""
    while isinstance(node, (ast.Call, ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Attribute) and node.attr == "objects":
            return True, _class(project, frame.fn.module, node.value)
        node = node.func if isinstance(node, ast.Call) else node.value
    if isinstance(node, ast.Name) and depth < 3 and isinstance(frame.fn.node, _FUNC):
        for _st, value in _bindings_of(_shape(project, frame.fn.node), node.id):
            if value is not None:
                got = _queryset_model(project, frame, value, depth + 1)
                if got[0]:
                    return got
    return False, None


def _rows(project: PyProject, frame, call: ast.Call) -> set:
    """The model and columns a returned `.values()` / `.values_list()` sends."""
    queryset, cls = _queryset_model(project, frame, call.func.value)
    if not queryset:
        return set()
    info = _info(project, cls)
    exprs = [k.value for k in call.keywords if k.arg not in ("flat", "named")]
    if info is None:
        return set() if call.args or exprs else {_UNKNOWN}
    if not call.args and not exprs:
        return {(info.kind, info, frozenset())}
    names: set = set()
    for a in call.args:
        if not (isinstance(a, ast.Constant) and isinstance(a.value, str)):
            return {_UNKNOWN} if any(read_sensitive(f) for f in info.fields) else set()
        names.add(a.value)
    names |= {x.value for e in exprs for x in ast.walk(e) if isinstance(x, ast.Constant) and isinstance(x.value, str)}
    return {(info.kind, info, info.fields - names)}


def _dump_exposure(project: PyProject, found: _Found, route, types: _Types) -> None:
    for frame in types.flow.frames:
        fn = frame.fn.node
        if not isinstance(fn, _FUNC):
            continue
        answered = _response_exprs(fn)
        initial = {id(x) for n in ast.walk(fn) if isinstance(n, ast.Call) for k in n.keywords
                   if k.arg == "initial" for x in ast.walk(k.value)}
        counted = {id(x) for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in ("count", "exists", "aggregate") for x in ast.walk(n.func.value)}
        counted |= {id(x) for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id == "len" for a in n.args for x in ast.walk(a)}
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and id(n) in answered and id(n) not in counted:
                sent = types._method(frame, n)
                if sent:
                    _expose(found, route, frame.fn.module, n, sent, "a model method's result is returned")
                    continue
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                    and n.func.attr in ("values", "values_list") and id(n) in answered and id(n) not in counted:
                _expose(found, route, frame.fn.module, n, _rows(project, frame, n), "the rows are returned")
                continue
            obj, narrowing, how = None, None, ""
            if isinstance(n, ast.Attribute) and n.attr == "__dict__" and id(n) in answered:
                obj, how = n.value, "`__dict__` of an object is returned"
            elif isinstance(n, ast.Call) and _leaf(n) == "vars" and len(n.args) == 1 and id(n) in answered:
                obj, how = n.args[0], "`vars()` of an object is returned"
            elif isinstance(n, ast.Call) and _leaf(n) == "model_to_dict" and n.args and id(n) not in initial:
                obj, narrowing, how = n.args[0], n, "`model_to_dict` turns every field into response data"
            elif isinstance(n, ast.Call) and _qual(project, frame.fn.module, n.func) == \
                    "django.core.serializers.serialize" and len(n.args) > 1:
                obj, narrowing, how = n.args[1], n, "`serializers.serialize` turns every field into response data"
            if obj is None or dotted(obj) == "self" or REQ in types.writes.marks(frame, obj) \
                    and not types.of(frame, obj):
                continue
            got = types.of(frame, obj) or {_UNKNOWN}
            if narrowing is not None:
                got = types._narrow(frame, narrowing, got)
            _expose(found, route, frame.fn.module, n, got, how)


def _judge_readable(project: PyProject, found: _Found, cls: Symbol, route, depth: int = 0) -> None:
    if _form_kind(project, cls) not in ("modelserializer", "serializer"):
        return
    form = _form_of(project, cls) if _form_kind(project, cls) == "modelserializer" else None
    declared = _declared(project, cls)
    names = set(form.names() if form is not None else declared) - (
        form.write_only if form is not None else {n for n, (_r, wo, _c) in declared.items() if wo})
    bad = sorted(n for n in names if read_sensitive(n))
    module, line = (form.module, form.line) if form is not None else (cls.module, cls.node.lineno)
    if bad:
        found.add(module, line, 0, cls.qualname, _exposure_severity(bad), "",
                  f"Excessive data exposure: `{cls.qualname}` returns {', '.join(bad)}",
                  f"The serializer sends `{', '.join(bad)}` to the client. Make them `write_only` or drop them. "
                  f"{_EXPOSE_TEXT}", route=route)
    elif form is not None and (not form.readable_meta or form.excluded is None
                               or form.wide and (form.model is None or not form.model.complete) or form.depth):
        why = "`depth` serializes related objects" if form.depth else "its fields or model could not be read"
        found.add(module, line, 0, cls.qualname, "low", why,
                  f"Possible excessive data exposure: `{cls.qualname}`",
                  f"What the serializer sends is not visible. {_EXPOSE_TEXT}", route=route)
    if depth < 3:
        for name, (_ro, wo, owner) in declared.items():
            if wo or name not in names:
                continue
            for st in owner.node.body:
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in st.targets):
                    nested = _class(project, owner.module, st.value.func)
                    if nested is not None and nested != cls:
                        _judge_readable(project, found, nested, route, depth + 1)


def exposure(project: PyProject, routes: list, framework: str) -> list[Finding]:
    found = _Found(project, "PY-AUTHZ-002")

    def one(route) -> None:
        flow = vf.route_flow(project, route, framework)
        view = _view_of(project, route)
        types = _Types(project, flow, view)
        _dump_exposure(project, found, route, types)
        if framework == "fastapi":
            _fastapi_exposure(project, found, route, types)
        if framework != "django":
            return
        classes: list = []
        # A create or update answers with the serialized object too.
        if view is not None and _methods(route) - {"DELETE", "OPTIONS", "HEAD"}:
            classes = _view_classes(project, view)[0]
        for cls, call, frame, data in _constructed(project, flow):
            if not data or any(isinstance(n, ast.Attribute) and n.attr == "data"
                               and isinstance(n.value, ast.Name) and isinstance(frame.fn.node, _FUNC)
                               and any(v is call for _s, v in _bindings_of_fn(frame.fn.node, n.value.id))
                               for n in ast.walk(frame.fn.node)):
                classes.append(cls)
        for cls in dict.fromkeys(classes):
            _judge_readable(project, found, cls, route)

    _guarded_each(project, "exposure", [r for r in routes if r.meta.get("kind") != "static"], one)
    return found.findings()


# -- PY-AUTHZ-003 ------------------------------------------------------------------------------

_ADMIN_SEGMENTS = frozenset({"admin", "manage", "internal", "staff"})
_RESOURCES = frozenset({"user", "users", "role", "roles", "permission", "permissions"})
_VERBS = frozenset({"delete", "remove", "grant", "revoke", "promote", "ban", "disable"})
_SELF_PATHS = frozenset({"me", "self", "profile"})
_PRIVILEGE_FLAGS = frozenset({"admin", "staff", "superuser"})
_ROLE_WORDS = frozenset({"role", "roles", "staff", "superuser", "admin", "admins", "permission", "permissions",
                         "perm", "perms", "scope", "scopes", "group", "groups"})
_ROLE_GUARDS = frozenset({"roles_required", "roles_accepted", "permission_required", "permissions_required",
                          "staff_member_required", "superuser_required", "IsAdminUser", "DjangoModelPermissions",
                          "PermissionRequiredMixin"})
_USER_ROOTS = ("current_user", "request.user", "self.request.user", "g.user", "g.current_user")
_CLAIM_CALLS = frozenset({"get_jwt", "get_jwt_identity", "get_current_user", "decode", "verify_jwt"})
_EFFECTS = frozenset({"delete", "remove", "save", "update", "create", "commit", "add", "insert", "execute",
                      "revoke", "grant", "ban", "disable", "promote", "destroy", "put", "send", "set"})


def _admin_like(segments: set, mutates: bool, delete: bool) -> bool:
    if segments & _ADMIN_SEGMENTS:
        return True
    return bool(segments & _RESOURCES) and mutates and (delete or bool(segments & _VERBS))


class _RoleCheck:
    """Does a function deny everyone who is not privileged before it does anything?"""

    def __init__(self, project: PyProject, flow=None, lambda_claims: bool = False):
        self.project, self.flow, self.lambda_claims = project, flow, lambda_claims
        self.frames = {id(f.fn.node): f for f in flow.frames} if flow is not None else {}
        self._memo: dict = {}

    # -- who is the user ------------------------------------------------------------

    def is_user(self, module: str, fn, node, seen: frozenset = frozenset()) -> bool:
        name = dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
        if name and any(name == r or name.startswith(r + ".") for r in _USER_ROOTS):
            return True
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            if self.lambda_claims and "authorizer" in ast.dump(node):
                return self._trusted(fn, node)
            return self.is_user(module, fn, node.value, seen)
        if isinstance(node, ast.Call):
            if _leaf(node) in _CLAIM_CALLS:
                return not pyauth._is_unverified(node)
            return isinstance(node.func, ast.Attribute) and self.is_user(module, fn, node.func.value, seen)
        if not isinstance(node, ast.Name) or node.id in seen or not isinstance(fn, _FUNC):
            return False
        binds = [v for _s, v in _bindings_of(_shape(self.project, fn), node.id)]
        if binds:
            return all(v is not None and self.is_user(module, fn, v, seen | {node.id}) for v in binds)
        a = fn.args
        params = a.posonlyargs + a.args + a.kwonlyargs
        for p in params:
            if p.arg == node.id:
                defaults = dict(zip([x.arg for x in (a.posonlyargs + a.args)][::-1], a.defaults[::-1]))
                defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
                if any(pyentry._depends_calls(x) for x in (defaults.get(p.arg), p.annotation) if x is not None) \
                        or p.annotation is not None and "Depends" in ast.dump(p.annotation):
                    return True
        frame = self.frames.get(id(fn))
        if frame is None:
            return False
        got = vf.expr_marks(self.project, self.flow, frame, node)
        return USER in got and REQ not in got

    def _trusted(self, fn, node) -> bool:
        keys = []
        while isinstance(node, (ast.Subscript, ast.Call, ast.Attribute)):
            if isinstance(node, ast.Subscript):
                keys.append(getattr(node.slice, "value", None))
                node = node.value
            elif isinstance(node, ast.Call):
                keys += [a.value for a in node.args[:1] if isinstance(a, ast.Constant)]
                node = node.func.value if isinstance(node.func, ast.Attribute) else node.func
            else:
                node = node.value
        return "requestContext" in keys and "authorizer" in keys

    # -- conditions -----------------------------------------------------------------

    def _role_ref(self, module: str, fn, node, seen: frozenset = frozenset()) -> str:
        """The role-like segment when `node` is a role attribute or claim of the user, else ""."""
        key, base = "", None
        if isinstance(node, ast.Attribute):
            key, base = node.attr, node.value
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            key, base = str(node.slice.value), node.value
        elif isinstance(node, ast.Call) and _leaf(node) in ("get", "getattr") and node.args:
            args = node.args[1:] if isinstance(node.func, ast.Name) else node.args
            base = node.args[0] if isinstance(node.func, ast.Name) else node.func.value
            key = str(args[0].value) if args and isinstance(args[0], ast.Constant) else ""
        elif isinstance(node, ast.Name) and node.id not in seen and isinstance(fn, _FUNC):
            binds = _bindings_of(_shape(self.project, fn), node.id)
            if len(binds) == 1 and binds[0][1] is not None:
                return self._role_ref(module, fn, binds[0][1], seen | {node.id})
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            # `user.groups.filter(name="admin").exists()`
            cur = node
            while isinstance(cur, (ast.Call, ast.Attribute)):
                if isinstance(cur, ast.Attribute) and set(_segments(cur.attr)) & _ROLE_WORDS \
                        and self.is_user(module, fn, cur.value):
                    return cur.attr
                cur = cur.func if isinstance(cur, ast.Call) else cur.value
            return ""
        if base is None:
            return ""
        segs = {s for part in key.split(":") for s in _segments(part)}
        if segs & _ROLE_WORDS and self.is_user(module, fn, base):
            return key
        return ""

    def implies(self, module: str, fn, test, polarity: bool, depth: int = 0) -> bool:
        """`test` evaluating to `polarity` shows the user is privileged."""
        if depth > 4:
            return False
        if isinstance(test, (ast.Await, ast.NamedExpr)):
            test = test.value
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.implies(module, fn, test.operand, not polarity, depth)
        if isinstance(test, ast.BoolOp):
            every = isinstance(test.op, ast.And) == polarity
            got = [self.implies(module, fn, v, polarity, depth) for v in test.values
                   if not (isinstance(v, ast.Constant) and bool(v.value) != polarity)]
            return any(got) if every else bool(got) and all(got)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            if isinstance(right, ast.Constant) and isinstance(right.value, bool) or \
                    isinstance(right, ast.Constant) and right.value is None:
                same = isinstance(op, (ast.Eq, ast.Is))
                truthy = bool(right.value) == same
                return right.value is not None and self.implies(module, fn, left, polarity == truthy, depth + 1)
            if isinstance(op, (ast.Eq, ast.Is, ast.In)) and polarity or \
                    isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn)) and not polarity:
                sides = [(left, right), (right, left)]
                return any(self._role_ref(module, fn, a) and not self._from_request(fn, b) for a, b in sides)
            return False
        if isinstance(test, ast.Call):
            return polarity and self._call_implies(module, fn, test, depth)
        if isinstance(test, ast.Name):
            binds = _bindings_of(_shape(self.project, fn), test.id) if isinstance(fn, _FUNC) else []
            if len(binds) == 1 and binds[0][1] is not None:
                return self.implies(module, fn, binds[0][1], polarity, depth + 1)
            return False
        ref = self._role_ref(module, fn, test)
        return polarity and bool(set(_segments(ref)) & _PRIVILEGE_FLAGS)

    def _from_request(self, fn, node, seen: frozenset = frozenset()) -> bool:
        for n in ast.walk(node):
            if not isinstance(n, ast.Name):
                continue
            if n.id in ("request", "event") and not (self.lambda_claims and "authorizer" in ast.dump(node)):
                return True
            if n.id not in seen and isinstance(fn, _FUNC) and any(
                    v is not None and self._from_request(fn, v, seen | {n.id})
                    for _s, v in _bindings_of(_shape(self.project, fn), n.id)):
                return True
        return False

    def _call_implies(self, module: str, fn, call: ast.Call, depth: int) -> bool:
        func = call.func
        if _leaf(call) in ("bool", "any", "all") and len(call.args) == 1:
            return self.implies(module, fn, call.args[0], True, depth + 1)
        if isinstance(func, ast.Name) and func.id == "getattr":
            default = call.args[2] if len(call.args) > 2 else None
            if set(_segments(self._role_ref(module, fn, call))) & _PRIVILEGE_FLAGS \
                    and not (isinstance(default, ast.Constant) and default.value):
                return True
        if isinstance(func, ast.Attribute):
            if set(_segments(func.attr)) & _ROLE_WORDS and self.is_user(module, fn, func.value):
                return True
            if self._role_ref(module, fn, call):
                return True
        target = self.project.resolve(module, dotted(func) or "?")
        if target is not None and target.kind == "function" \
                and any(self.is_user(module, fn, a) for a in call.args):
            return self.allows_only(target, users=True)
        return False

    # -- functions ------------------------------------------------------------------

    def allows_only(self, sym: Symbol, users: bool = False) -> bool:
        """A predicate: every truthy return is for a privileged user."""
        fn = sym.node
        key = ("bool", id(fn))
        if key not in self._memo:
            self._memo[key] = False
            checker = self
            if users:  # its parameters are what the caller passed: the user
                checker = _RoleCheck(self.project)
                checker._param_users = True
                checker.is_user = lambda m, f, n, seen=frozenset(): (  # type: ignore[method-assign]
                    isinstance(n, ast.Name) and f is fn and n.id in {a.arg for a in f.args.args}
                    or _RoleCheck.is_user(checker, m, f, n, seen))
            self._memo[key] = checker._run(sym.module, fn, "bool") is True
        return self._memo[key]

    def requires(self, sym: Symbol, mode: str = "guard") -> bool:
        """`mode` "guard": no normal exit without the role. "handler": no effect or response without it."""
        key = (mode, id(sym.node))
        if key not in self._memo:
            self._memo[key] = False
            self._memo[key] = self._run(sym.module, sym.node, mode) is True
        return self._memo[key]

    def _run(self, module: str, fn, mode: str) -> bool:
        state = {"bad": False, "gate": False}

        def denial(value) -> bool:
            if value is None:
                return False
            if isinstance(value, ast.Tuple) and len(value.elts) > 1:
                return pyauth._is_deny_code(value.elts[1])
            if isinstance(value, ast.Dict):
                return any(isinstance(k, ast.Constant) and k.value == "statusCode" and pyauth._is_deny_code(v)
                           for k, v in zip(value.keys, value.values))
            if isinstance(value, ast.Call):
                leaf = _leaf(value)
                return leaf in ("HttpResponseForbidden", "redirect", "HttpResponseRedirect") or any(
                    k.arg in ("status", "status_code", "statusCode") and pyauth._is_deny_code(k.value)
                    for k in value.keywords) or any(pyauth._is_deny_code(a) for a in value.args[1:])
            return False

        def effect(node, priv: bool) -> bool:
            """Handle the calls of one statement; returns the privilege state after it."""
            direct = getattr(node, "value", None)  # a helper certainly runs only as the statement itself
            if isinstance(direct, ast.Await):
                direct = direct.value
            for n in ast.walk(node):
                if not isinstance(n, ast.Call):
                    continue
                target = self.project.resolve(module, dotted(n.func) or "?") if n is direct else None
                if target is not None and target.kind == "function" and target.node is not fn \
                        and self.requires(target):
                    priv = True
                    state["gate"] = True
                elif not priv and mode == "handler" and set(_segments(_leaf(n))) & _EFFECTS:
                    state["bad"] = True
            return priv

        def join(*states):
            live = [s for s in states if s is not None]
            return all(live) if live else None

        def block(body: list, priv):
            for st in body:
                if priv is None:
                    return None
                priv = step(st, priv)
            return priv

        def step(st, priv: bool):
            if isinstance(st, ast.Return):
                if priv:
                    return None
                v = st.value
                if mode == "bool":
                    if not (v is None or isinstance(v, ast.Constant) and not v.value):
                        if self.implies(module, fn, v, True):
                            state["gate"] = True
                        else:
                            state["bad"] = True
                elif not denial(v):
                    if v is not None:
                        effect(v, priv)
                    state["bad"] = True
                return None
            if isinstance(st, ast.Raise):
                return None
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and _leaf(st.value) == "abort":
                return None
            if isinstance(st, ast.If):
                yes = self.implies(module, fn, st.test, True)
                no = self.implies(module, fn, st.test, False)
                state["gate"] = state["gate"] or yes or no
                priv = effect(st.test, priv)
                if isinstance(st.test, ast.Constant):
                    return block(st.body if st.test.value else st.orelse, priv)
                return join(block(st.body, priv or yes), block(st.orelse, priv or no))
            if isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
                block(st.body, priv)
                return block(st.orelse, priv)
            if isinstance(st, (ast.With, ast.AsyncWith)):
                after = block(st.body, priv)
                return join(after, priv) if _suppresses(self.project, module, st) else after
            if isinstance(st, ast.Try):
                after = block(st.body, priv)
                after = block(st.orelse, after) if st.orelse else after
                handled = [block(h.body, priv) for h in st.handlers]
                return block(st.finalbody, join(after, *handled)) if st.finalbody else join(after, *handled)
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                return priv
            return effect(st, priv)

        end = block(fn.body, False)
        if end is False and mode == "guard":
            state["bad"] = True
        return state["gate"] and not state["bad"]


def _decorator_checks(project: PyProject, check: _RoleCheck, module: str, node) -> bool:
    """One decorator of a handler or view is a role guard."""
    target = node.func if isinstance(node, ast.Call) else node
    name = dotted(target)
    if not name:
        return False
    leaf = name.rpartition(".")[2]
    sym = project.resolve(module, name)
    if sym is None:
        if project.local_unresolved(module, name):
            return False
        if leaf in _ROLE_GUARDS:
            return True
        if leaf == "user_passes_test" and isinstance(node, ast.Call) and node.args:
            return _test_is_privileged(project, check, module, node.args[0])
        if leaf == "method_decorator" and isinstance(node, ast.Call) and node.args:
            return _decorator_checks(project, check, module, node.args[0])
        return False
    if sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        return isinstance(value, ast.Call) and _decorator_checks(project, check, sym.module, value)
    if sym.kind != "function":
        return False
    wrappers = [n for n in ast.walk(sym.node) if isinstance(n, _FUNC) and n is not sym.node
                and not any(isinstance(x, _FUNC) and x is not n for x in ast.walk(n))]
    return bool(wrappers) and all(check.requires(Symbol(sym.module, f"{sym.qualname}.{w.name}", "function", w))
                                  for w in wrappers)


def _test_is_privileged(project: PyProject, check: _RoleCheck, module: str, test) -> bool:
    if isinstance(test, ast.Lambda) and test.args.args:
        user = test.args.args[0].arg
        probe = _RoleCheck(project)
        probe.is_user = lambda m, f, n, seen=frozenset(): (  # type: ignore[method-assign]
            isinstance(n, ast.Name) and n.id == user)
        return probe.implies(module, None, test.body, True)
    sym = project.resolve(module, dotted(test) or "?")
    return sym is not None and sym.kind == "function" and check.allows_only(sym, users=True)


def _scoped_security(nodes) -> bool:
    for root in nodes:
        for c in ast.walk(root):
            if isinstance(c, ast.Call) and _leaf(c) == "Security":
                if any(k.arg == "scopes" and not (isinstance(k.value, (ast.List, ast.Tuple)) and not k.value.elts)
                       for k in c.keywords):
                    return True
    return False


def _flask_hooks(project: PyProject, route) -> list:
    """`before_request` functions of the blueprints and apps this route is registered on."""
    mounted = {tuple(k) for k in route.meta.get("flask_owners", ()) or ()}
    mounted |= {tuple(k) for k in route.meta.get("flask_apps", ()) or ()}
    hooks = project.__dict__.get("_before_request")
    if hooks is None:
        hooks = []
        for mod in project.iter_modules():
            for sym in project.symbols(mod.name).values():
                for d in getattr(sym.node, "decorator_list", []):
                    if isinstance(d, ast.Attribute) and d.attr in ("before_request", "before_app_request"):
                        owner = project.resolve(mod.name, dotted(d.value) or "?")
                        if owner is not None:
                            hooks.append(((owner.module, owner.qualname), sym))
        for site in call_sites(project):
            f = site.call.func
            if isinstance(f, ast.Attribute) and f.attr in ("before_request", "before_app_request") and site.call.args:
                owner = project.resolve(site.module, dotted(f.value) or "?")
                sym = project.resolve(site.module, dotted(site.call.args[0]) or "?")
                if owner is not None and sym is not None and sym.kind == "function" and site.func is None:
                    hooks.append(((owner.module, owner.qualname), sym))
        project.__dict__["_before_request"] = hooks
    return [sym for owner, sym in hooks if owner in mounted]


def _router_dependencies(project: PyProject, handler: Symbol) -> list:
    """(module, Depends call) certain to apply to the handler: its decorator, its router, its app."""
    out: list = []
    for d in getattr(handler.node, "decorator_list", []):
        if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)):
            continue
        out += [(handler.module, c) for k in d.keywords if k.arg == "dependencies"
                for c in pyentry._depends_calls(k.value)]
        owner = project.resolve(handler.module, dotted(d.func.value) or "?")
        if owner is None or owner.kind != "assign":
            continue
        value = getattr(owner.node, "value", None)
        if isinstance(value, ast.Call):
            out += [(owner.module, c) for k in value.keywords if k.arg == "dependencies"
                    for c in pyentry._depends_calls(k.value)]
        included = []
        for module, call in pyentry._project_dep_calls(project):
            if _leaf(call) == "include_router" and call.args \
                    and project.resolve(module, dotted(call.args[0]) or "?") == owner:
                included.append([(module, c) for k in call.keywords if k.arg == "dependencies"
                                 for c in pyentry._depends_calls(k.value)])
        if included and all(included):
            # Every inclusion must carry it: keep what the first has that all the others name too.
            common = set.intersection(*[{ast.dump(c) for _m, c in row} for row in included])
            out += [(m, c) for m, c in included[0] if ast.dump(c) in common]
    return out


def _dependency_checks(project: PyProject, check: _RoleCheck, module: str, call: ast.Call, seen: set) -> bool:
    for target in pyentry._dep_target(project, module, call, None):
        if target.node in seen:
            continue
        seen.add(target.node)
        if check.requires(target):
            return True
        for _name, ann, default in pyentry._params(target):
            _base, meta = pyentry._ann_parts(ann)
            for c in pyentry._depends_calls(default) + [c for m in meta for c in pyentry._depends_calls(m)]:
                if _dependency_checks(project, check, target.module, c, seen):
                    return True
    return False


def _view_guards(project: PyProject, check: _RoleCheck, view: Symbol, route) -> bool:
    for c in _chain(project, view):
        for b in c.node.bases:
            name = dotted(b)
            if name.rpartition(".")[2] in _ROLE_GUARDS and project.resolve(c.module, name) is None:
                return True
        if any(_decorator_checks(project, check, c.module, d) for d in c.node.decorator_list):
            return True
    test = find_method(project, view, "test_func")
    if test is not None and "UserPassesTestMixin" in vf._base_names(project, view) and check.allows_only(test):
        return True
    names = [route.handler_name.rpartition(".")[2], "dispatch"] + [m.lower() for m in route.methods]
    for name in names:
        method = find_method(project, view, name)
        if method is None:
            continue
        if any(_decorator_checks(project, check, method.module, d) for d in method.node.decorator_list):
            return True
    return False


def _role_checked(project: PyProject, route, framework: str, flow) -> bool:
    check = _RoleCheck(project, flow)
    sym = pyentry.handler_symbol(project, route)
    if sym is not None and sym.kind == "assign":
        sym = pyentry._unalias(project, sym)
    view = _view_of(project, route)
    if view is not None and _view_guards(project, check, view, route):
        return True
    handlers = [f.fn for f in flow.frames if f.caller is None and isinstance(f.fn.node, _FUNC)]
    if sym is not None and isinstance(sym.node, _FUNC):
        handlers = [sym]
        if any(_decorator_checks(project, check, sym.module, d) for d in sym.node.decorator_list):
            return True
    stored = project.__dict__.get("_route_guards", {}).get(id(route))
    for g in (stored[1] if stored is not None and stored[0] is route else ()):
        if g.verdict != "protects":
            continue
        if g.symbol is None:
            if g.name.rpartition(".")[2] in _ROLE_GUARDS:
                return True
        elif g.symbol.kind == "class":
            method = find_method(project, g.symbol, "has_permission")
            if method is not None and check.allows_only(method):
                return True
    for wrapper in route.meta.get("url_wrappers", ()) or ():
        if wrapper.rpartition(".")[2] in _ROLE_GUARDS:
            return True
    if framework == "flask" and any(check.requires(h) for h in _flask_hooks(project, route)):
        return True
    if framework == "fastapi" and sym is not None and isinstance(sym.node, _FUNC):
        a = sym.node.args
        annotations = [p.annotation for p in a.posonlyargs + a.args + a.kwonlyargs if p.annotation is not None]
        roots = [*a.defaults, *(d for d in a.kw_defaults if d is not None), *annotations,
                 *sym.node.decorator_list]
        aliases = [project.resolve(sym.module, dotted(x) or "?") for x in annotations]
        roots += [s.node for s in aliases if s is not None and s.kind == "assign"]
        if _scoped_security(roots):
            return True
        seen: set = set()
        deps = [(sym.module, c) for x in roots for c in ast.walk(x)
                if isinstance(c, ast.Call) and pyentry._is_depends(c)]
        deps += _router_dependencies(project, sym)
        if any(_dependency_checks(project, check, m, c, seen) for m, c in deps):
            return True
    return any(check.requires(h, "handler") for h in handlers)


def _self_service(project: PyProject, flow) -> bool:
    return not flow.truncated and all(ownership(project, flow, site) == OWNED for site in flow.loads)


def _deletes(flow) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "delete"
               for f in flow.frames for n in ast.walk(f.fn.node))


_MODEL_WRITES = frozenset({"save", "asave", "create", "acreate", "bulk_create", "abulk_create", "update",
                           "aupdate", "bulk_update", "abulk_update", "update_or_create", "aupdate_or_create",
                           "get_or_create", "aget_or_create", "set_password"})
_RELATION_WRITES = frozenset({"add", "remove", "set", "clear"})


def _writes_model(project: PyProject, flow) -> bool:
    """Does the code of the flow change a stored object? A flow that was cut short may."""
    types = _Types(project, flow)
    return flow.truncated or any(_body_writes(project, types, f, f.fn, set()) for f in flow.frames
                                 if isinstance(f.fn.node, _FUNC))


def _body_writes(project: PyProject, types: _Types, frame, fn: Symbol, seen: set) -> bool:
    """`frame` is None inside a model method the value flow has no frame for."""
    shape = _shape(project, fn.node)

    def bound(name: str) -> list:
        return [v for _s, v in _bindings_of(shape, name) if v is not None]

    def local(node) -> bool:
        """An object that is neither the request nor a response or dict built here."""
        if dotted(node).split(".")[:2] == ["request", "user"]:
            return True
        while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            node = node.func if isinstance(node, ast.Call) else node.value
        if not isinstance(node, ast.Name):
            return True
        values = bound(node.id)
        return node.id != "request" and not (values and all(
            isinstance(v, ast.Dict) or isinstance(v, ast.Call) and (
                _leaf(v) == "dict" or _leaf(v).endswith("Response")) for v in values))

    for n in ast.walk(fn.node):
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and local(n.value):
            return True
        if not isinstance(n, ast.Call):
            continue
        func = n.func
        if isinstance(func, ast.Name) and func.id in ("setattr", "delattr") and n.args and local(n.args[0]):
            return True
        if not isinstance(func, ast.Attribute):
            continue
        if func.attr in _MODEL_WRITES and local(func.value):
            return True
        if func.attr in ("execute", "executemany", "raw") and n.args and not (
                isinstance(n.args[0], ast.Constant) and str(n.args[0].value).lstrip().lower().startswith("select")):
            return True
        if func.attr in _RELATION_WRITES and isinstance(func.value, ast.Attribute) and local(func.value):
            return True
        if frame is not None:
            found = [i for _k, i, _g in types.of(frame, func.value) if i is not None]
        else:
            owner = project.symbols(fn.module).get(fn.qualname.rpartition(".")[0])
            info = _info(project, owner) if dotted(func.value) == "self" else None
            found = [info] if info is not None else []
        for info in found:
            method = find_method(project, info.sym, func.attr)
            if method is not None and isinstance(method.node, _FUNC) and method.node not in seen:
                seen.add(method.node)
                if _body_writes(project, types, None, method, seen):
                    return True
    return False


_FUNC_TEXT = ("Being logged in is enough to reach it: no role, staff, permission or scope check was found on the "
              "path. Require one, or confirm every user may do this.")


def function_level(project: PyProject, routes: list, framework: str) -> list[Finding]:
    found = _Found(project, "PY-AUTHZ-003")

    def one(route) -> None:
        if route.meta.get("auth_normal", route.meta.get("auth_state")) != pyauth.PROTECTED \
                and not route.meta.get("auth_lowered"):  # it was read as protected, and is still asked about
            return
        parts = [p for p in str(route.path).split("/") if p and p[0] not in "<{("]
        segments = {s for p in parts for s in _segments(p)}
        leaf = str(route.handler_name).rpartition(".")[2]
        methods = _methods(route)
        words = segments | set(_segments(leaf))
        unknown = route.meta.get("methods_unknown")
        if not _admin_like(words, bool(methods & _MUTATING), "DELETE" in methods):
            return
        flow = vf.route_flow(project, route, framework)
        severity = "medium"
        # A function view takes any method: DELETE is assumed only when the code deletes something,
        # and a view that writes in another way is one lower.
        if unknown and not _admin_like(words, True, _deletes(flow)):
            if not _writes_model(project, flow):
                return
            severity = "low"
        if {p.lower() for p in parts} & _SELF_PATHS and _self_service(project, flow):
            return
        if _role_checked(project, route, framework, flow):
            return
        sym = pyentry.handler_symbol(project, route)
        module = sym.module if sym is not None else None
        line = route.line
        if module is None or project.module(module) is None:
            mod = project.module_for_rel(str(route.file))
            module = mod.name if mod is not None else ""
        else:
            mod = project.module(module)
            if mod.pf.rel.replace("\\", "/") != str(route.file).replace("\\", "/"):
                line = sym.node.lineno
        found.add(module, line, 0, f"{route.path} {sorted(methods)}", severity,
                  "whether this function is meant for every user cannot be read from the code",
                  f"Admin function without a role check: {route.path}",
                  f"`{route.path}` looks like an administrative function. {_FUNC_TEXT}", route=route)

    _guarded_each(project, "function_level", [r for r in routes if r.meta.get("kind") != "static"], one)
    return found.findings()


def lambda_function_level(project: PyProject, entry_points: list) -> list[Finding]:
    found = _Found(project, "PY-AUTHZ-003")

    def one(ep) -> None:
        trigger = _trigger(project, ep)
        if trigger == "event":
            return
        handler = vf._lambda_handler(project, ep)
        if handler is None:
            return
        file = str(ep.file).replace("\\", "/")
        segments = set(_segments(handler.node.name)) | set(_segments(PurePosixPath(file).stem))
        if not _admin_like(segments, True, False):
            return
        check = _RoleCheck(project, vf.lambda_flow(project, ep), lambda_claims=True)
        if check.requires(handler, "handler") or any(
                _decorator_checks(project, check, handler.module, d) for d in handler.node.decorator_list):
            return
        found.add(handler.module, handler.node.lineno, 0, handler.qualname, "medium",
                  "whether this function is meant for every caller cannot be read from the code",
                  f"Admin function without a role check: {handler.node.name}",
                  f"`{handler.node.name}` looks like an administrative function. {_FUNC_TEXT}",
                  caller=f"Lambda handler {ep.handler_name} ({file}:{ep.line})", api=trigger == "api")

    _guarded_each(project, "lambda_function_level", list(entry_points), one)
    return found.findings()
